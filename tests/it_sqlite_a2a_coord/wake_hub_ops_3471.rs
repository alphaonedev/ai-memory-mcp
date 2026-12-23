// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory wake-hub` OPS surface — metrics, health probe, SIGTERM drain
//! (issue [#3471](https://github.com/alphaonedev/ai-memory-mcp/issues/3471),
//! EPIC [#3466](https://github.com/alphaonedev/ai-memory-mcp/issues/3466)).
//!
//! Each property is asserted in BOTH directions, per the charter's both-paths
//! bar: the health probe against a live hub AND against a stopped one; a
//! delivery that succeeds AND one the byte cap refuses (with the CAUSE named);
//! a drain that completes inside its deadline AND leaves nothing behind.
//!
//! The unit-level halves live beside the code they pin — the `DirBuilder` leaf
//! mode and the fd-budget refusals in `crates/ai-memory-engine/src/wake_hub/startup.rs`, the socket
//! ownership rules in `crates/ai-memory-engine/src/wake_hub/server.rs`, the histogram bounds in
//! `crates/ai-memory-engine/src/wake_hub/histogram.rs`, and the doctor posture verdicts in
//! `src/cli/doctor_wake_hub.rs`.

#[allow(unused_imports)]
use crate::wake_hub_harness;

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ai_memory::wake_hub::frame::{Frame, Kind, WakeMeta};
use ai_memory::wake_hub::health::{self, HealthStatus};
use ai_memory::wake_hub::identity::SameUidAuthorizer;
use ai_memory::wake_hub::limits::{DRAIN_DEADLINE_MS, SLOW_CONSUMER_PERCENT};
use ai_memory::wake_hub::{HubConfig, startup};
use ed25519_dalek::SigningKey;
use wake_hub_harness::{Harness, TestVerifier, scaled_timing};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn verifier_allowing(agents: &[(&str, &SigningKey)]) -> TestVerifier {
    let mut verifier = TestVerifier::new();
    for (id, signing_key) in agents {
        verifier.allow(id, signing_key);
    }
    verifier
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after the epoch")
            .as_millis(),
    )
    .expect("epoch millis fit u64")
}

// ---------------------------------------------------------------------------
// Health probe — the ALLOWED half
// ---------------------------------------------------------------------------

/// A live hub answers the probe with its challenge, and the probe reports the
/// filesystem posture the hub actually enforced.
#[tokio::test]
async fn health_probe_reports_a_live_hub_as_reachable() {
    let hub = Harness::with_verifier(verifier_allowing(&[]));

    let report = health::probe(&hub.socket).await;
    assert_eq!(report.status, HealthStatus::Reachable, "{}", report.status);
    assert_eq!(report.exit_code(), 0);
    assert!(
        report.latency_ms.is_some(),
        "a reachable hub must report how long the challenge took"
    );
    assert_eq!(report.posture.socket_mode, Some(startup::SOCKET_MODE));
    assert!(
        report.posture.is_hardened(),
        "a hub the probe reached must be 0600 in a 0700 directory it owns: {:?}",
        report.posture
    );

    // The probe is an ORDINARY client: it is accepted, counted, and reaped like
    // any other peer — no privileged side channel.
    let mut settled = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let s = hub.metrics.snapshot(0);
        if s.accepted >= 1 && s.connections_current == 0 {
            settled = true;
            break;
        }
    }
    assert!(
        settled,
        "the probe must be accepted like any peer and release its slot on close"
    );
    // It presented NO hello, so it can never have been admitted as an agent.
    assert_eq!(
        hub.metrics.snapshot(0).denied_hello,
        0,
        "the probe sends no hello at all, so it must not even reach the verifier"
    );

    hub.stop().await;
}

/// The DENIED half: a hub that is not running is `unreachable` and exits
/// non-zero. This is the property a supervisor depends on.
#[tokio::test]
async fn health_probe_exits_non_zero_once_the_hub_is_stopped() {
    let hub = Harness::with_verifier(verifier_allowing(&[]));
    let socket = hub.socket.clone();
    assert_eq!(health::probe(&socket).await.exit_code(), 0);

    hub.stop().await;

    let report = health::probe(&socket).await;
    assert!(
        !report.status.is_reachable(),
        "a stopped hub must never read as reachable, got {}",
        report.status
    );
    assert_eq!(report.exit_code(), health::EXIT_UNREACHABLE);
    assert!(
        !report.status.remedy().is_empty(),
        "an unreachable verdict must name the remedy"
    );
}

// ---------------------------------------------------------------------------
// SIGTERM drain
// ---------------------------------------------------------------------------

/// The drain closes every established session INSIDE its bounded deadline,
/// unlinks the socket it created, and leaves the connection gauge at zero.
#[tokio::test]
async fn the_drain_closes_every_session_inside_its_deadline() {
    let ids: Vec<String> = (0..4).map(|i| format!("drain-agent-{i}")).collect();
    let keys: Vec<SigningKey> = (0..4)
        .map(|i| key(40 + u8::try_from(i).expect("fits")))
        .collect();
    let pairs: Vec<(&str, &SigningKey)> = ids.iter().map(String::as_str).zip(keys.iter()).collect();
    let hub = Harness::with_verifier(verifier_allowing(&pairs));
    let socket = hub.socket.clone();

    let mut clients = Vec::new();
    for (id, k) in ids.iter().zip(keys.iter()) {
        let mut c = hub.connect().await;
        c.hello(id, k, &[]).await;
        assert_eq!(c.expect_frame().await.kind, Kind::Welcome);
        clients.push(c);
    }
    assert_eq!(hub.metrics.snapshot(0).connections_current, ids.len());
    let metrics = Arc::clone(&hub.metrics);

    let started = Instant::now();
    hub.stop().await;
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_millis(DRAIN_DEADLINE_MS) + Duration::from_secs(3),
        "the drain must be BOUNDED; took {elapsed:?} against a {DRAIN_DEADLINE_MS} ms deadline"
    );
    assert_eq!(
        metrics.snapshot(0).connections_current,
        0,
        "every session must be reaped by the end of the drain"
    );
    // Every client observes a clean close, not a hang.
    for c in &mut clients {
        c.expect_closed().await;
    }
    // A probe against the drained path is honestly unreachable. (That the hub
    // unlinks only the socket IT created is pinned unit-side in
    // `crates/ai-memory-engine/src/wake_hub/server.rs`, where the harness's tempdir teardown cannot
    // make the assertion vacuous.)
    assert_eq!(
        health::probe(&socket).await.exit_code(),
        health::EXIT_UNREACHABLE
    );
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

/// A routed wake records fan-out latency, mint-to-delivery latency, and the
/// per-recipient queue census — the four ops questions #3471 exists to answer.
#[tokio::test]
async fn a_routed_wake_records_latency_and_the_queue_census() {
    let key_a = key(11);
    let key_b = key(12);
    let hub = Harness::with_verifier(verifier_allowing(&[
        ("agent-a", &key_a),
        ("agent-b", &key_b),
    ]));

    let mut receiver = hub.connect().await;
    receiver.hello("agent-b", &key_b, &[]).await;
    assert_eq!(receiver.expect_frame().await.kind, Kind::Welcome);

    let mut sender = hub.connect().await;
    sender.hello("agent-a", &key_a, &[]).await;
    assert_eq!(sender.expect_frame().await.kind, Kind::Welcome);

    // Stamp the mint time a second in the past so the wake-latency histogram
    // records a POSITIVE, checkable value rather than a sub-millisecond blur.
    let meta = WakeMeta {
        inbox_row_id: "row-3471".into(),
        namespace: "hive".into(),
        sender: "agent-a".into(),
        digest: vec![7u8; 32],
        seq_high_watermark: 1,
    }
    .encode()
    .expect("wake meta");
    let mut frame = Frame::new(Kind::Wake, "agent-a", "agent-b", meta);
    frame.ts_ms = now_ms() - 1_000;
    sender.send(frame).await;

    let delivered = receiver.expect_frame().await;
    assert_eq!(delivered.kind, Kind::Wake);

    let snap = hub.metrics.snapshot(0);
    assert_eq!(snap.wakes_routed, 1);
    assert_eq!(snap.fanout_deliveries, 1);
    assert_eq!(
        snap.fanout_latency.count, 1,
        "every routed wake must record its fan-out span"
    );
    assert_eq!(
        snap.wake_latency.count, 1,
        "a delivered wake carrying a mint stamp must record mint-to-delivery"
    );
    assert!(
        snap.wake_latency.max_us >= 1_000_000,
        "a wake minted one second ago must record at least one second, got {} us",
        snap.wake_latency.max_us
    );
    assert!(
        snap.fanout_latency.quantile_us(99) > 0,
        "a p99 with observations behind it must be a real number"
    );
    // Nothing was dropped, so every per-cause counter stays at zero.
    assert_eq!(snap.overflow, 0);
    assert_eq!(snap.drop_recipient_queue_full, 0);
    assert_eq!(snap.drop_global_egress_full, 0);
    assert_eq!(snap.drop_channel_full, 0);

    // The census is COMPUTED from the routing table: two authenticated
    // sessions, nothing backed up, nobody slow.
    let census = hub.router().queue_census();
    assert_eq!(census.recipients, 2, "both hellos installed a route");
    assert_eq!(census.slow_consumers, 0);
    assert!(census.queued_frames <= census.recipients);

    hub.stop().await;
}

/// The DENIED half of the metrics work: when a recipient stops reading, the
/// refusal is counted against the SPECIFIC bound that refused it — not one
/// undifferentiated `overflow` — and the slow-consumer signal fires BEFORE
/// anything is lost.
#[tokio::test]
async fn an_overflowing_recipient_names_the_bound_that_refused_it() {
    // Long ids + a full wake payload make each queued frame ~500 B, so the byte
    // cap is reached in a bounded number of sends.
    let sender_id = "s".repeat(120);
    let deaf_id = "d".repeat(120);
    let key_sender = key(21);
    let key_deaf = key(22);
    let hub = Harness::start(
        |cfg: &mut HubConfig| {
            // Take the rate limiter out of the picture: what is measured here
            // is unambiguously the BYTE budget.
            cfg.rate_per_sec = 1_000_000;
            cfg.rate_burst = 1_000_000;
            cfg.queue_bytes = 8 * 1_024;
            cfg.global_egress_bytes = 32 * 1_024;
        },
        Arc::new(verifier_allowing(&[
            (sender_id.as_str(), &key_sender),
            (deaf_id.as_str(), &key_deaf),
        ])),
        Arc::new(SameUidAuthorizer::for_current_process()),
    );

    let mut deaf = hub.connect().await;
    deaf.hello(&deaf_id, &key_deaf, &[]).await;
    assert_eq!(deaf.expect_frame().await.kind, Kind::Welcome);

    let mut sender = hub.connect().await;
    sender.hello(&sender_id, &key_sender, &[]).await;
    assert_eq!(sender.expect_frame().await.kind, Kind::Welcome);

    let big_row = "r".repeat(80);

    // The flood runs until the recipient's queue is OBSERVABLY backed up, not
    // merely until the first refusal fires.
    //
    // PLATFORM NOTE. Breaking at the first `overflow >= 1` is a race, and the
    // two platforms sit on opposite sides of it. The deaf peer never reads, so
    // the hub's writer task drains the queue into that peer's KERNEL socket
    // buffer — on the order of 8 KB on macOS and 200 KB on Linux for a default
    // AF_UNIX stream. On macOS the small buffer saturates almost immediately
    // and the queue STAYS backed up, so a census taken after the loop still
    // sees it. On Linux the first refusal is a `ChannelFull` from a transient
    // burst, reached long before the byte cap; the writer then drains the whole
    // channel into that much larger buffer, and a census taken afterwards
    // correctly reads zero. Nothing is wrong with the hub in either case — the
    // TEST was sampling a live gauge after the moment it described.
    //
    // A third legitimate observation of backpressure (#7951): the SENDER can be
    // disconnected. Every refused wake queues an `error/507` on the sender's own
    // egress queue, which has the same 8 KiB cap; if the sender is starved of
    // CPU under load and its refusals pile up unread, the hub closes its session
    // (`send_error` -> `send` -> `try_enqueue` false) and the next write fails
    // with `BrokenPipe`. That is the designed policy for a peer that does not
    // read, not a hub defect, so the flood treats it as the end of sending and
    // goes straight to the observation: the hub-side gauges
    // (`drop_recipient_queue_full`, `drop_channel_full`, `slow_consumers`)
    // outlive the sender's socket.
    //
    // Flooding until the census itself reports the backpressure removes the
    // race on both platforms, and it is deterministic rather than lucky: once
    // the deaf peer's buffer is full the writer blocks, and because that peer
    // never reads, the backed-up state is ABSORBING — it cannot drain back to
    // zero for the rest of the loop. The loop stays bounded, so a hub that
    // never applies backpressure fails the run instead of hanging it.
    let mut refused = false;
    let mut census_observed = false;
    let mut sender_closed = false;
    'flood: for _round in 0..200 {
        for _ in 0..50 {
            if let Err(e) = sender.try_wake(&deaf_id, &big_row).await {
                // #7951 — the hub closed OUR session (our own egress queue
                // filled with unread refusals). Not a failure: go straight to
                // the observation, the hub-side gauges are still readable.
                assert!(
                    session_closed_by_hub(&e),
                    "only a closed session may fail the write, got {e:?}"
                );
                sender_closed = true;
                break;
            }
            // Drain our own error queue after EVERY wake so it cannot fill
            // and get the sender disconnected before the signal is seen.
            while let Ok(Some(_)) =
                tokio::time::timeout(scaled_timing(SENDER_DRAIN_POLL), sender.read_frame()).await
            {
            }
        }

        // `overflow` is a monotone counter: once refused, always refused.
        let snap = hub.metrics.snapshot(0);
        refused |= snap.overflow >= 1;

        // The census is a LIVE gauge, so it is only meaningful at the instant
        // it is read — assert it HERE, where the backpressure is observed,
        // rather than after the loop where the writer may have drained it.
        //
        // MANDATORY OBSERVABLE: `census.slow_consumers >= 1` — the product's
        // own watermark predicate (`EgressHandle::is_slow_consumer`), so this
        // assertion cannot drift away from the thing it claims to pin. The
        // census is an aggregate over every live route and this hub has two
        // (the deaf peer, and the sender, which also receives the `error/507`
        // refusals), so it is paired with EVIDENCE that a PER-RECIPIENT bound
        // did the refusing. That recipient can only be the deaf peer: the
        // sender's queue is drained to empty at the top of every round, while
        // the deaf peer is never read at all. `drop_global_egress_full` is
        // deliberately NOT accepted — the hub-wide budget says nothing about
        // any one recipient.
        //
        // EITHER per-recipient cause counts, because which one binds is a
        // function of constants this test does not own. With this config the
        // BYTE cap binds first, by construction: `try_enqueue_classified`
        // checks bytes BEFORE the channel, `queue_bytes` is 8 KiB here while
        // `queue_frames` keeps its 256-slot default, and every frame carries a
        // 24-byte header plus two 120-byte ids, so a frame is >= 264 B and the
        // byte cap admits at most 8192/264 ~= 31 of them — far short of 256.
        // `ChannelFull` could only bind first if a frame were under
        // 8192/256 = 32 B, which is below the header and ids alone. Accepting
        // both keeps the test correct if any of those numbers is ever retuned,
        // instead of turning it into a trip-wire.
        let census = hub.router().queue_census();
        let per_recipient_refusal =
            snap.drop_recipient_queue_full >= 1 || snap.drop_channel_full >= 1;
        if per_recipient_refusal && census.slow_consumers >= 1 {
            assert!(
                census.queued_bytes > 0,
                "a deaf recipient's queue must be visible in the census: {census:?}"
            );
            assert!(
                census.queued_frames > 0,
                "the FRAME gauge must move too — bytes and frames are different \
                 bounds: {census:?}"
            );
            census_observed = true;
            break 'flood;
        }
        if sender_closed {
            // No further wake can be sent, so no further round can change
            // the gauges: stop and let the assertions below name the bound.
            break 'flood;
        }
    }
    assert!(
        refused,
        "a deaf recipient must eventually refuse a delivery"
    );
    assert!(
        census_observed,
        "a recipient at or above {SLOW_CONSUMER_PERCENT}% of its cap is a slow \
         consumer, and the census must show it — with its own byte cap on \
         record as having refused — while the deaf recipient is still backed up"
    );

    let snap = hub.metrics.snapshot(0);
    let by_cause =
        snap.drop_recipient_queue_full + snap.drop_global_egress_full + snap.drop_channel_full;
    assert!(
        by_cause >= 1,
        "every overflow must be attributed to the bound that refused it, not left \
         as an undifferentiated total: {snap:?}"
    );
    assert!(
        by_cause <= snap.overflow,
        "the per-cause counters are a partition of the aggregate"
    );
    assert!(
        snap.slow_consumer_events >= 1,
        "the slow-consumer signal must fire BEFORE the drop it predicts"
    );

    // The census assertions ran inside the flood loop above, at the instant the
    // backpressure was observed; `census_observed` is what proves they ran.

    // Let the deaf peer go so the hub can reap it, then drain.
    deaf.shutdown_write().await;
    hub.stop().await;
}

/// The sender's own egress cap in the no-drain test (`cfg.queue_bytes`).
const NO_DRAIN_QUEUE_BYTES: usize = 8 * 1_024;

/// The `reason` text `conn.rs` puts in the `error/507` it queues for a refused
/// wake (copied from the `send_error(ErrorCode::Overflow, ..)` call in
/// `Conn::route_wake`).
const REFUSAL_507_REASON: &str = "recipient queue or hub egress budget full";

/// Encoded size of one `error/507` refusal addressed to `sender_id`, exactly
/// the bytes `Conn::send` hands `try_enqueue`.
fn refusal_507_len(hub_id: &str, sender_id: &str) -> usize {
    Frame::new(
        Kind::Error,
        hub_id,
        sender_id,
        ai_memory::wake_hub::frame::encode_error(
            ai_memory::wake_hub::frame::ErrorCode::Overflow,
            REFUSAL_507_REASON,
        ),
    )
    .encode()
    .expect("encode 507")
    .len()
}

/// Fewest unread refusals that can fill the sender's `NO_DRAIN_QUEUE_BYTES`
/// egress queue: the hub closes only when a refusal does not fit, so at least
/// `queue_bytes / refusal_len` must have been queued unread first. A hub that
/// hangs up on the FIRST 507 (#7956 mutant) closes below this.
fn min_refusals_before_close(hub_id: &str, sender_id: &str) -> usize {
    NO_DRAIN_QUEUE_BYTES / refusal_507_len(hub_id, sender_id)
}

/// Upper bound on the wakes the no-drain regression sends. Measured, not
/// guessed (#7958): with the 8 KiB queue and 120-byte ids the hub closed the
/// sender at wake 104 (reviewer run of `cargo test --test wake_hub_ops_3471`
/// with a probe printing `closed_after`); the hub drains refusals into the
/// kernel socket buffer first, so the exact point is platform-dependent. 4000
/// is ~38x the measurement and still bounded, so a hub that never closes fails
/// the run instead of hanging it.
const NO_DRAIN_WAKE_BOUND: usize = 4_000;

/// How long the flood waits for one more frame of the sender's own refusals
/// after each wake. Short on purpose: it only has to keep the sender's 8 KiB
/// egress queue from filling, not to wait for the hub.
const SENDER_DRAIN_POLL: Duration = Duration::from_millis(10);

/// Did the hub close this session? `BrokenPipe`, `ConnectionReset` and
/// `UnexpectedEof` are how a peer sees the hub dropping a connection whose own
/// egress queue was full (#7951).
fn session_closed_by_hub(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::UnexpectedEof
    )
}

/// #7951 — a sender that never reads its own `error/507` refusals is
/// disconnected by design (`conn.rs` `send_error` -> `send` ->
/// `try_enqueue` returns `false` once the sender's own egress queue is full).
/// The harness must report that closed session as an `Err`, not panic inside
/// `write_raw_framed`.
#[tokio::test]
async fn a_sender_that_never_reads_its_refusals_is_disconnected_not_a_panic_7951() {
    let sender_id = "s".repeat(120);
    let deaf_id = "d".repeat(120);
    let key_sender = key(23);
    let key_deaf = key(24);
    let hub = Harness::start(
        |cfg: &mut HubConfig| {
            cfg.rate_per_sec = 1_000_000;
            cfg.rate_burst = 1_000_000;
            cfg.queue_bytes = NO_DRAIN_QUEUE_BYTES;
            cfg.global_egress_bytes = 32 * 1_024;
        },
        Arc::new(verifier_allowing(&[
            (sender_id.as_str(), &key_sender),
            (deaf_id.as_str(), &key_deaf),
        ])),
        Arc::new(SameUidAuthorizer::for_current_process()),
    );

    let mut deaf = hub.connect().await;
    deaf.hello(&deaf_id, &key_deaf, &[]).await;
    assert_eq!(deaf.expect_frame().await.kind, Kind::Welcome);

    let mut sender = hub.connect().await;
    sender.hello(&sender_id, &key_sender, &[]).await;
    assert_eq!(sender.expect_frame().await.kind, Kind::Welcome);

    let big_row = "r".repeat(80);
    let mut closed_after = None;
    for sent in 0..NO_DRAIN_WAKE_BOUND {
        if let Err(e) = sender.try_wake(&deaf_id, &big_row).await {
            assert!(
                session_closed_by_hub(&e),
                "only a closed session may fail the write, got {e:?}"
            );
            closed_after = Some(sent);
            break;
        }
    }
    let closed_after = closed_after.unwrap_or_else(|| {
        panic!(
            "{NO_DRAIN_WAKE_BOUND} unread refusals must overflow the sender's own \
             egress queue and make the hub close its session"
        )
    });
    // #7956 lower bound: the hub must not hang up on the first 507. It may only
    // close once the sender's queue could not take another refusal.
    let floor = min_refusals_before_close(ai_memory::wake_hub::DEFAULT_HUB_ID, &sender_id);
    assert!(
        closed_after >= floor,
        "closed after {closed_after} wakes, before {floor} unread refusals could fill the \
         {NO_DRAIN_QUEUE_BYTES} B queue: a 507 must not close the session on its own"
    );
    // The wake count alone is weak (the deaf peer's socket buffer delays the
    // first refusal), so also bound the REFUSALS the hub issued: a hub closing
    // on the first 507 has refused once, a correct one at least `floor` times.
    let refused = hub.metrics.snapshot(0).overflow;
    assert!(
        refused >= u64::try_from(floor).unwrap_or(u64::MAX),
        "the hub closed the sender after only {refused} refusals, before {floor} unread \
         refusals could fill its queue"
    );

    hub.stop().await;
}
