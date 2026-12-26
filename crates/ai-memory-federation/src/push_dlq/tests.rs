// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(unsafe_code)]

//! Coverage for the `replay_once` decision arms that the
//! `tests/federation_dlq_replay.rs` integration suite does not reach
//! (quarantine skip, peer-no-longer-in-config, empty-queue gauge
//! refresh, pending-count-error fallback) plus the `replay_max_batch`
//! env resolver arms. A lightweight in-memory mock sink drives the
//! arms without any HTTP peer; the `Fail` arm is reached by pointing
//! the worker at a peer URL that refuses TCP.

use super::{
    CAUSE_NAMESPACE_PROBE_UNRESOLVABLE, CAUSE_UNENROLLED_AUTHOR_STRICT, DEFAULT_REPLAY_MAX_BATCH,
    ENV_FED_DLQ_REPLAY_MAX_BATCH, FederationDlqSink, FederationPushDlqRow, MAX_REPLAY_ATTEMPTS,
    REPLAY_BATCH_SIZE, SentinelExpansion, classify_quarantine_cause, replay_max_batch, replay_once,
};
use crate::replication::QuorumPolicy;
use crate::{FederationConfig, PeerEndpoint};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::OnceLock;
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// In-memory mock sink that records which trait methods fired so the
/// test can assert the worker took the expected branch.
#[derive(Default)]
struct MockSink {
    rows: Mutex<Vec<FederationPushDlqRow>>,
    marked_replayed: Mutex<Vec<i64>>,
    bumped: Mutex<Vec<(i64, String)>>,
    /// #9996 — rows moved to the terminal state.
    quarantined: Mutex<Vec<(i64, String)>>,
    // #1544 — records note_dlq_throttled calls so a test can assert a
    // 429 throttle did NOT go through bump_dlq_attempt.
    throttled: Mutex<Vec<(i64, String)>>,
    count_should_err: bool,
    take_should_err: bool,
    take_calls: AtomicUsize,
    // #2446/#2716 — (memory_id, updated_at) the mock treats as LIVE
    // locally, so a test can drive the restore-after-delete supersede
    // arm AND the F10/F9 updated_at-vs-failed_at discriminator (a
    // resurrection with an OLDER updated_at must NOT supersede).
    live_rows: Mutex<Vec<(String, String)>>,
    // #2446 — records `expand_erasure_sentinel` calls: (row_id, peers).
    expanded: Mutex<Vec<(i64, Vec<String>)>>,
    // #8744 — ids the mock treats as erased (forget-tombstone present).
    erased: Mutex<Vec<String>>,
    // #8744 — make `erased_memory_ids` fail (fail-safe arm).
    erased_should_err: bool,
}

#[async_trait::async_trait]
impl FederationDlqSink for MockSink {
    async fn enqueue_push_failure(
        &self,
        memory_id: &str,
        peer_id: &str,
        payload_json: &serde_json::Value,
        last_error: &str,
    ) -> Result<(), String> {
        self.rows.lock().unwrap().push(FederationPushDlqRow {
            id: (self.rows.lock().unwrap().len() + 1) as i64,
            memory_id: memory_id.to_string(),
            peer_id: peer_id.to_string(),
            payload_json: payload_json.clone(),
            attempt_count: 1,
            last_error: last_error.to_string(),
            failed_at: chrono::Utc::now().to_rfc3339(),
        });
        Ok(())
    }

    async fn take_pending_dlq_rows(
        &self,
        _limit: usize,
    ) -> Result<Vec<FederationPushDlqRow>, String> {
        self.take_calls.fetch_add(1, Ordering::SeqCst);
        if self.take_should_err {
            return Err("mock take error".to_string());
        }
        Ok(self.rows.lock().unwrap().clone())
    }

    async fn mark_dlq_row_replayed(
        &self,
        id: i64,
        expected_attempt_count: i32,
    ) -> Result<bool, String> {
        // Model the guarded UPDATE: only clear when the live row still
        // carries the observed attempt_count (a concurrent bump makes
        // this a 0-row no-op → Ok(false)).
        let matched = {
            let rows = self.rows.lock().unwrap();
            rows.iter()
                .any(|r| r.id == id && r.attempt_count == expected_attempt_count)
        };
        if !matched {
            return Ok(false);
        }
        self.marked_replayed.lock().unwrap().push(id);
        Ok(true)
    }

    async fn bump_dlq_attempt(&self, id: i64, last_error: &str) -> Result<(), String> {
        self.bumped
            .lock()
            .unwrap()
            .push((id, last_error.to_string()));
        Ok(())
    }

    async fn quarantine_dlq_row(&self, id: i64, last_error: &str) -> anyhow::Result<()> {
        self.quarantined
            .lock()
            .unwrap()
            .push((id, last_error.to_string()));
        Ok(())
    }

    async fn pending_dlq_count(&self) -> Result<i64, String> {
        if self.count_should_err {
            return Err("mock count error".to_string());
        }
        Ok(self.rows.lock().unwrap().len() as i64)
    }

    async fn note_dlq_throttled(&self, id: i64, last_error: &str) -> Result<(), String> {
        // Record the throttle WITHOUT bumping attempt_count, then
        // refresh last_error on the matching row.
        self.throttled
            .lock()
            .unwrap()
            .push((id, last_error.to_string()));
        for row in self.rows.lock().unwrap().iter_mut() {
            if row.id == id {
                row.last_error = last_error.to_string();
            }
        }
        Ok(())
    }

    async fn reset_throttled_quarantine(&self) -> Result<u64, String> {
        let mut n = 0u64;
        for row in self.rows.lock().unwrap().iter_mut() {
            if row.attempt_count >= MAX_REPLAY_ATTEMPTS && row.last_error.contains("429") {
                row.attempt_count = 0;
                n += 1;
            }
        }
        Ok(n)
    }

    async fn redrive_out_of_scope_quarantine(&self, stamped_prefix: &str) -> Result<u64, String> {
        // The LIKE prefix, unescaped (review #10026 L3).
        let mut prefix = String::new();
        let mut chars = stamped_prefix
            .strip_suffix('%')
            .unwrap_or(stamped_prefix)
            .chars();
        while let Some(c) = chars.next() {
            prefix.push(if c == '\\' {
                chars.next().unwrap_or(c)
            } else {
                c
            });
        }
        let prefix = prefix.as_str();
        let mut n = 0u64;
        for row in self.rows.lock().unwrap().iter_mut() {
            if row.last_error.starts_with(prefix) {
                row.attempt_count = 0;
                n += 1;
            }
        }
        Ok(n)
    }

    async fn expand_erasure_sentinel(
        &self,
        row_id: i64,
        expected_attempt_count: i32,
        memory_id: &str,
        peer_ids: &[String],
        per_peer_payload: &serde_json::Value,
        per_peer_last_error: &str,
    ) -> Result<SentinelExpansion, String> {
        let mut rows = self.rows.lock().unwrap();
        let Some(pos) = rows
            .iter()
            .position(|r| r.id == row_id && r.attempt_count == expected_attempt_count)
        else {
            return Ok(SentinelExpansion::Contended);
        };
        let failed_at = rows[pos].failed_at.clone();
        // #2716 — SUPERSEDE only when the id is live AND its updated_at
        // post-dates the erasure (mirrors the real backend guard).
        let superseded = self
            .live_rows
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == memory_id)
            .is_some_and(|(_, u)| super::restore_supersedes(u, &failed_at));
        if superseded {
            rows.remove(pos);
            return Ok(SentinelExpansion::SupersededByLiveRow);
        }
        rows.remove(pos);
        let mut next_id = rows.iter().map(|r| r.id).max().unwrap_or(row_id) + 1;
        for peer_id in peer_ids {
            rows.push(FederationPushDlqRow {
                id: next_id,
                memory_id: memory_id.to_string(),
                peer_id: peer_id.clone(),
                payload_json: per_peer_payload.clone(),
                attempt_count: 0,
                last_error: per_peer_last_error.to_string(),
                // The per-peer row inherits the sentinel's erasure
                // instant so the F9 replay re-check compares against the
                // original delete-intent time.
                failed_at: failed_at.clone(),
            });
            next_id += 1;
        }
        self.expanded
            .lock()
            .unwrap()
            .push((row_id, peer_ids.to_vec()));
        Ok(SentinelExpansion::Expanded(peer_ids.len() as u64))
    }

    async fn erasure_delete_superseded_by_restore(
        &self,
        memory_id: &str,
        erasure_failed_at: &str,
    ) -> Result<bool, String> {
        Ok(self
            .live_rows
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == memory_id)
            .is_some_and(|(_, u)| super::restore_supersedes(u, erasure_failed_at)))
    }

    async fn erased_memory_ids(&self, memory_ids: &[String]) -> Result<Vec<String>, String> {
        if self.erased_should_err {
            return Err("mock erased_memory_ids failure".to_string());
        }
        let erased = self.erased.lock().unwrap();
        Ok(memory_ids
            .iter()
            .filter(|id| erased.contains(id))
            .cloned()
            .collect())
    }
}

fn cfg_with_peer(peer_id: &str, url: &str) -> FederationConfig {
    // #3515 — same process-global `GOVERNANCE_PRE_ACTION` race as
    // `federation::tests::build_config`: the DLQ replay push is governed
    // egress, so it fails closed unless some sibling test happened to
    // install the hook first. Seed it so replay outcomes are decided by
    // the peer mock, not by test scheduling.
    crate::governance::wire_check::ensure_installed_for_test();
    FederationConfig {
        policy: QuorumPolicy::new(1, 1, Duration::from_millis(200), Duration::from_secs(30))
            .unwrap(),
        peers: vec![PeerEndpoint {
            id: peer_id.to_string(),
            sync_push_url: url.to_string(),
            outbound_scope: crate::outbound_scope::PeerOutboundScope::all_explicit(),
        }],
        client: reqwest::Client::builder()
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap(),
        sender_agent_id: "ai:cov3-dlq".to_string(),
        api_key: None,
        signing_key: None,
        dlq_sink: None,
    }
}

fn row(id: i64, peer_id: &str, attempt_count: i32) -> FederationPushDlqRow {
    FederationPushDlqRow {
        id,
        memory_id: format!("mem-{id}"),
        peer_id: peer_id.to_string(),
        failed_at: "1970-01-01T00:00:00+00:00".to_string(),
        payload_json: serde_json::json!({"id": format!("mem-{id}")}),
        attempt_count,
        last_error: String::new(),
    }
}

#[test]
fn replay_max_batch_env_arms() {
    let _g = env_lock();
    // SAFETY: env mutation under the test-scoped lock.
    unsafe {
        std::env::remove_var(ENV_FED_DLQ_REPLAY_MAX_BATCH);
    }
    assert_eq!(
        replay_max_batch(),
        DEFAULT_REPLAY_MAX_BATCH,
        "unset → default"
    );

    unsafe {
        std::env::set_var(ENV_FED_DLQ_REPLAY_MAX_BATCH, "5000");
    }
    assert_eq!(replay_max_batch(), 5000, "valid override honoured");

    // Below the REPLAY_BATCH_SIZE floor → default with warn.
    unsafe {
        std::env::set_var(ENV_FED_DLQ_REPLAY_MAX_BATCH, "10");
    }
    assert_eq!(
        replay_max_batch(),
        DEFAULT_REPLAY_MAX_BATCH,
        "below floor falls through"
    );

    // Garbage → default.
    unsafe {
        std::env::set_var(ENV_FED_DLQ_REPLAY_MAX_BATCH, "not-a-number");
    }
    assert_eq!(
        replay_max_batch(),
        DEFAULT_REPLAY_MAX_BATCH,
        "garbage → default"
    );

    // Exactly the floor is accepted.
    unsafe {
        std::env::set_var(ENV_FED_DLQ_REPLAY_MAX_BATCH, &REPLAY_BATCH_SIZE.to_string());
    }
    assert_eq!(replay_max_batch(), REPLAY_BATCH_SIZE, "floor accepted");

    unsafe {
        std::env::remove_var(ENV_FED_DLQ_REPLAY_MAX_BATCH);
    }
}

#[tokio::test]
async fn empty_queue_only_refreshes_gauge() {
    let sink = MockSink::default();
    let cfg = cfg_with_peer("peer-0", "https://127.0.0.1:1/api/v1/sync/push");
    replay_once(&cfg, &sink).await;
    assert_eq!(sink.take_calls.load(Ordering::SeqCst), 1);
    assert!(sink.marked_replayed.lock().unwrap().is_empty());
    assert!(sink.bumped.lock().unwrap().is_empty());
}

#[tokio::test]
async fn quarantined_row_is_skipped() {
    let sink = MockSink::default();
    sink.rows
        .lock()
        .unwrap()
        .push(row(1, "peer-0", MAX_REPLAY_ATTEMPTS));
    let cfg = cfg_with_peer("peer-0", "https://127.0.0.1:1/api/v1/sync/push");
    replay_once(&cfg, &sink).await;
    // Quarantined → neither replayed nor bumped; no POST attempted.
    assert!(sink.marked_replayed.lock().unwrap().is_empty());
    assert!(sink.bumped.lock().unwrap().is_empty());
}

#[tokio::test]
async fn peer_no_longer_in_config_bumps_and_leaves() {
    let sink = MockSink::default();
    sink.rows.lock().unwrap().push(row(7, "peer-gone", 1));
    // Config has a DIFFERENT peer, so the row's peer is unresolvable.
    let cfg = cfg_with_peer("peer-0", "https://127.0.0.1:1/api/v1/sync/push");
    replay_once(&cfg, &sink).await;
    let bumped = sink.bumped.lock().unwrap();
    assert_eq!(bumped.len(), 1);
    assert_eq!(bumped[0].0, 7);
    assert!(bumped[0].1.contains("no longer in FederationConfig"));
}

#[tokio::test]
async fn unreachable_peer_yields_fail_and_bumps() {
    let sink = MockSink::default();
    sink.rows.lock().unwrap().push(row(3, "peer-0", 1));
    // TCP refused (port 1) → post_once returns Fail → bump.
    let cfg = cfg_with_peer("peer-0", "https://127.0.0.1:1/api/v1/sync/push");
    replay_once(&cfg, &sink).await;
    assert!(
        !sink.bumped.lock().unwrap().is_empty(),
        "a failed POST must bump attempt_count"
    );
    assert!(sink.marked_replayed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn pending_count_error_degrades_to_fixed_batch() {
    let mut sink = MockSink::default();
    sink.count_should_err = true;
    sink.rows.lock().unwrap().push(row(1, "peer-gone", 1));
    let cfg = cfg_with_peer("peer-0", "https://127.0.0.1:1/api/v1/sync/push");
    // Count error → fixed batch; take still runs; peer-gone arm bumps.
    replay_once(&cfg, &sink).await;
    assert_eq!(sink.take_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn take_error_returns_early() {
    let mut sink = MockSink::default();
    sink.take_should_err = true;
    let cfg = cfg_with_peer("peer-0", "https://127.0.0.1:1/api/v1/sync/push");
    replay_once(&cfg, &sink).await;
    // Take errored → early return, no replay/bump.
    assert!(sink.marked_replayed.lock().unwrap().is_empty());
    assert!(sink.bumped.lock().unwrap().is_empty());
}

// ----- #1544 throttle / un-quarantine -----------------------------

fn dlq_row(id: i64, attempt_count: i32, last_error: &str) -> FederationPushDlqRow {
    FederationPushDlqRow {
        id,
        memory_id: format!("m{id}"),
        peer_id: "peer-0".to_string(),
        payload_json: serde_json::json!({}),
        attempt_count,
        last_error: last_error.to_string(),
        failed_at: "1970-01-01T00:00:00+00:00".to_string(),
    }
}

/// #1544 — a 429 throttle must un-quarantine ONLY rows whose
/// last_error names the throttle; a genuinely-systematic failure
/// (e.g. http 400) stays quarantined so the worker doesn't resume
/// infinite no-op POST amplification against a permanently-broken row.
#[tokio::test]
async fn reset_throttled_quarantine_is_scoped_to_429_rows() {
    let sink = MockSink::default();
    {
        let mut rows = sink.rows.lock().unwrap();
        rows.push(dlq_row(
            1,
            MAX_REPLAY_ATTEMPTS,
            "http 429 Too Many Requests",
        ));
        rows.push(dlq_row(2, MAX_REPLAY_ATTEMPTS, "http 400 Bad Request"));
        rows.push(dlq_row(3, 5, "http 429 Too Many Requests")); // not quarantined
    }
    let n = sink.reset_throttled_quarantine().await.expect("reset");
    assert_eq!(n, 1, "only the quarantined 429 row is un-quarantined");
    let rows = sink.rows.lock().unwrap();
    let by_id = |id: i64| rows.iter().find(|r| r.id == id).unwrap().attempt_count;
    assert_eq!(by_id(1), 0, "429-quarantined row reset to 0");
    assert_eq!(
        by_id(2),
        MAX_REPLAY_ATTEMPTS,
        "permanent-failure (400) row STAYS quarantined"
    );
    assert_eq!(by_id(3), 5, "below-ceiling 429 row untouched");
}

/// #1544 — a throttle records via note_dlq_throttled and must NOT go
/// through bump_dlq_attempt (which would burn a quarantine attempt).
#[tokio::test]
async fn throttle_notes_without_bumping_attempt_count() {
    let sink = MockSink::default();
    sink.rows
        .lock()
        .unwrap()
        .push(dlq_row(1, 5, "previous error"));
    sink.note_dlq_throttled(1, "http 429 Too Many Requests")
        .await
        .expect("note");
    assert!(
        sink.bumped.lock().unwrap().is_empty(),
        "a throttle must NOT bump attempt_count"
    );
    assert_eq!(sink.throttled.lock().unwrap().len(), 1);
    assert!(
        sink.rows.lock().unwrap()[0].last_error.contains("429"),
        "last_error refreshed to the throttle reason"
    );
}

/// #1544 — the quarantine-cause classifier maps free-text last_error
/// onto a CLOSED label set (bounded Prometheus cardinality).
#[test]
fn classify_quarantine_cause_maps_to_closed_set() {
    assert_eq!(
        classify_quarantine_cause("http 429 Too Many Requests"),
        "quota"
    );
    assert_eq!(
        classify_quarantine_cause("http 400 Bad Request"),
        "permanent"
    );
    assert_eq!(
        classify_quarantine_cause("http 422 invalid signature"),
        "permanent"
    );
    assert_eq!(
        classify_quarantine_cause("http 401 Unauthorized"),
        "unenrolled_peer"
    );
    assert_eq!(
        classify_quarantine_cause("replay observed id_drift on peer ack"),
        "id_drift"
    );
    assert_eq!(
        classify_quarantine_cause("peer no longer in FederationConfig"),
        "peer_removed"
    );
    // #1801→#1954 item 7 — the honored-third-party unenrolled-author cause
    // is its own closed-set label, distinct from `unenrolled_peer`.
    assert_eq!(
        classify_quarantine_cause(
            "sync_push: honored third-party relay refused (unenrolled_author_strict)"
        ),
        CAUSE_UNENROLLED_AUTHOR_STRICT
    );
    // #2488 — an un-erasable row (the receiver could not RESOLVE the target
    // row's namespace, so the federated-delete scope gate failed closed) is
    // its own closed-set label. Distinct from a scope refusal: the peer's
    // config is fine and the remedy lives at the RECEIVER's storage.
    assert_eq!(
        classify_quarantine_cause(
            "sync_push: refusing federated deletion (namespace_probe_unresolvable)"
        ),
        CAUSE_NAMESPACE_PROBE_UNRESOLVABLE
    );
    assert_eq!(
        classify_quarantine_cause("connection reset by peer"),
        "other"
    );
    // #2341 — a peer-2xx-but-unsupported_on_postgres non-ack reason is
    // structurally permanent for that peer, not "other".
    assert_eq!(
        classify_quarantine_cause(
            "peer 2xx but 1 item(s) unsupported_on_postgres (not applied on this peer)"
        ),
        "permanent"
    );
}

/// #2360 — the `mark_dlq_row_replayed` CAS contract the `replay_once` Ack
/// arm relies on: a mark whose `expected_attempt_count` no longer matches
/// the persisted row is a 0-row no-op (`Ok(false)`, row left pending); a
/// matching mark clears it (`Ok(true)`).
#[tokio::test]
async fn mark_dlq_row_replayed_is_attempt_count_guarded_2360() {
    let sink = MockSink::default();
    sink.rows.lock().unwrap().push(row(9, "peer-0", 1));

    // Stale snapshot (expected=2 while the live row is at 1) → no-op.
    assert!(
        !sink.mark_dlq_row_replayed(9, 2).await.unwrap(),
        "stale-snapshot mark must not clear"
    );
    assert!(
        sink.marked_replayed.lock().unwrap().is_empty(),
        "no row marked under a stale snapshot"
    );

    // Matching snapshot (expected=1) → clears the row.
    assert!(
        sink.mark_dlq_row_replayed(9, 1).await.unwrap(),
        "matching-snapshot mark clears"
    );
    assert_eq!(sink.marked_replayed.lock().unwrap().as_slice(), &[9]);
}

// ----- #2716 (CB-12) erasure restore-race + silent-cancel guards -----

const TS_OLD: &str = "2026-01-01T00:00:00+00:00";
const TS_MID: &str = "2026-06-01T00:00:00+00:00";
const TS_NEW: &str = "2026-12-01T00:00:00+00:00";

fn erasure_payload(mem: &str) -> serde_json::Value {
    serde_json::json!({"memories": [], "deletions": [mem], "dry_run": false})
}

fn sentinel_row(id: i64, mem: &str, failed_at: &str) -> FederationPushDlqRow {
    FederationPushDlqRow {
        id,
        memory_id: mem.to_string(),
        peer_id: crate::erasure_outbox::ALL_PEERS_SENTINEL_PEER_ID.to_string(),
        payload_json: erasure_payload(mem),
        attempt_count: 1,
        last_error: "queued".to_string(),
        failed_at: failed_at.to_string(),
    }
}

fn delete_row(id: i64, mem: &str, peer_id: &str, failed_at: &str) -> FederationPushDlqRow {
    FederationPushDlqRow {
        id,
        memory_id: mem.to_string(),
        peer_id: peer_id.to_string(),
        payload_json: erasure_payload(mem),
        attempt_count: 0,
        last_error: String::new(),
        failed_at: failed_at.to_string(),
    }
}

/// #2716 F10 — an LWW RESURRECTION (a live row whose `updated_at`
/// PRE-dates the erasure) must NOT silently cancel the erasure: the
/// sentinel EXPANDS and the delete fans out. This is the defect —
/// pre-#2716 any live row cancelled the erasure mesh-wide.
#[tokio::test]
async fn erasure_sentinel_over_lww_resurrection_proceeds_2716() {
    let sink = MockSink::default();
    sink.rows
        .lock()
        .unwrap()
        .push(sentinel_row(1, "mem-x", TS_MID));
    // Resurrection: live, but with an OLDER updated_at (the peer's
    // pre-delete value re-delivered via catch-up).
    sink.live_rows
        .lock()
        .unwrap()
        .push(("mem-x".to_string(), TS_OLD.to_string()));
    let cfg = cfg_with_peer("peer-0", "https://127.0.0.1:1/api/v1/sync/push");
    replay_once(&cfg, &sink).await;
    assert_eq!(
        sink.expanded.lock().unwrap().len(),
        1,
        "#2716 F10: a resurrection OLDER than the erasure must NOT cancel it — the \
         sentinel must EXPAND (fan the delete out to peers)"
    );
}

/// #2716 — an AUTHORIZED restore (a live row whose `updated_at`
/// POST-dates the erasure) correctly SUPERSEDES the erasure (no
/// fan-out) — the F9/#2666 fail-safe direction, preserved.
#[tokio::test]
async fn erasure_sentinel_over_authorized_restore_supersedes_2716() {
    let sink = MockSink::default();
    sink.rows
        .lock()
        .unwrap()
        .push(sentinel_row(1, "mem-x", TS_MID));
    sink.live_rows
        .lock()
        .unwrap()
        .push(("mem-x".to_string(), TS_NEW.to_string()));
    let cfg = cfg_with_peer("peer-0", "https://127.0.0.1:1/api/v1/sync/push");
    replay_once(&cfg, &sink).await;
    assert!(
        sink.expanded.lock().unwrap().is_empty(),
        "#2716: an authorized restore NEWER than the erasure must SUPERSEDE — no fan-out"
    );
    assert!(
        sink.rows.lock().unwrap().is_empty(),
        "#2716: the superseded sentinel is cleared, not retried forever"
    );
}

/// #2716 F9 — a pending per-peer DELETE that replays AFTER an
/// authorized restore (live row newer than the erasure) must be
/// SUPERSEDED on the POST path — NEVER sent to the peer (it would
/// destroy the just-restored replica, #2666). This is the race the
/// pre-#2716 replay path (no re-check) left open.
#[tokio::test]
async fn pending_delete_superseded_by_restore_is_not_posted_2716() {
    let sink = MockSink::default();
    sink.rows
        .lock()
        .unwrap()
        .push(delete_row(7, "mem-x", "peer-0", TS_MID));
    sink.live_rows
        .lock()
        .unwrap()
        .push(("mem-x".to_string(), TS_NEW.to_string()));
    // Dead peer URL: if the guard failed to fire, post_once would run
    // and the row would be BUMPED (a delivery failure) — the asserts
    // catch that regression directly.
    let cfg = cfg_with_peer("peer-0", "https://127.0.0.1:1/api/v1/sync/push");
    replay_once(&cfg, &sink).await;
    assert_eq!(
        sink.marked_replayed.lock().unwrap().as_slice(),
        &[7],
        "#2716 F9: a delete superseded by a restore must be CLEARED, not POSTed"
    );
    assert!(
        sink.bumped.lock().unwrap().is_empty(),
        "#2716 F9: the superseded delete must NOT reach post_once (no attempt bump)"
    );
}

/// #2716 F9 — the guard does NOT over-supersede: a pending delete for
/// an id that is NOT live locally still POSTs (and bumps on failure),
/// so a legitimate erasure keeps propagating.
#[tokio::test]
async fn pending_delete_for_absent_row_still_posts_2716() {
    let sink = MockSink::default();
    sink.rows
        .lock()
        .unwrap()
        .push(delete_row(7, "mem-gone", "peer-0", TS_MID));
    // live_rows empty → the id is not live → not superseded.
    let cfg = cfg_with_peer("peer-0", "https://127.0.0.1:1/api/v1/sync/push");
    replay_once(&cfg, &sink).await;
    assert!(
        sink.marked_replayed.lock().unwrap().is_empty(),
        "#2716: an absent (truly-erased) row is never superseded"
    );
    assert!(
        !sink.bumped.lock().unwrap().is_empty(),
        "#2716: the delete reached post_once and bumped on the failed POST"
    );
}

/// #2716 — the pure comparator: instant (not lexical) `>=` ordering,
/// and FAIL-SAFE (supersede → preserve data) on any unparseable input.
#[test]
fn restore_supersedes_is_fail_safe_and_instant_ordered_2716() {
    assert!(
        super::restore_supersedes(TS_NEW, TS_MID),
        "newer supersedes"
    );
    assert!(
        super::restore_supersedes(TS_MID, TS_MID),
        ">=: an equal instant supersedes"
    );
    assert!(
        !super::restore_supersedes(TS_OLD, TS_MID),
        "an older live row does NOT supersede (erasure proceeds)"
    );
    assert!(
        super::restore_supersedes("not-a-timestamp", TS_MID),
        "unparseable live updated_at → fail-safe SUPERSEDE (preserve data)"
    );
    assert!(
        super::restore_supersedes(TS_OLD, "garbage"),
        "unparseable failed_at → fail-safe SUPERSEDE (preserve data)"
    );
}

// ----- #8744 delete-wins: erased-id guard on the replay POST path -----

fn store_payload(mems: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "memories": mems.iter().map(|m| serde_json::json!({"id": m, "title": m, "namespace": "default"})).collect::<Vec<_>>(),
        "embeddings": mems.iter().map(|m| serde_json::json!({"memory_id": m, "vector": [0.5]})).collect::<Vec<_>>(),
        "dry_run": false,
    })
}

fn store_row(id: i64, mems: &[&str]) -> FederationPushDlqRow {
    FederationPushDlqRow {
        id,
        memory_id: mems[0].to_string(),
        peer_id: "peer-0".to_string(),
        payload_json: store_payload(mems),
        attempt_count: 1,
        last_error: String::new(),
        failed_at: TS_MID.to_string(),
    }
}

/// #8744 W1 — a store row taken into the batch BEFORE its delete
/// committed (the delete purges the table row, not this snapshot) must be
/// CLEARED at send time, never POSTed: posting it re-creates the deleted
/// row on the peer.
#[tokio::test]
async fn store_row_for_erased_id_is_cleared_not_posted_8744() {
    let sink = MockSink::default();
    sink.rows.lock().unwrap().push(store_row(11, &["mem-x"]));
    sink.erased.lock().unwrap().push("mem-x".to_string());
    let cfg = cfg_with_peer("peer-0", "https://127.0.0.1:1/api/v1/sync/push");
    replay_once(&cfg, &sink).await;
    assert_eq!(
        sink.marked_replayed.lock().unwrap().as_slice(),
        &[11],
        "#8744 W1: a store body for an erased id must be cleared"
    );
    assert!(
        sink.bumped.lock().unwrap().is_empty(),
        "#8744 W1: the erased store body must NOT reach post_once (no attempt bump)"
    );
}

/// #8744 — the guard is fail-SAFE: a tombstone read error leaves the row
/// unsent this tick (not cleared, not posted, no attempt burned).
#[tokio::test]
async fn erased_guard_read_error_leaves_row_unsent_8744() {
    let sink = MockSink {
        erased_should_err: true,
        ..MockSink::default()
    };
    sink.rows.lock().unwrap().push(store_row(12, &["mem-y"]));
    let cfg = cfg_with_peer("peer-0", "https://127.0.0.1:1/api/v1/sync/push");
    replay_once(&cfg, &sink).await;
    assert!(
        sink.marked_replayed.lock().unwrap().is_empty(),
        "#8744: a read error must not clear the row"
    );
    assert!(
        sink.bumped.lock().unwrap().is_empty(),
        "#8744: a read error must not POST the row (fail-safe)"
    );
}

/// #8744 — no over-reach: a store row whose ids are NOT erased still
/// posts (and bumps on the refused TCP connect), and so does a row with
/// one erased and one live memory (the live one keeps propagating).
#[tokio::test]
async fn store_row_without_erased_id_still_posts_8744() {
    for (row_id, mems, erased) in [
        (13_i64, vec!["mem-live"], vec![]),
        (14_i64, vec!["mem-gone", "mem-live"], vec!["mem-gone"]),
    ] {
        let sink = MockSink::default();
        sink.rows.lock().unwrap().push(store_row(row_id, &mems));
        sink.erased
            .lock()
            .unwrap()
            .extend(erased.iter().map(|s| (*s).to_string()));
        let cfg = cfg_with_peer("peer-0", "https://127.0.0.1:1/api/v1/sync/push");
        replay_once(&cfg, &sink).await;
        assert!(
            sink.marked_replayed.lock().unwrap().is_empty(),
            "#8744: row {row_id} has a live memory and must not be cleared"
        );
        assert_eq!(
            sink.bumped.lock().unwrap().len(),
            1,
            "#8744: row {row_id} must reach post_once"
        );
    }
}

/// #8744 — the strip table: every shape of push body against every
/// erased set, with the exact expected outcome.
#[test]
fn strip_erased_memories_table_8744() {
    use super::{ErasedStrip, strip_erased_memories};
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
    // Nothing erased → unchanged.
    assert_eq!(
        strip_erased_memories(&store_payload(&["a"]), &[]),
        ErasedStrip::Unchanged
    );
    // Erased id not in the body → unchanged.
    assert_eq!(
        strip_erased_memories(&store_payload(&["a"]), &s(&["z"])),
        ErasedStrip::Unchanged
    );
    // Every memory erased, no other work → AllErased.
    assert_eq!(
        strip_erased_memories(&store_payload(&["a", "b"]), &s(&["a", "b"])),
        ErasedStrip::AllErased
    );
    // Partial: the live memory and ITS embedding stay, the erased go.
    let ErasedStrip::Stripped(body) =
        strip_erased_memories(&store_payload(&["a", "b"]), &s(&["a"]))
    else {
        panic!("partial erase must strip");
    };
    assert_eq!(body["memories"].as_array().map(Vec::len), Some(1));
    assert_eq!(body["memories"][0]["id"], "b");
    assert_eq!(body["embeddings"].as_array().map(Vec::len), Some(1));
    assert_eq!(body["embeddings"][0]["memory_id"], "b");
    // Every memory erased but other lanes carry work → Stripped, kept.
    for lane in super::NON_MEMORY_PUSH_ARRAYS {
        let mut p = store_payload(&["a"]);
        p[lane] = serde_json::json!(["other"]);
        let ErasedStrip::Stripped(body) = strip_erased_memories(&p, &s(&["a"])) else {
            panic!("{lane}: other work must keep the body");
        };
        assert_eq!(body["memories"].as_array().map(Vec::len), Some(0));
        assert_eq!(body[lane][0], "other");
    }
    // A body without memories[] (delete / link) → unchanged.
    assert_eq!(
        strip_erased_memories(&erasure_payload("a"), &s(&["a"])),
        ErasedStrip::Unchanged
    );
    assert!(super::ERASED_STORE_ROW_REASON.contains("#8744"));
}

/// #8744 — size and time bound: the strip is linear (one hash set), so a
/// body of [`STRIP_BOUND_MEMORIES`] memories with half erased finishes
/// well inside [`STRIP_BOUND_CEILING`] (a quadratic scan would not).
#[test]
fn strip_erased_memories_is_linear_at_100k_8744() {
    use super::{ErasedStrip, strip_erased_memories};
    const STRIP_BOUND_MEMORIES: usize = 100_000;
    const STRIP_BOUND_CEILING: Duration = Duration::from_secs(5);
    let ids: Vec<String> = (0..STRIP_BOUND_MEMORIES).map(|i| format!("m{i}")).collect();
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let payload = store_payload(&refs);
    let erased: Vec<String> = ids.iter().step_by(2).cloned().collect();
    let start = std::time::Instant::now();
    let out = strip_erased_memories(&payload, &erased);
    let took = start.elapsed();
    let ErasedStrip::Stripped(body) = out else {
        panic!("half erased must strip");
    };
    assert_eq!(
        body["memories"].as_array().map(Vec::len),
        Some(STRIP_BOUND_MEMORIES / 2)
    );
    assert!(
        took < STRIP_BOUND_CEILING,
        "#8744: strip of {STRIP_BOUND_MEMORIES} took {took:?}"
    );
}

#[tokio::test]
async fn perf_p0_2_dead_peer_does_not_starve_healthy_peer_in_sqlite_dlq() {
    use super::SqliteDlqSink;
    let dir = tempfile::TempDir::new().expect("scratch tempdir");
    let db_path = dir.path().join("dlq-fair.db");
    let conn = crate::storage::open(&db_path).expect("open sqlite");
    let db: crate::db_handle::Db = std::sync::Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path,
        crate::config::ResolvedTtl::default(),
        false,
    )));
    let sink = SqliteDlqSink::new(db).await.expect("sqlite dlq sink");
    for i in 0..30 {
        sink.enqueue_push_failure(
            &format!("dead-{i}"),
            "peer-dead",
            &store_payload(&[&format!("dead-{i}")]),
            "timeout",
        )
        .await
        .expect("enqueue dead");
    }
    for i in 0..10 {
        sink.enqueue_push_failure(
            &format!("healthy-{i}"),
            "peer-healthy",
            &store_payload(&[&format!("healthy-{i}")]),
            "timeout",
        )
        .await
        .expect("enqueue healthy");
    }
    let taken = sink.take_pending_dlq_rows(20).await.expect("take 20");
    let healthy_count = taken.iter().filter(|r| r.peer_id == "peer-healthy").count();
    let dead_count = taken.iter().filter(|r| r.peer_id == "peer-dead").count();
    assert_eq!(taken.len(), 20);
    assert!(
        healthy_count >= 10,
        "PERF-P0-2: dead peer starved healthy peer (dead={dead_count}, healthy={healthy_count})"
    );
}

#[tokio::test]
async fn perf_p0_2_bump_dlq_attempt_emits_quarantine_metric_at_ceiling() {
    use super::SqliteDlqSink;
    let dir = tempfile::TempDir::new().expect("scratch tempdir");
    let db_path = dir.path().join("dlq-quarantine.db");
    let conn = crate::storage::open(&db_path).expect("open sqlite");
    let db: crate::db_handle::Db = std::sync::Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.clone(),
        crate::config::ResolvedTtl::default(),
        false,
    )));
    let sink = SqliteDlqSink::new(db).await.expect("sqlite dlq sink");
    sink.enqueue_push_failure("mem-q1", "peer-q", &store_payload(&["mem-q1"]), "http 400")
        .await
        .expect("enqueue");
    {
        let c = crate::storage::open(&db_path).expect("reopen");
        c.execute(
            "UPDATE federation_push_dlq SET attempt_count = ?1 WHERE memory_id = 'mem-q1'",
            rusqlite::params![MAX_REPLAY_ATTEMPTS - 1],
        )
        .expect("set attempt_count");
    }
    let rows = sink.take_pending_dlq_rows(10).await.expect("take");
    assert_eq!(rows.len(), 1);
    let before = crate::metrics::registry()
        .federation_push_dlq_quarantined
        .get();
    sink.bump_dlq_attempt(
        rows[0].id,
        &crate::dlq_class::DlqErrorClass::Permanent.stamp("http 400"),
    )
    .await
    .expect("bump");
    let after = crate::metrics::registry()
        .federation_push_dlq_quarantined
        .get();
    assert!(
        after > before,
        "PERF-P0-2: bump_dlq_attempt crossing MAX_REPLAY_ATTEMPTS must emit federation_push_dlq_quarantined (before={before}, after={after})"
    );
}

#[tokio::test]
async fn perf_p0_2_concurrent_replay_short_circuits_dead_peer_and_drains_healthy() {
    use super::{PeerBackoffTracker, SqliteDlqSink, replay_once_with_backoff};
    use axum::{Router, http::StatusCode, routing::post};
    use std::sync::Arc;

    let dead_hits = Arc::new(AtomicUsize::new(0));
    let healthy_hits = Arc::new(AtomicUsize::new(0));
    let dh = Arc::clone(&dead_hits);
    let hh = Arc::clone(&healthy_hits);

    let dead_app = Router::new().route(
        "/api/v1/sync/push",
        post(move || {
            let dh = Arc::clone(&dh);
            async move {
                dh.fetch_add(1, Ordering::SeqCst);
                StatusCode::SERVICE_UNAVAILABLE
            }
        }),
    );
    let healthy_app = Router::new().route(
        "/api/v1/sync/push",
        post(move || {
            let hh = Arc::clone(&hh);
            async move {
                hh.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    axum::Json(serde_json::json!({"applied": 1})),
                )
            }
        }),
    );

    let l_dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_dead = l_dead.local_addr().unwrap();
    let srv_dead = tokio::spawn(async move {
        let _ = axum::serve(l_dead, dead_app).await;
    });
    let l_healthy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_healthy = l_healthy.local_addr().unwrap();
    let srv_healthy = tokio::spawn(async move {
        let _ = axum::serve(l_healthy, healthy_app).await;
    });

    let dir = tempfile::TempDir::new().expect("scratch tempdir");
    let db_path = dir.path().join("dlq-concurrent.db");
    let conn = crate::storage::open(&db_path).expect("open");
    let db: crate::db_handle::Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path,
        crate::config::ResolvedTtl::default(),
        false,
    )));
    let sink = SqliteDlqSink::new(db).await.expect("sink");

    for i in 0..8 {
        sink.enqueue_push_failure(
            &format!("d-{i}"),
            "peer-dead",
            &store_payload(&[&format!("d-{i}")]),
            "http 503",
        )
        .await
        .expect("enqueue dead");
        sink.enqueue_push_failure(
            &format!("h-{i}"),
            "peer-healthy",
            &store_payload(&[&format!("h-{i}")]),
            "timeout",
        )
        .await
        .expect("enqueue healthy");
    }

    // #3515 — DLQ replay egress consults the process-global governance pre-action
    // hook; install the default test hook so isolated runs aren't refused before
    // reaching the local peer mocks.
    crate::governance::wire_check::ensure_installed_for_test();
    let cfg = FederationConfig {
        policy: QuorumPolicy::new(3, 2, Duration::from_secs(2), Duration::from_secs(5)).unwrap(),
        peers: vec![
            PeerEndpoint {
                id: "peer-dead".to_string(),
                sync_push_url: format!("http://{addr_dead}/api/v1/sync/push"),
                outbound_scope: crate::outbound_scope::PeerOutboundScope::all_explicit(),
            },
            PeerEndpoint {
                id: "peer-healthy".to_string(),
                sync_push_url: format!("http://{addr_healthy}/api/v1/sync/push"),
                outbound_scope: crate::outbound_scope::PeerOutboundScope::all_explicit(),
            },
        ],
        client: reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap(),
        sender_agent_id: "ai:leader".to_string(),
        api_key: None,
        signing_key: None,
        dlq_sink: None,
    };

    let backoff = PeerBackoffTracker::new(Duration::from_secs(30), Duration::from_secs(300));
    let stats = replay_once_with_backoff(&cfg, &sink, &backoff).await;
    assert_eq!(stats.acked, 8, "all 8 healthy rows must drain");
    assert_eq!(
        healthy_hits.load(Ordering::SeqCst),
        8,
        "healthy peer must receive all 8 rows"
    );
    assert_eq!(
        dead_hits.load(Ordering::SeqCst),
        1,
        "dead peer must short-circuit after 1st 503 instead of hammering all 8 rows"
    );
    assert!(backoff.is_backed_off("peer-dead", std::time::Instant::now()));
    assert!(!backoff.is_backed_off("peer-healthy", std::time::Instant::now()));

    // Second pass while dead peer is backed off sends 0 requests to dead peer.
    let _ = replay_once_with_backoff(&cfg, &sink, &backoff).await;
    assert_eq!(
        dead_hits.load(Ordering::SeqCst),
        1,
        "backed-off dead peer must receive 0 requests on subsequent tick"
    );

    srv_dead.abort();
    srv_healthy.abort();
}

#[test]
fn perf_p0_2_backoff_exponential_progression_and_drain_predicate() {
    use super::{PeerBackoffTracker, ReplayPassStats};
    let tracker = PeerBackoffTracker::new(Duration::from_secs(5), Duration::from_secs(20));
    let now = std::time::Instant::now();
    assert_eq!(tracker.record_failure("p1", now), Duration::from_secs(5));
    // Calling backed_off_peers after the 5s window expires MUST NOT wipe the
    // failure counter — the next failure must escalate to 10s, then 20s (#10830).
    let after_first = now + Duration::from_secs(6);
    assert!(
        tracker.backed_off_peers(after_first).is_empty(),
        "expired window must not exclude peer"
    );
    assert_eq!(
        tracker.record_failure("p1", after_first),
        Duration::from_secs(10)
    );
    let after_second = after_first + Duration::from_secs(11);
    assert!(tracker.backed_off_peers(after_second).is_empty());
    assert_eq!(
        tracker.record_failure("p1", after_second),
        Duration::from_secs(20)
    );
    let after_third = after_second + Duration::from_secs(21);
    assert!(tracker.backed_off_peers(after_third).is_empty());
    assert_eq!(
        tracker.record_failure("p1", after_third),
        Duration::from_secs(20)
    );
    tracker.record_success("p1");
    assert!(!tracker.is_backed_off("p1", after_third));
    // After success, failure count resets to base (5s).
    assert_eq!(
        tracker.record_failure("p1", after_third),
        Duration::from_secs(5)
    );

    assert!(
        ReplayPassStats {
            taken: 64,
            acked: 1,
            batch_limit: 64,
        }
        .should_continue_draining()
    );
    assert!(
        !ReplayPassStats {
            taken: 63,
            acked: 63,
            batch_limit: 64,
        }
        .should_continue_draining()
    );
    assert!(
        !ReplayPassStats {
            taken: 64,
            acked: 0,
            batch_limit: 64,
        }
        .should_continue_draining()
    );
}

#[test]
fn dist_p1_3_restore_supersedes_rejects_far_future_local_restored_at() {
    let now = chrono::DateTime::parse_from_rfc3339("2026-06-02T12:00:00+00:00")
        .expect("now")
        .with_timezone(&chrono::Utc);
    let erasure_failed_at = "2026-06-02T11:00:00+00:00";
    let tombstoned_at = Some("2026-06-02T11:00:00+00:00");
    // Sane local restore after erasure supersedes.
    assert!(super::erased::restore_supersedes_with_epoch(
        "2026-06-02T11:30:00+00:00",
        erasure_failed_at,
        Some("2026-06-02T11:30:00+00:00"),
        tombstoned_at,
        now,
    ));
    // Far-future local_restored_at (> now + PULL_CURSOR_FUTURE_SKEW_SECS) must NOT supersede.
    assert!(!super::erased::restore_supersedes_with_epoch(
        "2026-06-02T11:30:00+00:00",
        erasure_failed_at,
        Some("2099-01-01T00:00:00+00:00"),
        tombstoned_at,
        now,
    ));
}

#[test]
fn nhi_p1_6_pull_lineage_capped_and_rejection_records_reputation_violation() {
    let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open");
    let agent = "agent-pull-lineage-nit";
    crate::db::register_agent(&conn, agent, "worker", &[]).expect("reg");
    let kp = crate::identity::keypair::generate(agent).expect("kp");
    let rec0 = crate::identity::lineage::LineageRecord::genesis(
        agent,
        &kp.public_base64(),
        None,
        "2026-06-01T00:00:00+00:00",
    );
    let sig0 = crate::identity::sign::sign_succession(&kp, &rec0.to_signable()).expect("sig");
    let wire0 = crate::identity::lineage::WireLineageRecord::from_record(&rec0, &sig0, None);
    let body = serde_json::json!({
        "limit": 1,
        "lineage_records": [wire0.clone(), wire0.clone(), wire0.clone()]
    });
    let extracted = crate::receive::helpers::extract_pulled_lineage_records(&body);
    assert_eq!(
        extracted.len(),
        1,
        "must cap pulled lineage to catchup_page_limit"
    );

    // Unanchored genesis is rejected and must record a ForgedSignature violation against peer.
    let rep_peer = "peer-pull-lineage-nit-test";
    let before = crate::peer_reputation::global_peer_reputation().violation_count_at(
        rep_peer,
        std::time::Instant::now(),
        Duration::from_secs(3600),
    );
    let _ = crate::receive::helpers::apply_pulled_lineage_sqlite(&conn, rep_peer, &[&wire0], false);
    let after = crate::peer_reputation::global_peer_reputation().violation_count_at(
        rep_peer,
        std::time::Instant::now(),
        Duration::from_secs(3600),
    );
    assert_eq!(after, before + 1);
}
