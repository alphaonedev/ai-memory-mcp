// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic Federation Push-DLQ contract and pure helper primitives
//! (`#10830` `ARCH-05`).
//!
//! Lifted to L3a (`ai-memory-sal`) so concrete storage adapters
//! (`ai-memory-store-postgres::push_dlq::PostgresDlqSink`,
//! `ai-memory-federation::push_dlq::SqliteDlqSink`) implement
//! [`FederationDlqSink`] directly at their proper layer without `sqlx` or
//! `PostgresStore` leaking into L4a `ai-memory-federation`.

use std::collections::BTreeMap;

/// Per-peer DLQ backlog as read from the sink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerDlqBacklog {
    /// `federation_push_dlq.peer_id`.
    pub peer_id: String,
    /// Pending rows for the peer.
    pub pending: i64,
    /// Unix seconds of the oldest pending row's `failed_at`, when parseable.
    pub oldest_failed_unix: Option<i64>,
}

/// A single pending DLQ row, surfaced to the replay worker.
#[derive(Debug, Clone)]
pub struct FederationPushDlqRow {
    pub id: i64,
    pub memory_id: String,
    pub peer_id: String,
    pub payload_json: serde_json::Value,
    pub attempt_count: i32,
    pub last_error: String,
    pub failed_at: String,
}

/// Outcome of one erasure-outbox sentinel expansion (#2446).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentinelExpansion {
    /// The sentinel was expanded into `n` per-peer rows and cleared.
    Expanded(u64),
    /// The memory id is LIVE again locally — a legitimate restore superseded
    /// the queued erasure, so NO delete was fanned out and the sentinel was cleared.
    SupersededByLiveRow,
    /// A concurrent writer changed the row between take-time and now; the
    /// sentinel is left pending for the next tick.
    Contended,
}

/// Abstract dead-letter-queue interface backing the `federation_push_dlq` table.
#[async_trait::async_trait]
pub trait FederationDlqSink: Send + Sync {
    async fn enqueue_push_failure(
        &self,
        memory_id: &str,
        peer_id: &str,
        payload_json: &serde_json::Value,
        last_error: &str,
    ) -> Result<(), String>;

    async fn take_pending_dlq_rows(
        &self,
        limit: usize,
    ) -> Result<Vec<FederationPushDlqRow>, String>;

    async fn take_pending_dlq_rows_excluding_peers(
        &self,
        limit: usize,
        excluded_peers: &[String],
    ) -> Result<Vec<FederationPushDlqRow>, String> {
        let rows = self.take_pending_dlq_rows(limit).await?;
        if excluded_peers.is_empty() {
            return Ok(rows);
        }
        Ok(rows
            .into_iter()
            .filter(|r| !excluded_peers.iter().any(|p| p == &r.peer_id))
            .collect())
    }

    async fn mark_dlq_row_replayed(
        &self,
        id: i64,
        expected_attempt_count: i32,
    ) -> Result<bool, String>;

    async fn mark_dlq_rows_replayed_batch(&self, rows: &[(i64, i32)]) -> Result<Vec<i64>, String> {
        let mut marked = Vec::with_capacity(rows.len());
        for &(id, expected) in rows {
            if self.mark_dlq_row_replayed(id, expected).await? {
                marked.push(id);
            }
        }
        Ok(marked)
    }

    async fn bump_dlq_attempt(&self, id: i64, last_error: &str) -> Result<(), String>;

    async fn quarantine_dlq_row(&self, id: i64, last_error: &str) -> anyhow::Result<()>;

    async fn pending_dlq_count(&self) -> Result<i64, String>;

    async fn pending_dlq_backlog_by_peer(&self) -> Result<Vec<PeerDlqBacklog>, String> {
        Err("per-peer backlog is not measured by this DLQ sink".to_string())
    }

    async fn note_dlq_throttled(&self, id: i64, last_error: &str) -> Result<(), String>;

    async fn reset_throttled_quarantine(&self) -> Result<u64, String>;

    async fn redrive_out_of_scope_quarantine(&self, stamped_prefix: &str) -> Result<u64, String>;

    async fn expand_erasure_sentinel(
        &self,
        row_id: i64,
        expected_attempt_count: i32,
        memory_id: &str,
        peer_ids: &[String],
        per_peer_payload: &serde_json::Value,
        per_peer_last_error: &str,
    ) -> Result<SentinelExpansion, String>;

    async fn erasure_delete_superseded_by_restore(
        &self,
        memory_id: &str,
        erasure_failed_at: &str,
    ) -> Result<bool, String>;

    async fn erased_memory_ids(&self, memory_ids: &[String]) -> Result<Vec<String>, String>;

    async fn prune_replayed_dlq_rows(
        &self,
        older_than: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, String> {
        let _ = older_than;
        Ok(0)
    }
}

/// Quarantine threshold for DLQ rows (#1032).
pub const MAX_REPLAY_ATTEMPTS: i32 = 100;

/// Maximum pending non-delete rows per peer (#9996).
pub const MAX_PENDING_DLQ_ROWS_PER_PEER: i64 = 50_000;

/// Error text of an enqueue refused by [`MAX_PENDING_DLQ_ROWS_PER_PEER`].
pub const REASON_DLQ_PEER_CAP: &str = "push DLQ: per-peer pending-row cap reached";

/// Maximum acknowledged push-DLQ rows pruned in one replay tick (#9624).
pub const REPLAYED_DLQ_PRUNE_BATCH_LIMIT: usize = 1024;

/// Retention window for acknowledged push-DLQ rows (7 days, #9624).
pub const REPLAYED_DLQ_RETENTION_SECS: i64 = crate::SECS_PER_WEEK;

/// Quarantine cause label for outbound-scope refusals (#9996).
pub const CAUSE_OUTBOUND_SCOPE: &str = "outbound_scope";

/// Future skew ceiling shared with federation pull cursor (#10830 `DIST-P1-3`).
pub const PULL_CURSOR_FUTURE_SKEW_SECS: i64 = 300;

/// Tracing target for push-DLQ events.
pub const PUSH_DLQ_TRACE_TARGET: &str = "federation::push_dlq";

/// Anchored `LIKE` pattern matching a THROTTLE-classed row (#2672).
pub const SQL_LIKE_CLASS_THROTTLE: &str = "[ai-memory:class=throttle]%";

/// Anchored `LIKE` pattern matching ANY tagged row (#2672).
pub const SQL_LIKE_ANY_CLASS_TAG: &str = "[ai-memory:class=%";

/// Reason a pending store body for a locally erased id is cleared (#8744).
pub const ERASED_STORE_ROW_REASON: &str = "pending store body names a memory id that is erased \
     locally (forget-tombstone present); not sent, so the delete cannot be undone on the peer (#8744)";

/// What is left of a push body once every erased memory is removed (#8744).
#[derive(Debug, Clone, PartialEq)]
pub enum ErasedStrip {
    /// No erased memory in the body; send it as is.
    Unchanged,
    /// Some memories were erased; send the remaining body.
    Stripped(serde_json::Value),
    /// Nothing sendable is left; clear the row without a POST.
    AllErased,
}

/// Decide whether a LIVE row's `updated_at` supersedes a queued erasure's
/// `failed_at`, comparing them as parsed RFC3339 instants (#2716).
#[must_use]
pub fn restore_supersedes(live_updated_at: &str, erasure_failed_at: &str) -> bool {
    match (
        chrono::DateTime::parse_from_rfc3339(live_updated_at),
        chrono::DateTime::parse_from_rfc3339(erasure_failed_at),
    ) {
        (Ok(live), Ok(failed)) => live >= failed,
        _ => true,
    }
}

/// Epoch-aware restore-supersede check (#10830 `DIST-P1-3` / `#2716`).
#[must_use]
pub fn restore_supersedes_with_epoch(
    live_updated_at: &str,
    erasure_failed_at: &str,
    local_restored_at: Option<&str>,
    tombstoned_at: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    let max_sane = now + chrono::Duration::seconds(PULL_CURSOR_FUTURE_SKEW_SECS);
    if let Some(restored) = local_restored_at {
        let Ok(r) = chrono::DateTime::parse_from_rfc3339(restored) else {
            return false;
        };
        if r.with_timezone(&chrono::Utc) > max_sane {
            return false;
        }
        let after_erasure =
            chrono::DateTime::parse_from_rfc3339(erasure_failed_at).is_ok_and(|f| r >= f);
        let after_tombstone = tombstoned_at
            .is_none_or(|t| chrono::DateTime::parse_from_rfc3339(t).is_ok_and(|ts| r >= ts));
        return after_erasure && after_tombstone;
    }
    if tombstoned_at.is_some() {
        return false;
    }
    if chrono::DateTime::parse_from_rfc3339(live_updated_at)
        .is_ok_and(|live| live.with_timezone(&chrono::Utc) > max_sane)
    {
        return false;
    }
    restore_supersedes(live_updated_at, erasure_failed_at)
}

/// Returns `true` when the DLQ payload carries a non-empty `deletions` array.
#[must_use]
pub fn payload_is_delete(payload: &serde_json::Value) -> bool {
    payload
        .get("deletions")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|d| !d.is_empty())
}

/// Returns all `memories[].id` strings carried by a push payload.
#[must_use]
pub fn payload_memory_ids(payload: &serde_json::Value) -> Vec<String> {
    payload
        .get("memories")
        .and_then(serde_json::Value::as_array)
        .map(|mems| {
            mems.iter()
                .filter_map(|m| m.get("id").and_then(serde_json::Value::as_str))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Log the canonical WARN when an enqueue is skipped because all memories are erased.
pub fn warn_enqueue_erased_skip(memory_id: &str, peer_id: &str) {
    tracing::warn!(
        target: PUSH_DLQ_TRACE_TARGET,
        memory_id = %memory_id,
        peer_id = %peer_id,
        "enqueue: {ERASED_STORE_ROW_REASON}",
    );
}

const NON_MEMORY_PUSH_ARRAYS: [&str; 4] = [
    crate::models::layer_consts::LANE_DELETIONS,
    crate::models::layer_consts::LANE_ARCHIVES,
    crate::models::layer_consts::LANE_RESTORES,
    crate::models::layer_consts::LANE_LINKS,
];

/// Remove every `memories[]` entry (and its shipped `embeddings[]` vector)
/// whose id is in `erased` (#8744).
#[must_use]
pub fn strip_erased_memories(payload: &serde_json::Value, erased: &[String]) -> ErasedStrip {
    if erased.is_empty() {
        return ErasedStrip::Unchanged;
    }
    let erased: std::collections::HashSet<&str> = erased.iter().map(String::as_str).collect();
    let mut body = payload.clone();
    let mut stripped_any = false;
    if let Some(arr) = body
        .get_mut("memories")
        .and_then(serde_json::Value::as_array_mut)
    {
        let before = arr.len();
        arr.retain(|m| {
            m.get("id")
                .and_then(serde_json::Value::as_str)
                .is_none_or(|id| !erased.contains(id))
        });
        if arr.len() < before {
            stripped_any = true;
        }
    }
    if !stripped_any {
        return ErasedStrip::Unchanged;
    }
    const FIELD_EMBEDDINGS: &str = "embeddings";
    if let Some(arr) = body
        .get_mut(FIELD_EMBEDDINGS)
        .and_then(serde_json::Value::as_array_mut)
    {
        arr.retain(|e| {
            e.get("memory_id")
                .and_then(serde_json::Value::as_str)
                .is_none_or(|id| !erased.contains(id))
        });
    }
    let has_memories = body
        .get("memories")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let has_other = NON_MEMORY_PUSH_ARRAYS.iter().any(|lane| {
        body.get(*lane)
            .and_then(serde_json::Value::as_array)
            .is_some_and(|a| !a.is_empty())
    });
    if has_memories || has_other {
        ErasedStrip::Stripped(body)
    } else {
        ErasedStrip::AllErased
    }
}

/// Classify a push-DLQ `last_error` string into a bounded Prometheus label (#2672).
#[must_use]
pub fn classify_quarantine_cause(last_error: &str) -> &'static str {
    const CLASS_TAG_OPEN: &str = "[ai-memory:class=";
    const CLASS_TAG_CLOSE: &str = "] ";
    const CAUSE_UNENROLLED_AUTHOR_STRICT: &str = "unenrolled_author_strict";
    const CAUSE_NAMESPACE_PROBE_UNRESOLVABLE: &str = "namespace_probe_unresolvable";

    const CAUSE_UNENROLLED_PEER: &str = "unenrolled_peer";
    const CAUSE_PEER_REMOVED: &str = "peer_removed";

    if let Some(rest) = last_error.strip_prefix(CLASS_TAG_OPEN)
        && let Some((tag, detail)) = rest.split_once(CLASS_TAG_CLOSE)
    {
        if detail.contains(CAUSE_UNENROLLED_AUTHOR_STRICT) {
            return CAUSE_UNENROLLED_AUTHOR_STRICT;
        }
        if detail.contains(CAUSE_NAMESPACE_PROBE_UNRESOLVABLE) {
            return CAUSE_NAMESPACE_PROBE_UNRESOLVABLE;
        }
        if detail.starts_with(CAUSE_OUTBOUND_SCOPE) {
            return CAUSE_OUTBOUND_SCOPE;
        }
        return match tag {
            "throttle" => "quota",
            CAUSE_UNENROLLED_PEER => CAUSE_UNENROLLED_PEER,
            "permanent" | "peer_unsupported" | "peer_refused" => "permanent",
            "id_drift" => "id_drift",
            CAUSE_PEER_REMOVED => CAUSE_PEER_REMOVED,
            _ => "other",
        };
    }
    if last_error.contains("429") {
        "quota"
    } else if last_error.contains(CAUSE_UNENROLLED_AUTHOR_STRICT) {
        CAUSE_UNENROLLED_AUTHOR_STRICT
    } else if last_error.contains(CAUSE_NAMESPACE_PROBE_UNRESOLVABLE) {
        CAUSE_NAMESPACE_PROBE_UNRESOLVABLE
    } else if last_error.contains("401") || last_error.contains("403") {
        CAUSE_UNENROLLED_PEER
    } else if last_error.contains("id_drift") {
        "id_drift"
    } else if last_error.contains("no longer in FederationConfig") {
        CAUSE_PEER_REMOVED
    } else if last_error.contains("400")
        || last_error.contains("422")
        || last_error.contains("signature")
        || last_error.contains("schema")
        || last_error.contains("unsupported_on_postgres")
    {
        "permanent"
    } else {
        "other"
    }
}

/// Process-local bounded counter of per-peer push-DLQ cap refusals (#9996).
pub mod cap {
    use super::BTreeMap;
    pub use crate::models::peer_posture::CapRefusals;

    pub const MAX_CAP_SERIES: usize = 1024;
    pub const MAX_CAP_LABEL_BYTES: usize = 128;
    pub const CAP_OVERFLOW_LABEL: &str = "_overflow";

    static CAP_REFUSALS: std::sync::Mutex<BTreeMap<String, u64>> =
        std::sync::Mutex::new(BTreeMap::new());

    #[must_use]
    pub fn label_of(peer_id: &str) -> &str {
        if peer_id.len() <= MAX_CAP_LABEL_BYTES {
            return peer_id;
        }
        let mut end = MAX_CAP_LABEL_BYTES;
        while !peer_id.is_char_boundary(end) {
            end -= 1;
        }
        &peer_id[..end]
    }

    pub fn record_cap_refusal(peer_id: &str) {
        let mut series = CAP_REFUSALS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut key = label_of(peer_id).to_string();
        if !series.contains_key(&key) && series.len() >= MAX_CAP_SERIES {
            key = CAP_OVERFLOW_LABEL.to_string();
        }
        let total = series.entry(key).or_insert(0);
        *total = total.saturating_add(1);
    }

    #[must_use]
    pub fn cap_refusals() -> Vec<CapRefusals> {
        CAP_REFUSALS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(peer_id, count)| CapRefusals {
                peer_id: peer_id.clone(),
                count: *count,
            })
            .collect()
    }

    #[must_use]
    pub fn cap_refusals_for(peer_id: &str) -> u64 {
        CAP_REFUSALS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(label_of(peer_id))
            .copied()
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct DummySink(Vec<FederationPushDlqRow>);

    #[async_trait::async_trait]
    impl FederationDlqSink for DummySink {
        async fn enqueue_push_failure(
            &self,
            _: &str,
            _: &str,
            _: &serde_json::Value,
            _: &str,
        ) -> Result<(), String> {
            Ok(())
        }
        async fn take_pending_dlq_rows(
            &self,
            _: usize,
        ) -> Result<Vec<FederationPushDlqRow>, String> {
            Ok(self.0.clone())
        }
        async fn mark_dlq_row_replayed(&self, id: i64, expected: i32) -> Result<bool, String> {
            Ok(id == 1 && expected == 0)
        }
        async fn bump_dlq_attempt(&self, _: i64, _: &str) -> Result<(), String> {
            Ok(())
        }
        async fn quarantine_dlq_row(&self, _: i64, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn pending_dlq_count(&self) -> Result<i64, String> {
            Ok(0)
        }
        async fn note_dlq_throttled(&self, _: i64, _: &str) -> Result<(), String> {
            Ok(())
        }
        async fn reset_throttled_quarantine(&self) -> Result<u64, String> {
            Ok(0)
        }
        async fn redrive_out_of_scope_quarantine(&self, _: &str) -> Result<u64, String> {
            Ok(0)
        }
        async fn expand_erasure_sentinel(
            &self,
            _: i64,
            _: i32,
            _: &str,
            _: &[String],
            _: &serde_json::Value,
            _: &str,
        ) -> Result<SentinelExpansion, String> {
            Ok(SentinelExpansion::Contended)
        }
        async fn erasure_delete_superseded_by_restore(
            &self,
            _: &str,
            _: &str,
        ) -> Result<bool, String> {
            Ok(false)
        }
        async fn erased_memory_ids(&self, _: &[String]) -> Result<Vec<String>, String> {
            Ok(Vec::new())
        }
    }

    fn block_on_ready<F: std::future::Future>(fut: F) -> F::Output {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut fut = std::pin::pin!(fut);
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("DummySink future was unexpectedly Pending"),
        }
    }

    #[test]
    fn federation_dlq_pure_helpers_and_defaults_cov() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-30T12:00:00Z")
            .expect("now")
            .with_timezone(&chrono::Utc);
        assert!(restore_supersedes(
            "2026-12-30T12:00:00Z",
            "2026-12-30T11:00:00Z"
        ));
        assert!(!restore_supersedes(
            "2026-12-30T10:00:00Z",
            "2026-12-30T11:00:00Z"
        ));
        assert!(restore_supersedes("not-a-ts", "2026-12-30T11:00:00Z"));

        assert!(restore_supersedes_with_epoch(
            "2026-12-30T11:00:00Z",
            "2026-12-30T10:00:00Z",
            Some("2026-12-30T11:30:00Z"),
            Some("2026-12-30T10:30:00Z"),
            now
        ));
        assert!(!restore_supersedes_with_epoch(
            "2026-12-30T11:00:00Z",
            "2026-12-30T10:00:00Z",
            Some("bad-ts"),
            None,
            now
        ));
        assert!(!restore_supersedes_with_epoch(
            "2026-12-30T11:00:00Z",
            "2026-12-30T10:00:00Z",
            Some("2026-12-30T15:00:00Z"),
            None,
            now
        ));
        assert!(!restore_supersedes_with_epoch(
            "2026-12-30T11:00:00Z",
            "2026-12-30T10:00:00Z",
            None,
            Some("2026-12-30T10:30:00Z"),
            now
        ));
        assert!(!restore_supersedes_with_epoch(
            "2026-12-30T15:00:00Z",
            "2026-12-30T10:00:00Z",
            None,
            None,
            now
        ));
        assert!(restore_supersedes_with_epoch(
            "2026-12-30T11:00:00Z",
            "2026-12-30T10:00:00Z",
            None,
            None,
            now
        ));

        assert!(payload_is_delete(&json!({"deletions": ["m1"]})));
        assert!(!payload_is_delete(&json!({"deletions": []})));
        assert_eq!(
            payload_memory_ids(&json!({"memories": [{"id": "m1"}, {"id": "m2"}]})),
            vec!["m1".to_string(), "m2".to_string()]
        );
        warn_enqueue_erased_skip("m1", "peer-a");

        let body = json!({
            "memories": [{"id": "m1"}, {"id": "m2"}],
            "embeddings": [{"memory_id": "m1"}, {"memory_id": "m2"}],
        });
        assert_eq!(strip_erased_memories(&body, &[]), ErasedStrip::Unchanged);
        assert_eq!(
            strip_erased_memories(&body, &["m9".to_string()]),
            ErasedStrip::Unchanged
        );
        assert!(matches!(
            strip_erased_memories(&body, &["m1".to_string()]),
            ErasedStrip::Stripped(_)
        ));
        assert_eq!(
            strip_erased_memories(&body, &["m1".to_string(), "m2".to_string()]),
            ErasedStrip::AllErased
        );
        let with_links = json!({"memories": [{"id": "m1"}], "links": [{"source_id": "a"}]});
        assert!(matches!(
            strip_erased_memories(&with_links, &["m1".to_string()]),
            ErasedStrip::Stripped(_)
        ));

        for (msg, expected) in [
            (
                "[ai-memory:class=permanent] unenrolled_author_strict fail",
                "unenrolled_author_strict",
            ),
            (
                "[ai-memory:class=permanent] namespace_probe_unresolvable",
                "namespace_probe_unresolvable",
            ),
            (
                "[ai-memory:class=permanent] outbound_scope refused",
                "outbound_scope",
            ),
            ("[ai-memory:class=throttle] slow down", "quota"),
            ("[ai-memory:class=unenrolled_peer] nope", "unenrolled_peer"),
            ("[ai-memory:class=permanent] bad", "permanent"),
            ("[ai-memory:class=id_drift] mismatch", "id_drift"),
            ("[ai-memory:class=peer_removed] gone", "peer_removed"),
            ("[ai-memory:class=weird] other", "other"),
            ("HTTP 429 too many requests", "quota"),
            ("unenrolled_author_strict raw", "unenrolled_author_strict"),
            (
                "namespace_probe_unresolvable raw",
                "namespace_probe_unresolvable",
            ),
            ("HTTP 401 unauthorized", "unenrolled_peer"),
            ("id_drift detected", "id_drift"),
            ("peer no longer in FederationConfig", "peer_removed"),
            ("HTTP 422 signature invalid", "permanent"),
            ("transient timeout", "other"),
        ] {
            assert_eq!(classify_quarantine_cause(msg), expected, "msg={msg}");
        }

        let long_peer = format!("peer-{}", "é".repeat(80));
        assert!(cap::label_of(&long_peer).len() <= cap::MAX_CAP_LABEL_BYTES);
        cap::record_cap_refusal("peer-dlq-cov-1");
        assert!(cap::cap_refusals_for("peer-dlq-cov-1") >= 1);
        assert!(!cap::cap_refusals().is_empty());

        let sink = DummySink(vec![
            FederationPushDlqRow {
                id: 1,
                memory_id: "m1".into(),
                peer_id: "p1".into(),
                payload_json: json!({}),
                attempt_count: 0,
                last_error: "e".into(),
                failed_at: "2026-12-30T00:00:00Z".into(),
            },
            FederationPushDlqRow {
                id: 2,
                memory_id: "m2".into(),
                peer_id: "p2".into(),
                payload_json: json!({}),
                attempt_count: 1,
                last_error: "e".into(),
                failed_at: "2026-12-30T00:00:00Z".into(),
            },
        ]);
        assert_eq!(
            block_on_ready(sink.take_pending_dlq_rows_excluding_peers(10, &[]))
                .expect("excl empty")
                .len(),
            2
        );
        assert_eq!(
            block_on_ready(sink.take_pending_dlq_rows_excluding_peers(10, &["p2".into()]))
                .expect("excl p2")
                .len(),
            1
        );
        assert_eq!(
            block_on_ready(sink.mark_dlq_rows_replayed_batch(&[(1, 0), (2, 1)]))
                .expect("replayed batch"),
            vec![1]
        );
        assert!(block_on_ready(sink.pending_dlq_backlog_by_peer()).is_err());
        assert_eq!(
            block_on_ready(sink.prune_replayed_dlq_rows(now)).expect("prune"),
            0
        );
        // Unit-test-only coverage addition recorded in ENTERPRISE-FEDERATION-CERTIFICATION.md.
    }
}
