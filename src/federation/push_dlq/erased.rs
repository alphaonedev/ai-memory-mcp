// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Erasure/restore-race guards and erased-memory stripping for the push DLQ
//! (#2716, #8744).

use super::sink::{FederationDlqSink, FederationPushDlqRow};
use crate::federation::constants::PUSH_DLQ_TRACE_TARGET;

/// #2716 (CB-12) — decide whether a LIVE row's `updated_at` supersedes a
/// queued erasure's `failed_at`, comparing them as PARSED RFC3339 instants
/// (never lexically — a lexical compare misorders the many RFC3339
/// renderings of one instant).
///
/// Fail-safe: an unparseable timestamp on EITHER side returns `true`
/// (treat as SUPERSEDED → do NOT delete → preserve the live row), because
/// the North Star ranks "never cause unintentional data loss" ABOVE
/// "purged content must not resurrect". A false-supersede leaves a loud,
/// operator-re-issuable erasure pending; a false-delete destroys data.
#[must_use]
pub(crate) fn restore_supersedes(live_updated_at: &str, erasure_failed_at: &str) -> bool {
    match (
        chrono::DateTime::parse_from_rfc3339(live_updated_at),
        chrono::DateTime::parse_from_rfc3339(erasure_failed_at),
    ) {
        (Ok(live), Ok(failed)) => live >= failed,
        _ => true,
    }
}

/// #2716 — is this pending DLQ payload a DELETE (a `deletions:[...]`
/// body)? Only delete-shaped rows pay the F9 restore-race re-check on the
/// replay POST path; store / link / catch-up rows fall straight through.
pub(super) fn payload_is_delete(payload: &serde_json::Value) -> bool {
    payload
        .get("deletions")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|d| !d.is_empty())
}

/// #8744 — the `memories[].id` values a pending push body carries (empty for
/// a delete / archive / restore / link body, so those rows pay no probe).
pub(super) fn payload_memory_ids(payload: &serde_json::Value) -> Vec<String> {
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

/// #8744 — the reason a pending store body for a locally erased id is cleared
/// instead of sent (one exact string for the replay and the enqueue lanes).
pub const ERASED_STORE_ROW_REASON: &str = "pending store body names a memory id that is erased \
     locally (forget-tombstone present); not sent, so the delete cannot be undone on the peer (#8744)";

/// #8744 — what is left of a push body once every erased memory is removed.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum ErasedStrip {
    /// No erased memory in the body; send it as is.
    Unchanged,
    /// Some memories were erased; send the remaining body.
    Stripped(serde_json::Value),
    /// Nothing sendable is left; clear the row without a POST.
    AllErased,
}

/// #8744 — the one WARN for a store-failure landing that wrote no row because
/// every memory it carried is already erased (shared by both backends).
pub(super) fn warn_enqueue_erased_skip(memory_id: &str, peer_id: &str) {
    tracing::warn!(
        target: PUSH_DLQ_TRACE_TARGET,
        memory_id = %memory_id,
        peer_id = %peer_id,
        "enqueue: {ERASED_STORE_ROW_REASON}",
    );
}

/// The push-body arrays whose entries are not keyed by `memories[].id`; a body
/// with any of them non-empty still has work after its memories are stripped.
pub(super) const NON_MEMORY_PUSH_ARRAYS: [&str; 4] = [
    crate::federation::receive_auth::LANE_DELETIONS,
    crate::federation::receive_auth::LANE_ARCHIVES,
    crate::federation::receive_auth::LANE_RESTORES,
    crate::federation::receive_auth::LANE_LINKS,
];

/// #8744 — remove every `memories[]` entry (and its shipped `embeddings[]`
/// vector) whose id is in `erased`. Linear in the body size (one hash set).
#[must_use]
pub(crate) fn strip_erased_memories(payload: &serde_json::Value, erased: &[String]) -> ErasedStrip {
    if erased.is_empty() {
        return ErasedStrip::Unchanged;
    }
    let erased: std::collections::HashSet<&str> = erased.iter().map(String::as_str).collect();
    let mut body = payload.clone();
    let mut removed = false;
    let mut kept = 0usize;
    if let Some(mems) = body
        .get_mut(crate::federation::receive_auth::LANE_MEMORIES)
        .and_then(serde_json::Value::as_array_mut)
    {
        let before = mems.len();
        mems.retain(|m| {
            !m.get("id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|id| erased.contains(id))
        });
        removed = mems.len() != before;
        kept = mems.len();
    }
    if !removed {
        return ErasedStrip::Unchanged;
    }
    if let Some(embs) = body
        .get_mut(crate::federation::receive_auth::LANE_EMBEDDINGS)
        .and_then(serde_json::Value::as_array_mut)
    {
        embs.retain(|e| {
            !e.get("memory_id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|id| erased.contains(id))
        });
    }
    let other_work = NON_MEMORY_PUSH_ARRAYS.iter().any(|k| {
        body.get(*k)
            .and_then(serde_json::Value::as_array)
            .is_some_and(|a| !a.is_empty())
    });
    if kept == 0 && !other_work {
        ErasedStrip::AllErased
    } else {
        ErasedStrip::Stripped(body)
    }
}

/// #8744 — probe the tombstones for the memories a pending row carries and
/// strip the erased ones. Rows without `memories[]` pay no backend read.
pub(super) async fn replay_erased_guard(
    sink: &dyn FederationDlqSink,
    row: &FederationPushDlqRow,
) -> Result<ErasedStrip, String> {
    let ids = payload_memory_ids(&row.payload_json);
    if ids.is_empty() {
        return Ok(ErasedStrip::Unchanged);
    }
    let erased = sink.erased_memory_ids(&ids).await?;
    Ok(strip_erased_memories(&row.payload_json, &erased))
}
