// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 Track D #933 — federation push DLQ + replay worker.
//!
//! ## What this module owns
//!
//! - The [`FederationDlqSink`] trait — abstract interface that
//!   `broadcast_store_quorum` calls into on per-peer fanout failure to
//!   record a `federation_push_dlq` row.
//! - The [`spawn_replay_federation_push_dlq`] task — spawned alongside
//!   the catchup loop in
//!   `daemon_runtime::spawn_catchup_loop_with_store`. Polls the DLQ
//!   every N seconds, re-attempts `post_once` against each peer, and
//!   stamps `replayed_at` (or DELETEs) on Ack.
//! - The [`federation_push_dlq_depth`] Prometheus gauge mirror — kept
//!   live by the replay worker.
//!
//! ## Why a DLQ
//!
//! Pre-#933 the per-peer push tasks inside `broadcast_store_quorum`
//! had no audit surface: if the leader's local commit succeeded but a
//! peer was unreachable (or slow past the deadline), nothing recorded
//! the missed push. On the peer's recovery the catchup loop pulled
//! rows the peer was behind on but the leader never re-attempted the
//! original push. Cross-recall consistency only worked when both
//! daemons shared a postgres store (Track B finding #925 masked the
//! gap). See the issue body for the full RCA.
//!
//! ## Contract surface
//!
//! - On a `Fail(reason)` or no-Ack-before-deadline per-peer outcome,
//!   `broadcast_store_quorum` calls
//!   [`FederationDlqSink::enqueue_push_failure`] with the memory id,
//!   peer id, payload body, and the failure reason.
//! - The sink writes a `federation_push_dlq` row (CREATE-or-bump-
//!   attempt_count via the partial unique index).
//! - The replay worker polls
//!   [`FederationDlqSink::take_pending_dlq_rows`] every N seconds and
//!   re-issues `post_once`. Successful Acks stamp `replayed_at` via
//!   [`FederationDlqSink::mark_dlq_row_replayed`].
//!
//! ## What this module deliberately does NOT do
//!
//! - No reverse direction. The DLQ is leader → peer. Peer → leader is
//!   covered by the existing catchup loop in `federation::receive`.
//! - No unbounded retry. Rows retry up to [`MAX_REPLAY_ATTEMPTS`]
//!   (~50 min at the default tick), then quarantine: the take query
//!   excludes them (#1578) and the
//!   `federation_push_dlq_quarantined` counter +
//!   `federation_push_dlq_depth` gauge are the operator alert
//!   surface. Quarantined rows are never silently dropped — the
//!   data-layer drain procedure lives in docs/TROUBLESHOOTING.md
//!   §federation-push-DLQ.

mod classify;
mod erased;
mod maintenance;
#[cfg(feature = "sal-postgres")]
mod postgres;
mod replay;
pub(crate) mod sink;
mod sqlite;

pub use classify::{
    CAUSE_OUTBOUND_SCOPE, DEFAULT_REPLAY_MAX_BATCH, ENV_FED_DLQ_REPLAY_MAX_BATCH,
    MAX_PENDING_DLQ_ROWS_PER_PEER, MAX_REPLAY_ATTEMPTS, REASON_DLQ_PEER_CAP, REPLAY_BATCH_SIZE,
    REPLAYED_DLQ_PRUNE_BATCH_LIMIT, REPLAYED_DLQ_RETENTION_SECS, out_of_scope_like_prefix,
    replay_max_batch,
};
pub use erased::ERASED_STORE_ROW_REASON;
#[cfg(test)]
pub(crate) use erased::{ErasedStrip, restore_supersedes, strip_erased_memories};
#[cfg(feature = "sal-postgres")]
pub use postgres::PostgresDlqSink;
pub use replay::{
    PeerBackoffTracker, ReplayPassStats, redrive_out_of_scope_once, replay_once,
    replay_once_with_backoff, spawn_replay_federation_push_dlq,
};
pub use sink::{FederationDlqSink, FederationPushDlqRow, SentinelExpansion};
pub use sqlite::SqliteDlqSink;

#[cfg(test)]
#[allow(unused_imports)]
use super::receive_auth::lanes::{
    CAUSE_NAMESPACE_PROBE_UNRESOLVABLE, CAUSE_UNENROLLED_AUTHOR_STRICT,
};
#[cfg(test)]
#[allow(unused_imports)]
use classify::{classify_quarantine_cause, classify_quarantine_cause_legacy};
#[cfg(test)]
#[allow(unused_imports)]
use erased::NON_MEMORY_PUSH_ARRAYS;

#[cfg(test)]
#[path = "tests.rs"]
mod replay_arm_tests;
