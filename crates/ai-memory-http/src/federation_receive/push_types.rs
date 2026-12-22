// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use crate::federation::peer_attestation::PeerAttestationConfig;
use crate::handlers::AppState;

use super::wire_types::SyncPushBody;

/// Shared per-push context passed from `sync_push_write` into the synchronous
/// SQLite apply stages (memories, mutations, coordination).
pub(super) struct SyncPushApplyContext<'a> {
    pub(super) app: &'a AppState,
    pub(super) body: &'a SyncPushBody,
    pub(super) peer_header_owned: Option<&'a str>,
    pub(super) attest_cfg: &'a PeerAttestationConfig,
    pub(super) local_agent_id: &'a str,
    pub(super) require_push_ns_scope: bool,
    pub(super) ns_scope_needs_existing: bool,
    pub(super) ns_gate_enabled: bool,
    pub(super) db_path: &'a std::path::Path,
}

/// Accumulated counters and deferred post-lock work across the SQLite apply
/// stages of `/sync/push`.
#[derive(Default)]
pub(super) struct SyncPushCounters {
    pub(super) applied: usize,
    pub(super) merge_barrier_dropped: usize,
    pub(super) noop: usize,
    pub(super) skipped: usize,
    pub(super) attestation_rejections:
        Vec<(usize, super::attestation::InboundAttestationRejection)>,
    pub(super) deleted: usize,
    pub(super) archived: usize,
    pub(super) restored: usize,
    pub(super) links_applied: usize,
    pub(super) pendings_applied: usize,
    pub(super) pending_decisions_applied: usize,
    pub(super) signals_applied: usize,
    pub(super) action_transitions_applied: usize,
    pub(super) checkpoints_applied: usize,
    pub(super) checkpoints_conflicted: usize,
    pub(super) namespace_meta_applied: usize,
    pub(super) namespace_meta_refused: usize,
    pub(super) namespace_meta_cleared: usize,
    pub(super) latest_seen: Option<String>,
    pub(super) quota_refused: usize,
    pub(super) deferred_embed: Vec<(String, String)>,
    pub(super) hnsw_updates: Vec<(String, Vec<f32>, String)>,
}

/// Explicit wire-lane slice bundles passed from `federation_receive.rs` into
/// the SQLite apply stages (keeps every `SyncPushWriteLane` visibly wired at
/// the top-level dispatch chokepoint).
pub(super) struct MemoryLanes<'a> {
    pub(super) memories: &'a [crate::models::Memory],
    pub(super) embeddings: &'a [crate::federation::ShippedEmbedding],
}

pub(super) struct MutationLanes<'a> {
    pub(super) deletions: &'a [String],
    pub(super) archives: &'a [String],
    pub(super) restores: &'a [String],
    pub(super) links: &'a [crate::models::MemoryLink],
    pub(super) pendings: &'a [crate::models::PendingAction],
    pub(super) pending_decisions: &'a [crate::models::PendingDecision],
}

pub(super) struct CoordinationLanes<'a> {
    pub(super) signals: &'a [crate::models::Signal],
    pub(super) action_transitions: &'a [crate::federation::sync::ActionTransitionOp],
    pub(super) checkpoints: &'a [crate::models::Checkpoint],
    pub(super) namespace_meta: &'a [crate::models::NamespaceMetaEntry],
    pub(super) namespace_meta_clears: &'a [String],
}
