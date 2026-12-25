// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;

use crate::models::{Memory, MemoryLink};

/// Request body for `POST /api/v1/sync/push`.
#[derive(Deserialize)]
pub struct SyncPushBody {
    /// Claimed `agent_id` of the peer pushing data. Recorded in
    /// `sync_state` for vector clock advancement.
    ///
    /// v0.7.0 #238 — this body field is now ATTESTED against the
    /// wire-level `x-peer-id` HTTP header before any substrate write
    /// fires. See `src/federation/peer_attestation.rs` for the
    /// decision matrix, env bypass, and operator runbook. Pre-v0.7.0
    /// federation clients that don't send `x-peer-id` are accepted
    /// only when the operator opts in via
    /// `AI_MEMORY_FED_TRUST_BODY_AGENT_ID=1`.
    pub sender_agent_id: String,
    /// Vector clock the sender had at push time. v0.7.0 S6-LOW2: now
    /// consulted for observability-only clock-skew detection — the
    /// receiver logs a `tracing::warn!` when the sender's latest
    /// claimed observation is >60s ahead of the receiver's wall clock.
    /// Full clock reconciliation (CRDT-lite merge) lands with Task 3a.1.
    #[serde(default)]
    pub sender_clock: crate::models::VectorClock,
    /// v0.7.0 S6-LOW2 — sender's wall-clock RFC3339 timestamp at push
    /// time. Optional: when absent, skew detection falls back to the
    /// highest timestamp in `sender_clock.entries`. Observability-only;
    /// never enforced.
    #[serde(default)]
    pub sender_wall_clock: Option<String>,
    /// FED-RQ-03 (#1947) — the sender's committed governance `policy_version`
    /// sequence at push time
    /// (`crate::governance::policy_version::current_policy_version().seq`).
    /// ADDITIVE + backward-compatible: `#[serde(default)]` so pre-#1947 peers
    /// (which never advertise it) decode byte-identically to `None`. The
    /// receiver's FED-RQ-03 gate refuses a push whose advertised seq is
    /// STRICTLY BEHIND the local committed policy (a DETECTED-stale value);
    /// `None` is fail-OPEN (undeterminable → accept). Decision surface:
    /// `crate::federation::receive_auth::evaluate_inbound_policy_freshness`.
    /// Send-side advertising rides the DEFERRED epoch-manifest federation
    /// (ADR-002) — the authoritative attested epoch is the signed
    /// `SignableEpochManifest`; this unsigned field is the minimal receive
    /// gate for an HONEST stale peer that opts to advertise.
    #[serde(default)]
    pub sender_policy_seq: Option<i64>,
    /// FED-RQ-03 (#1947) — the lowercase-hex whole-ruleset governance policy
    /// digest paired with `sender_policy_seq` (mirrors the
    /// `SignableEpochManifest` `(policy_seq, policy_digest_hex)` pair).
    /// Diagnostic only in the MINIMAL gate (staleness is seq-ordered); carried
    /// so a same-seq policy DIVERGENCE is observable in the refusal WARN.
    #[serde(default)]
    pub sender_policy_digest_hex: Option<String>,
    /// Memories the sender is offering. Applied via the v0.8.0 Pillar-3
    /// (#1709 / #224) field-level CRDT-lite merge (`db::merge_inbound`):
    /// a divergent same-`id` inbound row is field-merged via
    /// `crate::models::merge_memory`; fresh / `(title, namespace)`-dedup
    /// rows fall through to the timestamp-aware `insert_if_newer` LWW path.
    pub memories: Vec<Memory>,
    /// #1566 / #1579 B1 — source-side embedding vectors for the rows
    /// in `memories` (embed-once-replicate-vector). Inside the
    /// Ed25519-signed body bytes, so vector integrity is covered by
    /// the same `X-Memory-Sig` + nonce replay protection as the rows.
    /// `#[serde(default)]` keeps decode TOLERANT of absence: pushes
    /// from pre-#1566 peers parse identically (empty vec), and the
    /// receive path falls back to the deferred background-embed for
    /// any applied row without a dim-matching shipped vector.
    #[serde(default)]
    pub embeddings: Vec<crate::federation::ShippedEmbedding>,
    /// Memory IDs the sender has deleted and wants propagated. Applied
    /// via `db::delete_authorized` (sqlite) / `apply_remote_deletion`
    /// (postgres). #3192: the delete writes a `forget_tombstones` row +
    /// crypto-erases BEFORE the DELETE, so a later `insert_if_newer`
    /// from a peer that still holds the row is dropped (tombstone-wins).
    /// #8744: a deletion of an id this node does not hold records a
    /// signed tombstone under `UNHELD_DELETE_TOMBSTONE_NAMESPACE`, so a
    /// store body that arrives after the delete is refused too (an id
    /// held only in `archived_memories` is not recorded).
    #[serde(default)]
    pub deletions: Vec<String>,
    /// v0.6.2 (S29): memory IDs the sender has explicitly archived and
    /// wants propagated. Applied via `db::archive_memory` — a soft move
    /// from `memories` to `archived_memories`. Missing-on-peer IDs no-op.
    /// Distinct from `deletions`, which is a hard DELETE.
    #[serde(default)]
    pub archives: Vec<String>,
    /// v0.6.2 (S29): memory IDs the sender has restored from archive and
    /// wants propagated. Applied via `db::restore_archived` — moves the
    /// row from `archived_memories` back into `memories`. The inverse of
    /// `archives`. Missing-on-peer IDs (no row in the peer's archive
    /// table, or a live row already exists) no-op so replays are safe.
    #[serde(default)]
    pub restores: Vec<String>,
    /// v0.6.2 (#325): memory links the sender wants propagated. Applied
    /// via `db::create_link` on each peer. Duplicates are a no-op thanks
    /// to the unique `(source_id, target_id, relation)` constraint on
    /// `memory_links`.
    #[serde(default)]
    pub links: Vec<MemoryLink>,
    /// v0.6.2 (S34): pending-action rows the sender wants propagated.
    /// Applied via `db::upsert_pending_action` — preserves the originator's
    /// id + status + approvals so the cluster agrees on pending state.
    /// Without this, `POST /api/v1/pending/{id}/approve` on a peer 404s
    /// because the row only exists on the originator.
    #[serde(default)]
    pub pendings: Vec<crate::models::PendingAction>,
    /// v0.6.2 (S34): pending-action decisions the sender wants propagated
    /// so approve/reject on any node lands consistently. Applied via
    /// `db::decide_pending_action` — already-decided rows no-op, replay-safe.
    #[serde(default)]
    pub pending_decisions: Vec<crate::models::PendingDecision>,
    /// v0.6.2 (S35): namespace-standard meta rows the sender wants
    /// propagated. Applied via `db::set_namespace_standard(conn, ns,
    /// standard_id, parent.as_deref())` so the peer's inheritance-chain
    /// walk uses the originator's explicit parent (not a locally
    /// auto-detected one).
    #[serde(default)]
    pub namespace_meta: Vec<crate::models::NamespaceMetaEntry>,
    /// v0.6.2 (S35 follow-up): namespaces whose standard the sender has
    /// *cleared* and wants propagated. Applied via `db::clear_namespace_standard`
    /// — missing-on-peer namespaces no-op so replays are safe. Without
    /// this, alice clearing a standard on node-1 left the row visible on
    /// node-2's peer, breaking cross-peer rule-lifecycle assertions.
    #[serde(default)]
    pub namespace_meta_clears: Vec<String>,
    /// #1718 v0.8.0 Pillar-1 — signed inter-agent signals the sender wants
    /// propagated (the v60 `signals` table). Applied accept-and-flag-unsigned
    /// like memories/links (a signal is a *message*, not an authority grant):
    /// idempotent on the signal UUID, a present-but-invalid signature is
    /// refused as forged, an unsigned signal lands verbatim. See
    /// `crate::federation::receive_auth` for why action *transitions* (the
    /// authority-granting sibling) are fail-closed instead.
    #[serde(default)]
    pub signals: Vec<crate::models::Signal>,
    /// #1718 v0.8.0 Pillar-1 — coordination-action state transitions the sender
    /// wants propagated (the v59 `actions` table). Applied FAIL-CLOSED: a
    /// transition is an *authority-granting* write, so each op is cryptographically
    /// authorized (`receive_auth::authorize_remote_transition`) before the atomic
    /// compare-and-swap on the expected `from_state` (#1718 H1/H2; 5-agent vote
    /// `4d3ea1c5`). An op for an action this node does not have is a no-op.
    #[serde(default)]
    pub action_transitions: Vec<crate::federation::sync::ActionTransitionOp>,
    /// FED-RQ-01 (#1936) — resolved commit-checkpoints the sender wants
    /// propagated (the v61 `checkpoints` table). Applied FAIL-CLOSED like
    /// `action_transitions`: a resolved checkpoint is an *authority-granting*
    /// write (the separation-of-duties freeze anchor), so each row's Ed25519
    /// resolution attestation is verified against the resolver's locally-enrolled
    /// key (`receive_auth::authorize_remote_checkpoint_resolution`) before the
    /// first-resolution-wins CRDT apply (`checkpoints::apply_inbound_resolution`).
    /// The `EpochAdvance` epoch-freeze checkpoint rides this transport (§25.2).
    /// Reuses the `Checkpoint` model on the wire (like `signals` reuse `Signal`)
    /// so the subject + its attested resolution travel together; the receiver
    /// NEVER re-signs (the v0.8.0 local-substrate rule).
    #[serde(default)]
    pub checkpoints: Vec<crate::models::Checkpoint>,
    /// #10646 (`G-02` Wave 2A) — Ed25519-signed cross-node cascade rewind intents.
    #[serde(default)]
    pub rewind_intents: Vec<crate::federation::rewind_intent::SignedRewindIntent>,
    /// #10646 (`G-02` Wave 2A) — Ed25519-signed fleet record-stop actuations.
    #[serde(default)]
    pub fleet_record_stops: Vec<crate::federation::rewind_intent::SignedFleetRecordStop>,
    /// #10830 (`NHI-P1-6`) — predecessor/guardian-signed `agent_lineage` key
    /// succession records replicated across continents so key rotations
    /// propagate without manual out-of-band `.pub` copying.
    #[serde(default)]
    pub lineage_records: Vec<crate::identity::lineage::WireLineageRecord>,
    /// Preview mode — classify and count, do not write.
    #[serde(default)]
    pub dry_run: bool,
}

/// #10646 (`G-02` Wave 2A) — `true` when `body` carries ONLY fleet control-plane
/// items (`rewind_intents` / `fleet_record_stops`) and zero data-plane writes.
#[must_use]
pub(crate) fn body_has_only_fleet_control(body: &SyncPushBody) -> bool {
    (!body.rewind_intents.is_empty() || !body.fleet_record_stops.is_empty())
        && body.memories.is_empty()
        && body.embeddings.is_empty()
        && body.deletions.is_empty()
        && body.archives.is_empty()
        && body.restores.is_empty()
        && body.links.is_empty()
        && body.pendings.is_empty()
        && body.pending_decisions.is_empty()
        && body.namespace_meta.is_empty()
        && body.namespace_meta_clears.is_empty()
        && body.signals.is_empty()
        && body.action_transitions.is_empty()
        && body.checkpoints.is_empty()
        && body.lineage_records.is_empty()
}

/// #10646 (`G-02` Wave 2A) — render the HTTP response for a control-only push
/// (`403` when every control envelope failed verification, `200` otherwise).
#[allow(clippy::too_many_arguments)]
pub(crate) fn fleet_control_only_response(
    rewind_applied: usize,
    rewind_rejected: usize,
    rewind_noop: usize,
    rewind_failed: usize,
    stops_applied: usize,
    stops_rejected: usize,
    stops_noop: usize,
    stops_failed: usize,
) -> Response {
    let total_applied = rewind_applied + stops_applied;
    let total_rejected = rewind_rejected + stops_rejected;
    let total_noop = rewind_noop + stops_noop;
    let total_failed = rewind_failed + stops_failed;
    if total_failed > 0 {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "fleet_control_actuation_failed",
                (ai_memory_core::models::field_names::REWIND_INTENTS_APPLIED): rewind_applied,
                (ai_memory_core::models::field_names::REWIND_INTENTS_REJECTED): rewind_rejected,
                (ai_memory_core::models::field_names::REWIND_INTENTS_FAILED): rewind_failed,
                (ai_memory_core::models::field_names::FLEET_RECORD_STOPS_APPLIED): stops_applied,
                (ai_memory_core::models::field_names::FLEET_RECORD_STOPS_REJECTED): stops_rejected,
                (ai_memory_core::models::field_names::FLEET_RECORD_STOPS_FAILED): stops_failed,
            })),
        )
            .into_response();
    }
    if total_rejected > 0 && total_applied == 0 && total_noop == 0 {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "fleet_control_verification_failed",
                (ai_memory_core::models::field_names::REWIND_INTENTS_APPLIED): rewind_applied,
                (ai_memory_core::models::field_names::REWIND_INTENTS_REJECTED): rewind_rejected,
                (ai_memory_core::models::field_names::REWIND_INTENTS_FAILED): rewind_failed,
                (ai_memory_core::models::field_names::FLEET_RECORD_STOPS_APPLIED): stops_applied,
                (ai_memory_core::models::field_names::FLEET_RECORD_STOPS_REJECTED): stops_rejected,
                (ai_memory_core::models::field_names::FLEET_RECORD_STOPS_FAILED): stops_failed,
            })),
        )
            .into_response();
    }
    Json(json!({
        "applied": total_applied,
        "noop": total_noop,
        (crate::handlers::SKIPPED_FIELD): 0usize,
        (crate::handlers::MERGE_BARRIER_DROPPED_FIELD): 0usize,
        (crate::handlers::UNSUPPORTED_ON_POSTGRES_FIELD): 0usize,
        (ai_memory_core::models::field_names::REWIND_INTENTS_APPLIED): rewind_applied,
        (ai_memory_core::models::field_names::REWIND_INTENTS_REJECTED): rewind_rejected,
        (ai_memory_core::models::field_names::REWIND_INTENTS_FAILED): rewind_failed,
        (ai_memory_core::models::field_names::FLEET_RECORD_STOPS_APPLIED): stops_applied,
        (ai_memory_core::models::field_names::FLEET_RECORD_STOPS_REJECTED): stops_rejected,
        (ai_memory_core::models::field_names::FLEET_RECORD_STOPS_FAILED): stops_failed,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct SyncSinceQuery {
    /// Return memories with `updated_at > since`. Absent = full snapshot.
    pub since: Option<String>,
    /// Pagination cap. Defaults to 500.
    pub limit: Option<usize>,
    /// Caller's claimed `agent_id`; optional but recorded in `sync_state`
    /// so the caller can later push incremental updates.
    pub peer: Option<String>,
    /// v1.0.0 #9082 — walk the serving node's `memories.sync_seq` strictly
    /// above this value instead of filtering by `updated_at`. Kept as the raw
    /// query string so the handler can refuse a negative or malformed value
    /// with an exact 400 (see `parse_after_seq`). Absent = the `since` path.
    pub after_seq: Option<String>,
}

/// Tracing target for receive-side peer-attestation checks
/// (#1558 tracing-target SSOT).
/// `pub(crate)` (was `pub(super)`) since #2340 so the shared
/// [`crate::federation::receive_auth::redact_inbound_before_attestation`]
/// helper can WARN under the same target both receive twins use.
pub(crate) const ATTESTATION_TRACE_TARGET: &str =
    crate::federation::wire_consts::ATTESTATION_TRACE_TARGET;
