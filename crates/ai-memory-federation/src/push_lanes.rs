// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Gate 1 structural confinement — `/sync/push` write-lane census (#2682).
//!
//! Cutline (`docs/audit/3x7-v1-cutline-ruling-2026-08-01.md`): confinement must
//! land as **one structural choke + reflection exhaustiveness**, not another
//! hand-enumerated lane patch. This module is the **exhaustiveness table**:
//! every write subcollection on [`crate::handlers::federation_receive::SyncPushBody`]
//! that can mutate local state is named here.
//!
//! #2723 (CB-3 / CB-21) — the census is **DERIVED FROM `SyncPushBody`**, not a
//! hand-written literal that can silently drift. Two mechanisms enforce it:
//!   * a **compile-time exhaustiveness pin** (`reflect_sync_push_fields` in the
//!     tests) destructures EVERY field of `SyncPushBody` with **no `..`
//!     wildcard**, so adding a new wire field fails to compile until its author
//!     classifies it as a write lane or as sync metadata; and
//!   * a **reflection test** asserts [`ALL_SYNC_PUSH_WRITE_LANES`] equals the
//!     destructured write-lane serde field names IN ORDER, so a new `Vec<_>`
//!     subcollection cannot land green without a census entry.
//! EVERY `SyncPushBody` field is accounted for: the write lanes here plus the
//! non-confined [`SyncPushMetadataField`] set ([`ConfinementKind::SyncMetadata`]),
//! which explicitly includes `sender_clock` (a peer-controlled field that DOES
//! advance local `sync_state` via `VectorClock::merge`) rather than omitting it.
//!
//! Wire field strings for the write lanes live once in
//! [`crate::receive_auth`] `LANE_*` consts (pm-v3.1
//! no-hardcoded-literal). This module only references those names.

use crate::receive_auth::lanes::{
    LANE_ACTION_TRANSITIONS, LANE_ARCHIVES, LANE_CHECKPOINTS, LANE_DELETIONS, LANE_EMBEDDINGS,
    LANE_FLEET_RECORD_STOPS, LANE_LINEAGE_RECORDS, LANE_LINKS, LANE_MEMORIES, LANE_NAMESPACE_META,
    LANE_NAMESPACE_META_CLEARS, LANE_PENDING_DECISIONS, LANE_PENDINGS, LANE_RESTORES,
    LANE_REWIND_INTENTS, LANE_SIGNALS,
};

/// A write-capable subcollection on `POST /api/v1/sync/push`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncPushWriteLane {
    Memories,
    Embeddings,
    Deletions,
    Archives,
    Restores,
    Links,
    Pendings,
    PendingDecisions,
    NamespaceMeta,
    NamespaceMetaClears,
    Signals,
    ActionTransitions,
    Checkpoints,
    /// #10646 (`G-02` Wave 2A) — signed cross-node cascade rewind intents.
    RewindIntents,
    /// #10646 (`G-02` Wave 2A) — signed fleet record-stop actuations.
    FleetRecordStops,
    /// #10830 (`NHI-P1-6`) — predecessor/guardian-signed `agent_lineage` records.
    LineageRecords,
}

impl SyncPushWriteLane {
    /// Wire JSON key on `SyncPushBody` (serde field name).
    #[must_use]
    pub const fn wire_field(self) -> &'static str {
        match self {
            Self::Memories => LANE_MEMORIES,
            Self::Embeddings => LANE_EMBEDDINGS,
            Self::Deletions => LANE_DELETIONS,
            Self::Archives => LANE_ARCHIVES,
            Self::Restores => LANE_RESTORES,
            Self::Links => LANE_LINKS,
            Self::Pendings => LANE_PENDINGS,
            Self::PendingDecisions => LANE_PENDING_DECISIONS,
            Self::NamespaceMeta => LANE_NAMESPACE_META,
            Self::NamespaceMetaClears => LANE_NAMESPACE_META_CLEARS,
            Self::Signals => LANE_SIGNALS,
            Self::ActionTransitions => LANE_ACTION_TRANSITIONS,
            Self::Checkpoints => LANE_CHECKPOINTS,
            Self::RewindIntents => LANE_REWIND_INTENTS,
            Self::FleetRecordStops => LANE_FLEET_RECORD_STOPS,
            Self::LineageRecords => LANE_LINEAGE_RECORDS,
        }
    }

    /// How namespace scope is (or must be) enforced for this lane.
    #[must_use]
    pub const fn confinement_kind(self) -> ConfinementKind {
        match self {
            Self::Memories => ConfinementKind::ClaimedNamespace,
            Self::Embeddings => ConfinementKind::InheritedWithMemories,
            Self::Deletions | Self::Archives | Self::Restores => {
                ConfinementKind::ByIdStoredNamespace
            }
            Self::Links => ConfinementKind::ByIdEndpoints,
            Self::Pendings | Self::PendingDecisions => ConfinementKind::PendingPayloadNamespace,
            Self::NamespaceMeta | Self::NamespaceMetaClears => ConfinementKind::NamespaceMeta,
            Self::Signals => ConfinementKind::ClaimedNamespace,
            // #2649: stored action namespace (already loaded for signable).
            Self::ActionTransitions => ConfinementKind::ByIdStoredNamespace,
            // #2650: wire `cp.namespace` is the freeze-anchor write subject.
            Self::Checkpoints => ConfinementKind::ClaimedNamespace,
            // #10646 (`G-02`) / #10830 (`NHI-P1-6`): Ed25519-signed fleet control & identity lineage lanes.
            Self::RewindIntents | Self::FleetRecordStops | Self::LineageRecords => {
                ConfinementKind::FleetControl
            }
        }
    }
}

/// Structural confinement strategy for a write lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfinementKind {
    ClaimedNamespace,
    ByIdStoredNamespace,
    ByIdEndpoints,
    PendingPayloadNamespace,
    NamespaceMeta,
    InheritedWithMemories,
    /// #10646 (`G-02`) — Ed25519-signed fleet control-plane lane verified
    /// fail-closed against enrolled peer/operator keys before actuation.
    FleetControl,
    /// #2723 — namespace-AGNOSTIC sync/transport metadata, **not** a
    /// namespace-confined write subcollection. A field with this kind may still
    /// mutate local sync bookkeeping (e.g. `sender_clock` advances `sync_state`
    /// via [`crate::models::VectorClock::merge`]), but it carries no namespace
    /// to confine, so the Gate-1 confinement funnels do not — and must not —
    /// gate it. Present so the census accounts for EVERY `SyncPushBody` field,
    /// not only the write lanes. Carried by [`SyncPushMetadataField`], never by
    /// a [`SyncPushWriteLane`].
    SyncMetadata,
}

/// Every `SyncPushBody` field that is **not** a namespace-confined write lane
/// (#2723). Companion to [`SyncPushWriteLane`] so the Gate-1 census accounts for
/// EVERY wire field, not just the write subcollections — a field is either a
/// confined write lane or documented sync/transport metadata here. Each maps to
/// [`ConfinementKind::SyncMetadata`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncPushMetadataField {
    /// Peer identity; recorded in `sync_state`, attested against `x-peer-id`
    /// (#238). Carries no write namespace.
    SenderAgentId,
    /// Peer-controlled `VectorClock`. #2723: it DOES advance local `sync_state`
    /// (`VectorClock::merge` inside `sync_state_merge`), but it is
    /// namespace-AGNOSTIC causality metadata — there is no namespace to
    /// confine — so the confinement funnels neither do nor must gate it.
    /// Classified here (not silently omitted) so the census is complete.
    SenderClock,
    /// Observability-only sender wall-clock for clock-skew detection.
    SenderWallClock,
    /// FED-RQ-03 (#1947) governance-freshness gate input.
    SenderPolicySeq,
    /// FED-RQ-03 (#1947) same-seq policy-divergence diagnostic.
    SenderPolicyDigestHex,
    /// Preview control flag — classify-and-count, never writes.
    DryRun,
}

impl SyncPushMetadataField {
    /// Wire JSON key on `SyncPushBody` (serde field name).
    #[must_use]
    pub const fn wire_field(self) -> &'static str {
        match self {
            Self::SenderAgentId => "sender_agent_id",
            Self::SenderClock => "sender_clock",
            Self::SenderWallClock => "sender_wall_clock",
            Self::SenderPolicySeq => "sender_policy_seq",
            Self::SenderPolicyDigestHex => "sender_policy_digest_hex",
            Self::DryRun => "dry_run",
        }
    }

    /// Always [`ConfinementKind::SyncMetadata`]: these fields carry no namespace
    /// to confine.
    #[must_use]
    pub const fn confinement_kind(self) -> ConfinementKind {
        match self {
            Self::SenderAgentId
            | Self::SenderClock
            | Self::SenderWallClock
            | Self::SenderPolicySeq
            | Self::SenderPolicyDigestHex
            | Self::DryRun => ConfinementKind::SyncMetadata,
        }
    }
}

/// Complete inventory of write lanes — **the exhaustiveness pin**.
pub const ALL_SYNC_PUSH_WRITE_LANES: &[SyncPushWriteLane] = &[
    SyncPushWriteLane::Memories,
    SyncPushWriteLane::Embeddings,
    SyncPushWriteLane::Deletions,
    SyncPushWriteLane::Archives,
    SyncPushWriteLane::Restores,
    SyncPushWriteLane::Links,
    SyncPushWriteLane::Pendings,
    SyncPushWriteLane::PendingDecisions,
    SyncPushWriteLane::NamespaceMeta,
    SyncPushWriteLane::NamespaceMetaClears,
    SyncPushWriteLane::Signals,
    SyncPushWriteLane::ActionTransitions,
    SyncPushWriteLane::Checkpoints,
    SyncPushWriteLane::RewindIntents,
    SyncPushWriteLane::FleetRecordStops,
    SyncPushWriteLane::LineageRecords,
];

/// Complete inventory of the non-write-lane metadata fields (#2723). Together
/// with [`ALL_SYNC_PUSH_WRITE_LANES`] this names EVERY field on `SyncPushBody`;
/// the compile-time destructure pin in the tests enforces the completeness.
pub const ALL_SYNC_PUSH_METADATA_FIELDS: &[SyncPushMetadataField] = &[
    SyncPushMetadataField::SenderAgentId,
    SyncPushMetadataField::SenderClock,
    SyncPushMetadataField::SenderWallClock,
    SyncPushMetadataField::SenderPolicySeq,
    SyncPushMetadataField::SenderPolicyDigestHex,
    SyncPushMetadataField::DryRun,
];
