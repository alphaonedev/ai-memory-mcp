// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L0 federation-store wire DTOs lifted from `src/federation/reflection_bookkeeping.rs`
//! and `src/federation/inbound_taint.rs` so `store` (L3) names them without an
//! upward dependency on `federation` (L4) (#10749).

use serde::{Deserialize, Serialize};

/// v0.7.0 L2-2 — structured record returned by `reflection_origin`.
/// Mirrors the wire shape of the `memory_reflection_origin` MCP tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflectionOrigin {
    /// The id of the memory the record describes.
    pub memory_id: String,
    /// `sender_agent_id` from the push envelope that delivered the row.
    /// `None` for locally authored reflections (no peer_origin stamp).
    pub peer_origin: Option<String>,
    /// `metadata.agent_id` — the original signer (NHI). May differ from
    /// `peer_origin` when an intermediate peer re-broadcasts a row it
    /// itself received from upstream.
    pub signing_agent: Option<String>,
    /// `reflection_depth` the row carried in transit. Always populated
    /// when the row is a reflection (depth > 0).
    pub original_depth: i32,
    /// Snapshot of the local `effective_max_reflection_depth` at the
    /// moment this row was first imported. `None` when the row was
    /// authored locally (no import event to anchor against).
    pub local_depth_at_arrival: Option<u32>,
    /// `true` if the row is a reflection (depth > 0) regardless of
    /// import path; lets callers handle a non-reflection lookup with
    /// a clean response shape rather than a 404.
    pub is_reflection: bool,
}

/// Operations routed through `MemoryStore::inbound_taint_op` so both SQLite
/// and PostgreSQL share one narrow trait surface.
#[derive(Debug, Clone, Copy)]
pub enum InboundTaintOp<'a> {
    /// Return `Some(contaminated_ancestor_id)` if `memory_id` has any locally
    /// `contaminated` provenance ancestor (checking `extra_parents` plus local
    /// `memory_links` up to `LINEAGE_MAX_DEPTH`).
    FindContaminatedAncestor {
        memory_id: &'a str,
        extra_parents: &'a [String],
    },
    /// Stamp `memory_id` (and any of its local provenance descendants)
    /// `Contaminated` with `contaminated_from`. Returns `Some(memory_id)` if
    /// `memory_id` was stamped, `None` otherwise.
    StampContaminated {
        memory_id: &'a str,
        contaminated_from: &'a str,
    },
    /// After applying an inbound link `(source_id -> target_id, relation)`,
    /// if `relation` is a provenance edge and `target_id` is locally
    /// `contaminated`, stamp `source_id` and its local provenance descendants.
    /// Returns `Some(source_id)` if `source_id` was stamped, `None` otherwise.
    PropagateLink {
        source_id: &'a str,
        target_id: &'a str,
        relation: &'a str,
    },
}
