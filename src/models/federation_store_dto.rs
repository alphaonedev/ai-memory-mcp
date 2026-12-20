// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 (`ai-memory-core`) federation DTOs, constants, and storage-agnostic
//! helpers shared by `store` (L3) and `federation` (L4) without upward edges.
//!
//! Zero `rusqlite`/`sqlx`/`anyhow`, zero Layer >= 1 imports.
//! Every origin module under `src/federation/` re-exports its items via
//! `pub use` / `pub(crate) use` so all existing paths remain unchanged
//! (single SSOT).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Memory, MemoryLinkRelation, field_names};

// ---------------------------------------------------------------------------
// Inbound ancestor taint (`federation::inbound_taint`, #10646 G-05)
// ---------------------------------------------------------------------------

/// Tracing target for inbound ancestor taint events (identifying fields only;
/// never logs memory content or secrets).
pub(crate) const TRACE_TARGET: &str = "federation.inbound_taint";

/// Metadata key / value recorded inside `metadata.contamination` when a row is
/// tainted by this inbound guard.
pub(crate) const REASON_KEY: &str = "reason";
pub(crate) const REASON_INBOUND_ANCESTOR: &str = "inbound_ancestor_contaminated";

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

/// Returns `true` iff `relation` is in the provenance subset
/// `P = {derived_from, reflects_on, derives_from}`.
#[must_use]
pub(crate) fn is_lineage_relation(relation: &str) -> bool {
    MemoryLinkRelation::LINEAGE
        .iter()
        .any(|r| r.as_str() == relation)
}

// ---------------------------------------------------------------------------
// Reflection origin bookkeeping (`federation::reflection_bookkeeping`, L2-2)
// ---------------------------------------------------------------------------

/// v0.7.0 L2-2 — metadata sub-object key holding the imported-from-peer
/// provenance. Lives under `Memory.metadata.reflection_origin` so the
/// reflection's own `metadata.reflection_metadata` (Task 4/8 substrate
/// stamp) stays untouched.
pub const REFLECTION_ORIGIN_KEY: &str = "reflection_origin";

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

/// Pure derivation of a [`ReflectionOrigin`] from an already-fetched
/// [`Memory`] — the storage-agnostic half of `reflection_origin`.
/// Shared by the sqlite path (which fetches via `storage::get`) and the
/// postgres SAL path (which fetches via the `MemoryStore` trait) so the
/// origin-metadata derivation lives in exactly one place.
#[must_use]
pub fn reflection_origin_from_memory(mem: &Memory) -> ReflectionOrigin {
    let is_reflection = mem.reflection_depth > 0;
    let signing_agent = mem
        .metadata
        .get("agent_id")
        .and_then(Value::as_str)
        .map(str::to_string);
    let origin_obj = mem.metadata.get(REFLECTION_ORIGIN_KEY);
    let peer_origin = origin_obj
        .and_then(|v| v.get(field_names::PEER_ORIGIN))
        .and_then(Value::as_str)
        .map(str::to_string);
    let local_depth_at_arrival = origin_obj
        .and_then(|v| v.get(field_names::LOCAL_DEPTH_AT_ARRIVAL))
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    ReflectionOrigin {
        memory_id: mem.id.clone(),
        peer_origin,
        signing_agent,
        original_depth: mem.reflection_depth,
        local_depth_at_arrival,
        is_reflection,
    }
}

/// v0.7.0 L2-2 — enforcement hook for the LOCAL `max_reflection_depth`
/// cap on derived reflections. Called from the storage `reflect` path
/// before the new row commits, BUT the actual cap check already lives
/// in `storage::reflect::reflect`; this function is the named explainer
/// so the cross-peer context can be surfaced in audit + refusal text.
///
/// Given the source memories (including any imported ones) and the
/// proposed new depth, returns:
/// - `Ok(())` when the local cap is satisfied,
/// - `Err(LocalCapRefusal { ... })` with a refusal reason that names
///   the imported source's `peer_origin` when at least one source has
///   a `reflection_origin` stamp (so the operator sees the cross-peer
///   provenance in the refusal message).
///
/// # Errors
///
/// Returns [`LocalCapRefusal`] when `new_depth > local_cap`. Callers
/// map this back to `MemoryError::ReflectionDepthExceeded` for the
/// HTTP wire envelope.
pub fn enforce_local_cap_on_derived(
    new_depth: u32,
    local_cap: u32,
    sources: &[Memory],
) -> std::result::Result<(), LocalCapRefusal> {
    if new_depth <= local_cap {
        return Ok(());
    }
    // Identify any source whose `reflection_origin.peer_origin` is set
    // — those are the imported sources that drove the depth over the
    // local cap. Surface the first such peer in the refusal reason so
    // operators can see WHERE the depth came from at a glance.
    let imported_peer = sources.iter().find_map(|m| {
        m.metadata
            .get(REFLECTION_ORIGIN_KEY)
            .and_then(|v| v.get(field_names::PEER_ORIGIN))
            .and_then(Value::as_str)
            .map(str::to_string)
    });
    let max_source_depth = sources
        .iter()
        .map(|m| m.reflection_depth)
        .max()
        .unwrap_or(0)
        .max(0);
    Err(LocalCapRefusal {
        attempted: new_depth,
        local_cap,
        max_source_depth: u32::try_from(max_source_depth).unwrap_or(u32::MAX),
        imported_peer,
    })
}

/// v0.7.0 L2-2 — refusal record returned by [`enforce_local_cap_on_derived`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalCapRefusal {
    /// Depth the curator attempted to write.
    pub attempted: u32,
    /// Local namespace cap that gated the write.
    pub local_cap: u32,
    /// Max `reflection_depth` across the supplied sources.
    pub max_source_depth: u32,
    /// First imported source's `peer_origin`, if any. `None` when no
    /// source has an import stamp (purely local subgraph).
    pub imported_peer: Option<String>,
}

impl std::fmt::Display for LocalCapRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.imported_peer.as_deref() {
            Some(peer) => write!(
                f,
                "remote reflection at depth {} (from peer {}), local depth limit {}",
                self.max_source_depth, peer, self.local_cap,
            ),
            None => write!(
                f,
                "reflection depth {} would exceed local cap {}",
                self.attempted, self.local_cap,
            ),
        }
    }
}

impl std::error::Error for LocalCapRefusal {}
