// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 G-05 — Pre-apply inbound ancestor taint guard and post-link taint
//! propagation for federation receive funnels (`/sync/push` and pull catch-up)
//! on both SQLite and PostgreSQL.
//!
//! ## Threat closed
//! When a node runs `memory_swarm_rewind` (or `#3324` contamination), a root
//! memory `M` becomes `lifecycle_state = 'contaminated'` locally while remote
//! peers still serve `M` as `open`. A peer agent can derive a new memory
//! `M_child` (`derived_from` / `reflects_on` / `derives_from` / `citations`
//! pointing at `M`) and replicate `M_child` back onto the rewound node.
//!
//! Without this guard, `M_child` lands `lifecycle_state = 'open'` and
//! re-infects the rewound node. This module closes BOTH arrival orders:
//!
//! 1. **Pre-apply memory check (`FindContaminatedAncestor`):** before applying
//!    an inbound memory `M_child`, collects candidate parent IDs from
//!    `M_child.metadata["derived_from"]`, `M_child.citations`, same-batch
//!    inbound provenance links, and existing local `memory_links` provenance
//!    edges. If any candidate parent (or a bounded transitive provenance
//!    ancestor of that parent) is locally `contaminated`, `M_child` is stamped
//!    `LifecycleState::Contaminated` (without downgrading stronger
//!    `Quarantined`/`Tombstoned` states) and stamped post-apply if an existing
//!    local `open` row won the conflict.
//! 2. **Post-apply link propagation (`PropagateLink`):** when an inbound
//!    provenance link `(source_id -> target_id, rel)` arrives after `source_id`
//!    and `target_id` is locally `contaminated`, `source_id` and its local
//!    provenance descendants are immediately stamped `Contaminated`.

use std::collections::HashSet;

pub use crate::models::federation_store_dto::InboundTaintOp;
pub use crate::models::federation_store_dto::TRACE_TARGET;
pub(crate) use crate::models::federation_store_dto::{
    REASON_INBOUND_ANCESTOR, REASON_KEY, is_lineage_relation,
};
use crate::models::{LifecycleState, Memory};
#[cfg(feature = "sal")]
#[allow(unused_imports)]
pub(crate) use crate::storage::sqlite_federation_helpers::inbound_taint_op_sqlite;
pub use crate::storage::sqlite_federation_helpers::{
    find_contaminated_ancestor_sqlite, propagate_inbound_link_taint_sqlite,
    stamp_inbound_contaminated_sqlite,
};
use crate::storage::{CONTAMINATION_METADATA_KEY, contamination_marker};

/// Metadata key holding inline consolidation/derivation parent IDs (`#1784`).
const META_KEY_DERIVED_FROM: &str = "derived_from";

/// Collect deduplicated parent IDs referenced inline by `mem`
/// (`metadata.derived_from`, `citations`) or by same-batch inbound links
/// `(source_id, target_id, relation)` where `source_id == mem.id` and
/// `relation` is a provenance edge. Excludes `mem.id` itself.
#[must_use]
pub fn collect_inline_parent_ids(mem: &Memory, batch_links: &[(&str, &str, &str)]) -> Vec<String> {
    let mut seen = HashSet::<String>::new();
    let mut parents = Vec::new();
    let mut push = |id: &str| {
        let trimmed = id.trim();
        if !trimmed.is_empty() && trimmed != mem.id && seen.insert(trimmed.to_string()) {
            parents.push(trimmed.to_string());
        }
    };

    if let Some(val) = mem.metadata.get(META_KEY_DERIVED_FROM) {
        match val {
            serde_json::Value::String(s) => push(s),
            serde_json::Value::Array(arr) => {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        push(s);
                    }
                }
            }
            _ => {}
        }
    }
    for cited in &mem.citations {
        let id = cited.uri.strip_prefix("memory:").unwrap_or(&cited.uri);
        push(id);
    }
    for &(src, tgt, rel) in batch_links {
        if src == mem.id && is_lineage_relation(rel) {
            push(tgt);
        }
    }
    parents
}

/// Mark an in-memory inbound `Memory` as contaminated before merge/insert,
/// recording the reversible `metadata.contamination` marker (`#10646` G-05 /
/// `#10830` `SEC-P1-7`).
///
/// Non-destructive:
/// - Never alters `Tombstoned`.
/// - When `Quarantined`, preserves `LifecycleState::Quarantined` AND still
///   stamps `metadata.contamination` (with `prior_state = Open`) so a later
///   dequarantine transitions `Quarantined -> Contaminated` instead of `Open`.
/// - For all other non-contaminated states, stamps `metadata.contamination`
///   and sets `LifecycleState::Contaminated`.
pub fn mark_memory_contaminated(mem: &mut Memory, contaminated_from: &str) {
    use ai_memory_core::trust_kernel::federation_authz::{
        InboundTaintAction, TaintLifecycleKind, evaluate_inbound_taint_transition,
    };
    let cur = mem.lifecycle_state;
    let already_has_marker = mem
        .metadata
        .get(CONTAMINATION_METADATA_KEY)
        .is_some_and(|v| !v.is_null());
    let cur_kind = match cur {
        LifecycleState::Tombstoned => TaintLifecycleKind::Tombstoned,
        LifecycleState::Quarantined => TaintLifecycleKind::Quarantined,
        LifecycleState::Contaminated => TaintLifecycleKind::Contaminated,
        _ => TaintLifecycleKind::Normal,
    };
    let prior_state = match evaluate_inbound_taint_transition(cur_kind, already_has_marker) {
        InboundTaintAction::NoOp => return,
        InboundTaintAction::KeepQuarantinedStampMarker => LifecycleState::Open,
        InboundTaintAction::TransitionToContaminated => cur,
    };
    let now = chrono::Utc::now().to_rfc3339();
    let extra = [(
        REASON_KEY,
        serde_json::Value::String(REASON_INBOUND_ANCESTOR.to_string()),
    )];
    let marker = contamination_marker::build(prior_state, contaminated_from, &now, &extra);
    if !mem.metadata.is_object() {
        mem.metadata = serde_json::json!({});
    }
    if let Some(map) = mem.metadata.as_object_mut() {
        map.insert(CONTAMINATION_METADATA_KEY.to_string(), marker);
    }
    if cur != LifecycleState::Quarantined {
        mem.lifecycle_state = LifecycleState::Contaminated;
    }
    tracing::warn!(
        target: TRACE_TARGET,
        memory_id = %mem.id,
        namespace = %mem.namespace,
        contaminated_from = %contaminated_from,
        preserved_quarantine = (cur == LifecycleState::Quarantined),
        "federation receive: auto-stamped inbound descendant contaminated because \
         a local provenance ancestor is contaminated (#10646 G-05 / #10830 SEC-P1-7)"
    );
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_api {
    use super::*;
    pub use crate::models::vocab::CONTAMINATION_METADATA_KEY;
    pub const REASON_INBOUND_ANCESTOR: &str =
        crate::models::federation_store_dto::REASON_INBOUND_ANCESTOR;
    pub const REASON_KEY: &str = crate::models::federation_store_dto::REASON_KEY;

    pub fn find_contaminated_ancestor_sqlite(
        conn: &rusqlite::Connection,
        memory_id: &str,
        inline_parent_ids: &[String],
    ) -> anyhow::Result<Option<String>> {
        super::find_contaminated_ancestor_sqlite(conn, memory_id, inline_parent_ids)
    }

    pub fn propagate_inbound_link_taint_sqlite(
        conn: &rusqlite::Connection,
        source_id: &str,
        target_id: &str,
        relation: &str,
    ) -> anyhow::Result<bool> {
        super::propagate_inbound_link_taint_sqlite(conn, source_id, target_id, relation)
    }

    pub fn collect_inline_parent_ids(
        mem: &Memory,
        batch_links: &[(&str, &str, &str)],
    ) -> Vec<String> {
        super::collect_inline_parent_ids(mem, batch_links)
    }

    pub fn mark_memory_contaminated(mem: &mut Memory, contaminated_from: &str) {
        super::mark_memory_contaminated(mem, contaminated_from);
    }
}

// (tests relocated to tests/it_sqlite_federation/federation_inbound_taint_tests.rs.)
