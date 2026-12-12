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

use anyhow::Result;
use rusqlite::{Connection, params};

use crate::models::{LifecycleState, Memory, MemoryLinkRelation};
use crate::storage::{
    CONTAMINATION_METADATA_KEY, LINEAGE_MAX_DEPTH, StampAuthority, contamination_marker,
};

/// Tracing target for inbound ancestor taint events (identifying fields only;
/// never logs memory content or secrets).
pub(crate) const TRACE_TARGET: &str = "federation.inbound_taint";

/// Metadata key / value recorded inside `metadata.contamination` when a row is
/// tainted by this inbound guard.
pub(crate) const REASON_KEY: &str = "reason";
pub(crate) const REASON_INBOUND_ANCESTOR: &str = "inbound_ancestor_contaminated";

/// Metadata key holding inline consolidation/derivation parent IDs (`#1784`).
const META_KEY_DERIVED_FROM: &str = "derived_from";

/// Operations routed through `MemoryStore::inbound_taint_op` so both SQLite
/// and PostgreSQL share one narrow trait surface.
#[derive(Debug, Clone, Copy)]
pub enum InboundTaintOp<'a> {
    /// Return `Some(contaminated_ancestor_id)` if `memory_id` has any locally
    /// `contaminated` provenance ancestor (checking `extra_parents` plus local
    /// `memory_links` up to [`LINEAGE_MAX_DEPTH`]).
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

/// Collect deduplicated parent IDs referenced inline by `mem`
/// (`metadata.derived_from`, `citations`) or by same-batch inbound links
/// `(source_id, target_id, relation)` where `source_id == mem.id` and
/// `relation` is a provenance edge. Excludes `mem.id` itself.
#[must_use]
pub(crate) fn collect_inline_parent_ids(
    mem: &Memory,
    batch_links: &[(&str, &str, &str)],
) -> Vec<String> {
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

/// Mark an in-memory inbound `Memory` as `LifecycleState::Contaminated` before
/// merge/insert, recording the reversible `metadata.contamination` marker.
///
/// Non-destructive: never downgrades a stronger system-only state
/// (`Quarantined` / `Tombstoned`) or overwrites an existing `Contaminated`
/// state.
pub(crate) fn mark_memory_contaminated(mem: &mut Memory, contaminated_from: &str) {
    let cur = mem.lifecycle_state;
    if cur == LifecycleState::Contaminated || cur.is_system_only() {
        return;
    }
    let now = chrono::Utc::now().to_rfc3339();
    let extra = [(
        REASON_KEY,
        serde_json::Value::String(REASON_INBOUND_ANCESTOR.to_string()),
    )];
    let marker = contamination_marker::build(cur, contaminated_from, &now, &extra);
    if !mem.metadata.is_object() {
        mem.metadata = serde_json::json!({});
    }
    if let Some(map) = mem.metadata.as_object_mut() {
        map.insert(CONTAMINATION_METADATA_KEY.to_string(), marker);
    }
    mem.lifecycle_state = LifecycleState::Contaminated;
    tracing::warn!(
        target: TRACE_TARGET,
        memory_id = %mem.id,
        namespace = %mem.namespace,
        contaminated_from = %contaminated_from,
        "federation receive: auto-stamped inbound descendant contaminated because \
         a local provenance ancestor is contaminated (#10646 G-05)"
    );
}

/// Check whether `id` exists locally on SQLite with `lifecycle_state = 'contaminated'`.
fn is_contaminated_sqlite(conn: &Connection, id: &str) -> Result<bool> {
    Ok(crate::db::get_any(conn, id)?
        .is_some_and(|m| m.lifecycle_state == LifecycleState::Contaminated))
}

/// Find any locally `contaminated` provenance ancestor of `memory_id` on
/// SQLite, checking:
/// 1. Direct candidate parents in `extra_parents` (and their bounded local
///    provenance ancestors via `lineage_ancestors`), and
/// 2. Existing local provenance ancestors of `memory_id` in `memory_links`.
pub(crate) fn find_contaminated_ancestor_sqlite(
    conn: &Connection,
    memory_id: &str,
    extra_parents: &[String],
) -> Result<Option<String>> {
    let mut visited = HashSet::<String>::new();

    for parent_id in extra_parents {
        if visited.insert(parent_id.clone()) && is_contaminated_sqlite(conn, parent_id)? {
            return Ok(Some(parent_id.clone()));
        }
        if let Ok(ancestors) = crate::storage::lineage_ancestors(conn, parent_id, LINEAGE_MAX_DEPTH)
        {
            for node in ancestors {
                if visited.insert(node.id.clone()) && is_contaminated_sqlite(conn, &node.id)? {
                    return Ok(Some(node.id));
                }
            }
        }
    }

    if let Ok(ancestors) = crate::storage::lineage_ancestors(conn, memory_id, LINEAGE_MAX_DEPTH) {
        for node in ancestors {
            if visited.insert(node.id.clone()) && is_contaminated_sqlite(conn, &node.id)? {
                return Ok(Some(node.id));
            }
        }
    }

    Ok(None)
}

/// Stamp `memory_id` (and any of its local provenance descendants) `Contaminated`
/// on SQLite when an inbound row or link connects it to a locally-contaminated
/// ancestor.
///
/// Idempotent and non-destructive: skips rows already `Contaminated`,
/// `Quarantined`, or `Tombstoned`, and bumps `version = version + 1`.
pub(crate) fn stamp_inbound_contaminated_sqlite(
    conn: &Connection,
    memory_id: &str,
    contaminated_from: &str,
) -> Result<bool> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let Some(existing) = crate::db::get_any(conn, memory_id)? else {
        return Ok(false);
    };
    let cur = existing.lifecycle_state;
    let cur_str = cur.as_str();
    let mut stamped_self = false;
    if cur != LifecycleState::Contaminated && !cur.is_system_only() {
        let now = chrono::Utc::now().to_rfc3339();
        let extra = [(
            REASON_KEY,
            serde_json::Value::String(REASON_INBOUND_ANCESTOR.to_string()),
        )];
        let mut meta = if existing.metadata.is_object() {
            existing.metadata
        } else {
            serde_json::json!({})
        };
        if let Some(map) = meta.as_object_mut() {
            map.insert(
                CONTAMINATION_METADATA_KEY.to_string(),
                contamination_marker::build(cur, contaminated_from, &now, &extra),
            );
        }
        let meta_ser = serde_json::to_string(&meta)?;
        let n = conn.execute(
            "UPDATE memories SET lifecycle_state = ?1, metadata = ?2, updated_at = ?3, \
             version = version + 1 WHERE id = ?4 AND lifecycle_state = ?5",
            params![
                LifecycleState::Contaminated.as_str(),
                meta_ser,
                now,
                memory_id,
                cur_str
            ],
        )?;
        stamped_self = n == 1;
        if stamped_self {
            tracing::warn!(
                target: TRACE_TARGET,
                memory_id = %memory_id,
                contaminated_from = %contaminated_from,
                "federation receive: stamped local row contaminated from inbound \
                 contaminated ancestor (#10646 G-05)"
            );
        }
    }
    // Cascade to any local provenance descendants of `memory_id` as well.
    let _ = crate::storage::stamp_contaminated_descendants_as(
        conn,
        memory_id,
        LINEAGE_MAX_DEPTH,
        StampAuthority::Admin,
    )?;
    Ok(stamped_self)
}

/// After applying an inbound link `(source_id -> target_id, relation)` on
/// SQLite, if `relation` is a provenance edge and `target_id` is locally
/// `contaminated`, stamp `source_id` and its local descendants `Contaminated`.
pub(crate) fn propagate_inbound_link_taint_sqlite(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
) -> Result<bool> {
    if !is_lineage_relation(relation) {
        return Ok(false);
    }
    if !is_contaminated_sqlite(conn, target_id)? {
        return Ok(false);
    }
    stamp_inbound_contaminated_sqlite(conn, source_id, target_id)
}

/// Dispatch [`InboundTaintOp`] against a SQLite connection.
#[cfg(feature = "sal")]
pub(crate) fn inbound_taint_op_sqlite(
    conn: &Connection,
    op: InboundTaintOp<'_>,
) -> Result<Option<String>> {
    match op {
        InboundTaintOp::FindContaminatedAncestor {
            memory_id,
            extra_parents,
        } => find_contaminated_ancestor_sqlite(conn, memory_id, extra_parents),
        InboundTaintOp::StampContaminated {
            memory_id,
            contaminated_from,
        } => {
            if stamp_inbound_contaminated_sqlite(conn, memory_id, contaminated_from)? {
                Ok(Some(memory_id.to_string()))
            } else {
                Ok(None)
            }
        }
        InboundTaintOp::PropagateLink {
            source_id,
            target_id,
            relation,
        } => {
            if propagate_inbound_link_taint_sqlite(conn, source_id, target_id, relation)? {
                Ok(Some(source_id.to_string()))
            } else {
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ConfidenceSource, MemoryKind, Tier};

    fn test_mem(id: &str, ns: &str, lifecycle_state: LifecycleState) -> Memory {
        let now = chrono::Utc::now().to_rfc3339();
        Memory {
            id: id.to_string(),
            tier: Tier::Mid,
            namespace: ns.to_string(),
            title: format!("title-{id}"),
            content: format!("content-{id}"),
            tags: vec!["g05".to_string()],
            priority: 5,
            confidence: 0.8,
            source: "api".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({ "agent_id": "ai:peer-a", "scope": "collective" }),
            reflection_depth: 0,
            memory_kind: MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state,
            cid: None,
            valid_from: None,
            valid_until: None,
        }
    }

    #[test]
    fn collect_inline_parent_ids_gathers_derived_from_citations_and_batch_links() {
        let mut m = test_mem("child-1", "ns/g05", LifecycleState::Open);
        m.metadata["derived_from"] = serde_json::json!(["parent-a", "child-1", "parent-b"]);
        m.citations = vec![
            crate::models::Citation {
                uri: "memory:parent-b".to_string(),
                accessed_at: m.created_at.clone(),
                hash: None,
                span: None,
            },
            crate::models::Citation {
                uri: "parent-c".to_string(),
                accessed_at: m.created_at.clone(),
                hash: None,
                span: None,
            },
        ];
        let batch = vec![
            ("child-1", "parent-d", "derived_from"),
            ("child-1", "parent-e", "reflects_on"),
            ("child-1", "ignored-rel", "related_to"),
            ("other-child", "ignored-other", "derived_from"),
        ];
        let parents = collect_inline_parent_ids(&m, &batch);
        assert_eq!(
            parents,
            vec!["parent-a", "parent-b", "parent-c", "parent-d", "parent-e"]
        );
    }

    #[test]
    fn mark_memory_contaminated_preserves_quarantined_and_stamps_open() {
        let mut open = test_mem("m-open", "ns/g05", LifecycleState::Open);
        mark_memory_contaminated(&mut open, "root-bad");
        assert_eq!(open.lifecycle_state, LifecycleState::Contaminated);
        assert_eq!(
            open.metadata[CONTAMINATION_METADATA_KEY]["contaminated_from"],
            "root-bad"
        );
        assert_eq!(
            open.metadata[CONTAMINATION_METADATA_KEY][REASON_KEY],
            REASON_INBOUND_ANCESTOR
        );

        // Quarantined is stronger (system-only) and must NOT be downgraded.
        let mut quarantined = test_mem("m-quar", "ns/g05", LifecycleState::Quarantined);
        mark_memory_contaminated(&mut quarantined, "root-bad");
        assert_eq!(quarantined.lifecycle_state, LifecycleState::Quarantined);
    }

    #[test]
    fn sqlite_ancestor_taint_detects_direct_transitive_and_post_link_reinfection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conn = crate::db::open(&dir.path().join("g05.db")).expect("open sqlite");

        // Seed contaminated root + clean intermediate child linked via derived_from.
        let root = test_mem("root-bad", "ns/g05", LifecycleState::Contaminated);
        let mid = test_mem("mid-node", "ns/g05", LifecycleState::Open);
        crate::db::insert(&conn, &root).expect("insert root");
        crate::db::insert(&conn, &mid).expect("insert mid");
        crate::db::create_link(&conn, "mid-node", "root-bad", "derived_from").expect("link");

        // Direct parent check
        let found =
            find_contaminated_ancestor_sqlite(&conn, "fresh-child", &["root-bad".to_string()])
                .expect("find direct");
        assert_eq!(found.as_deref(), Some("root-bad"));

        // Transitive parent check (grandchild -> mid-node -> root-bad)
        let found_trans =
            find_contaminated_ancestor_sqlite(&conn, "grandchild", &["mid-node".to_string()])
                .expect("find transitive");
        assert_eq!(found_trans.as_deref(), Some("root-bad"));

        // Post-link propagation stamps `mid-node` when link arrives after memory
        let stamped =
            propagate_inbound_link_taint_sqlite(&conn, "mid-node", "root-bad", "derived_from")
                .expect("propagate link");
        assert!(stamped, "mid-node must be stamped contaminated");
        let after = crate::db::get_any(&conn, "mid-node")
            .expect("get_any")
            .expect("exists");
        assert_eq!(after.lifecycle_state, LifecycleState::Contaminated);

        // Non-lineage link does NOT propagate taint
        let clean = test_mem("unrelated", "ns/g05", LifecycleState::Open);
        crate::db::insert(&conn, &clean).expect("insert unrelated");
        let not_stamped =
            propagate_inbound_link_taint_sqlite(&conn, "unrelated", "root-bad", "related_to")
                .expect("related_to ignored");
        assert!(!not_stamped);
    }

    #[test]
    fn g04_pull_quarantine_applies_to_authorless_under_staged_rollout() {
        let mut mem = test_mem("m-g04-pull", "ns/g04", LifecycleState::Open);
        mem.metadata = serde_json::json!({ "attest_level": "agent_attested" });
        // Strict default: refused fail-closed.
        assert!(
            !crate::handlers::federation_receive::attest_inbound_pull_memory_with_policy(
                &mut mem, None, true
            )
        );
        // Staged rollout: downgraded to claimed, then quarantined when knob is on.
        assert!(
            crate::handlers::federation_receive::attest_inbound_pull_memory_with_policy(
                &mut mem, None, false
            )
        );
        crate::handlers::federation_receive::maybe_quarantine_unattributed(&mut mem, true);
        assert_eq!(mem.lifecycle_state, LifecycleState::Quarantined);
    }
}
