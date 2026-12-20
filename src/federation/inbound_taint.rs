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
pub(crate) use crate::models::federation_store_dto::{
    REASON_INBOUND_ANCESTOR, REASON_KEY, TRACE_TARGET, is_lineage_relation,
};
use crate::models::{LifecycleState, Memory};
#[cfg(feature = "sal")]
#[allow(unused_imports)]
pub(crate) use crate::storage::sqlite_federation_helpers::inbound_taint_op_sqlite;
pub(crate) use crate::storage::sqlite_federation_helpers::{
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
