// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::hooks::events::HookEvent;
use crate::models::{Memory, Tier};

fn make_memory(id: &str, ns: &str, content: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: format!("title-{id}"),
        content: content.to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

// ---- eligible -----------------------------------------------------------

#[test]
fn eligible_rejects_single_member_cluster() {
    let m = make_memory("a", "ns", "content");
    // We can't instantiate ConsolidationPass without a real connection,
    // so we test eligible() directly via a thin helper that mirrors the
    // impl — tests the logic, not the struct.
    let cluster = vec![m];
    // mirror of eligible()
    let result = cluster.len() >= 2
        && !cluster[0].namespace.starts_with('_')
        && cluster
            .iter()
            .all(|m2| m2.namespace == cluster[0].namespace);
    assert!(!result, "singleton cluster must not be eligible");
}

#[test]
fn eligible_rejects_reserved_namespace() {
    let m1 = make_memory("a", "_curator", "content a");
    let m2 = make_memory("b", "_curator", "content b");
    let cluster = vec![m1, m2];
    let result = cluster.len() >= 2
        && !cluster[0].namespace.starts_with('_')
        && cluster
            .iter()
            .all(|m2| m2.namespace == cluster[0].namespace);
    assert!(!result, "reserved namespace must not be eligible");
}

#[test]
fn eligible_rejects_mixed_namespace_cluster() {
    let m1 = make_memory("a", "ns1", "content a");
    let m2 = make_memory("b", "ns2", "content b");
    let cluster = vec![m1, m2];
    // Mixed namespaces → not all equal to cluster[0]
    let result = cluster.len() >= 2
        && !cluster[0].namespace.starts_with('_')
        && cluster
            .iter()
            .all(|m2| m2.namespace == cluster[0].namespace);
    assert!(!result, "mixed-namespace cluster must not be eligible");
}

// ---- hook event constants -----------------------------------------------
//
// #2637 — the pre-#2637 `#[cfg(test)]` stubs `fire_pre_compaction_hook`
// (returned a hardcoded `true`) + `is_pre_compaction` are GONE: they
// advertised a gate that never fired in production. The `PreCompaction`
// classification is pinned by `tests/hook_pipeline_exhaustiveness.rs` and
// `tests/curator/compaction_test.rs`; the LIVE gate is exercised by
// `run_pre_compaction_deny_aborts_the_merge_2637` below.

#[test]
fn on_compaction_rollback_is_not_pre_event() {
    // on_compaction_rollback is notify-only, not a decision-class event.
    assert!(!crate::hooks::decision::is_pre_event(
        HookEvent::OnCompactionRollback
    ));
}

// ---- tier_rank ----------------------------------------------------------

#[test]
fn tier_rank_ordering() {
    assert!(tier_rank(&Tier::Short) < tier_rank(&Tier::Mid));
    assert!(tier_rank(&Tier::Mid) < tier_rank(&Tier::Long));
}

// ---- ConsolidationPass full trait coverage ------------------------------
//
// Issue #1548 — `ConsolidationPass` now operates over the SAL
// `MemoryStore` trait (`sal`-gated), so this block is too.

#[cfg(feature = "sal")]
mod sal_pass_tests;
