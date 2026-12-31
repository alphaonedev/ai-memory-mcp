// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated from `ai_memory::federation::inbound_taint` (#10749 Phase 3C A13).

use ai_memory::federation::inbound_taint::test_api::{
    CONTAMINATION_METADATA_KEY, REASON_INBOUND_ANCESTOR, REASON_KEY, collect_inline_parent_ids,
    find_contaminated_ancestor_sqlite, mark_memory_contaminated,
    propagate_inbound_link_taint_sqlite,
};
use ai_memory::models::{ConfidenceSource, LifecycleState, Memory, MemoryKind, Tier};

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
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

#[test]
fn collect_inline_parent_ids_gathers_derived_from_citations_and_batch_links() {
    let mut m = test_mem("child-1", "ns/g05", LifecycleState::Open);
    m.metadata["derived_from"] = serde_json::json!(["parent-a", "child-1", "parent-b"]);
    m.citations = vec![
        ai_memory::models::Citation {
            uri: "memory:parent-b".to_string(),
            accessed_at: m.created_at.clone(),
            hash: None,
            span: None,
        },
        ai_memory::models::Citation {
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
    let conn = ai_memory::db::open(&dir.path().join("g05.db")).expect("open sqlite");

    // Seed contaminated root + clean intermediate child linked via derived_from.
    let root = test_mem("root-bad", "ns/g05", LifecycleState::Contaminated);
    let mid = test_mem("mid-node", "ns/g05", LifecycleState::Open);
    ai_memory::db::insert(&conn, &root).expect("insert root");
    ai_memory::db::insert(&conn, &mid).expect("insert mid");
    ai_memory::db::create_link(&conn, "mid-node", "root-bad", "derived_from").expect("link");

    // Direct parent check
    let found = find_contaminated_ancestor_sqlite(&conn, "fresh-child", &["root-bad".to_string()])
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
    let after = ai_memory::db::get_any(&conn, "mid-node")
        .expect("get_any")
        .expect("exists");
    assert_eq!(after.lifecycle_state, LifecycleState::Contaminated);

    // Non-lineage link does NOT propagate taint
    let clean = test_mem("unrelated", "ns/g05", LifecycleState::Open);
    ai_memory::db::insert(&conn, &clean).expect("insert unrelated");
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
        !ai_memory::handlers::federation_receive::attest_inbound_pull_memory_with_policy_for_test(
            &mut mem, None, true
        )
    );
    // Staged rollout: downgraded to claimed, then quarantined when knob is on.
    assert!(
        ai_memory::handlers::federation_receive::attest_inbound_pull_memory_with_policy_for_test(
            &mut mem, None, false
        )
    );
    ai_memory::handlers::federation_receive::maybe_quarantine_unattributed_for_test(&mut mem, true);
    assert_eq!(mem.lifecycle_state, LifecycleState::Quarantined);
}
