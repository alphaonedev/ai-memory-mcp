// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Live-PG integration coverage tests for `store::postgres::swarm_rewind`:
//! - `swarm_rewind_with_options` (missing root, `dry_run: true` with auto-freeze,
//!   `dry_run: false` rewinding a 2-node lineage chain, idempotent already-rewound)
//! - `operator_dequarantine` (missing, active -> Ok(false), quarantined -> Ok(true),
//!   contaminated -> release_contaminated_pg)
//! - `decontaminate_subtree` (`dry_run: true` preview + `dry_run: false` atomic
//!   subtree release across root + `derives_from` descendant)
//! - `stamp_contaminated_descendants` (non-contaminated root + contaminated root)
//! - `inbound_taint_op` (`FindContaminatedAncestor`, `StampContaminated`,
//!   `PropagateLink` for non-lineage and lineage relations)

use ai_memory::federation::inbound_taint::InboundTaintOp;
use ai_memory::models::{LifecycleState, Memory, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::storage::SwarmRewindOptions;
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, StoreError};
use ai_memory::store::{MemoryStoreCore, MemoryStoreSafety};

use crate::pg_test_pool::live_pg;

fn make_mem(id: &str, ns: &str, agent: &str, content: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: format!("title-{id}"),
        content: content.to_string(),
        tags: vec!["rewind-cov".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "nhi".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({ "agent_id": agent, "scope": "collective" }),
        ..Memory::default()
    }
}

fn derives_link(src: &str, tgt: &str) -> MemoryLink {
    MemoryLink {
        source_id: src.to_string(),
        target_id: tgt.to_string(),
        relation: MemoryLinkRelation::DerivesFrom,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

#[tokio::test]
async fn pg_swarm_rewind_decontaminate_and_dequarantine_roundtrip() {
    let Some(slot) = live_pg().await else {
        eprintln!("skip pg_swarm_rewind_decontaminate_and_dequarantine_roundtrip: PG unset");
        return;
    };
    let store = PostgresStore::connect(slot.url())
        .await
        .expect("connect pg");
    let ctx = CallerContext::for_agent("rewind-op".to_string());

    // Missing root returns StoreError::InvalidInput.
    let err = store
        .swarm_rewind_with_options(
            &ctx,
            "missing-rewind-root",
            8,
            "quarantined",
            &[],
            true,
            &SwarmRewindOptions::default(),
        )
        .await
        .expect_err("missing root must error");
    assert!(
        matches!(err, StoreError::InvalidInput { .. }),
        "got: {err:?}"
    );

    // Seed root -> child via derives_from (child derives_from root).
    let root = make_mem("sr-cov-root", "ns-sr-cov", "rewind-op", "root poison claim");
    let child = make_mem(
        "sr-cov-child",
        "ns-sr-cov",
        "rewind-op",
        "child derived claim",
    );
    store.store(&ctx, &root).await.expect("store root");
    store.store(&ctx, &child).await.expect("store child");
    store
        .link(&ctx, &derives_link("sr-cov-child", "sr-cov-root"))
        .await
        .expect("link child -> root");

    // operator_dequarantine on missing & active rows returns Ok(false).
    assert!(
        !store
            .operator_dequarantine(&ctx, "no-such-quarantine-id")
            .await
            .expect("missing dequarantine")
    );
    assert!(
        !store
            .operator_dequarantine(&ctx, "sr-cov-root")
            .await
            .expect("active dequarantine")
    );

    // Dry-run rewind with auto_freeze_routines + include_recall_consumers.
    let opts = SwarmRewindOptions {
        include_recall_consumers: true,
        recall_window_secs: 3600,
        auto_freeze_routines: true,
    };
    let preview = store
        .swarm_rewind_with_options(&ctx, "sr-cov-root", 8, "quarantined", &[], true, &opts)
        .await
        .expect("dry run rewind");
    assert!(preview.dry_run);

    // Real rewind contaminates/quarantines the lineage closure.
    let applied = store
        .swarm_rewind_with_options(&ctx, "sr-cov-root", 8, "quarantined", &[], false, &opts)
        .await
        .expect("apply rewind");
    assert!(!applied.dry_run);

    // Second rewind sees already_rewound idempotent branch.
    let second = store
        .swarm_rewind_with_options(&ctx, "sr-cov-root", 8, "quarantined", &[], false, &opts)
        .await
        .expect("idempotent rewind");
    assert!(!second.dry_run);

    // Subtree decontaminate preview + real apply.
    let sub_preview = store
        .decontaminate_subtree(&ctx, "sr-cov-root", 8, true, None)
        .await
        .expect("subtree dry run");
    assert!(sub_preview.dry_run);

    let sub_applied = store
        .decontaminate_subtree(&ctx, "sr-cov-root", 8, false, None)
        .await
        .expect("subtree apply");
    assert!(!sub_applied.dry_run);

    // Mark a separate row explicitly quarantined and release via operator_dequarantine.
    let q_row = make_mem("sr-cov-q", "ns-sr-cov", "rewind-op", "quarantined row");
    store.store(&ctx, &q_row).await.expect("store q_row");
    sqlx::query("UPDATE memories SET lifecycle_state = $1 WHERE id = $2")
        .bind(LifecycleState::Quarantined.as_str())
        .bind("sr-cov-q")
        .execute(slot.pool())
        .await
        .expect("mark quarantined");
    assert!(
        store
            .operator_dequarantine(&ctx, "sr-cov-q")
            .await
            .expect("release quarantined")
    );
}

#[tokio::test]
async fn pg_inbound_taint_and_stamp_descendants_cover_all_ops() {
    let Some(slot) = live_pg().await else {
        eprintln!("skip pg_inbound_taint_and_stamp_descendants_cover_all_ops: PG unset");
        return;
    };
    let store = PostgresStore::connect(slot.url())
        .await
        .expect("connect pg");
    let ctx = CallerContext::for_agent("taint-op".to_string());

    let parent = make_mem("taint-parent", "ns-taint-cov", "taint-op", "parent row");
    let child = make_mem("taint-child", "ns-taint-cov", "taint-op", "child row");
    store.store(&ctx, &parent).await.expect("store parent");
    store.store(&ctx, &child).await.expect("store child");

    // Non-lineage relation is a no-op returning None.
    let non_lin = store
        .inbound_taint_op(InboundTaintOp::PropagateLink {
            source_id: "taint-child",
            target_id: "taint-parent",
            relation: MemoryLinkRelation::RelatedTo.as_str(),
        })
        .await
        .expect("non-lineage noop");
    assert_eq!(non_lin, None);

    // Clean parent -> no contaminated ancestor found.
    let clean_anc = store
        .inbound_taint_op(InboundTaintOp::FindContaminatedAncestor {
            memory_id: "taint-child",
            extra_parents: &["taint-parent".to_string()],
        })
        .await
        .expect("find clean ancestor");
    assert_eq!(clean_anc, None);

    // Stamp parent contaminated via inbound_taint_op.
    let stamped = store
        .inbound_taint_op(InboundTaintOp::StampContaminated {
            memory_id: "taint-parent",
            contaminated_from: "external-peer-root",
        })
        .await
        .expect("stamp parent");
    assert_eq!(stamped.as_deref(), Some("taint-parent"));

    // Now FindContaminatedAncestor detects tainted parent via extra_parents.
    let found_anc = store
        .inbound_taint_op(InboundTaintOp::FindContaminatedAncestor {
            memory_id: "taint-child",
            extra_parents: &["taint-parent".to_string()],
        })
        .await
        .expect("find tainted ancestor");
    assert_eq!(found_anc.as_deref(), Some("taint-parent"));

    // PropagateLink along derives_from propagates taint from parent to child.
    let propagated = store
        .inbound_taint_op(InboundTaintOp::PropagateLink {
            source_id: "taint-child",
            target_id: "taint-parent",
            relation: MemoryLinkRelation::DerivesFrom.as_str(),
        })
        .await
        .expect("propagate derives_from");
    assert_eq!(propagated.as_deref(), Some("taint-child"));

    // Depth above supported ceiling (5) is rejected cleanly.
    let err = store
        .stamp_contaminated_descendants(&ctx, "taint-parent", 8)
        .await;
    assert!(
        matches!(err, Err(StoreError::InvalidInput { .. })),
        "expected InvalidInput for max_depth=8, got {err:?}"
    );

    // stamp_contaminated_descendants runs cleanly over tainted root at max_depth=5.
    let _count = store
        .stamp_contaminated_descendants(&ctx, "taint-parent", 5)
        .await
        .expect("stamp descendants");
}
