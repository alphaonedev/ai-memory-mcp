// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 Wave 1A (`G-04` + `G-05`) — Dual-backend (SQLite + PostgreSQL)
//! integration proofs for:
//! - `G-05`: Pre-apply inbound ancestor taint guard and post-link taint
//!   propagation via `MemoryStore::inbound_taint_op` on both `SqliteStore` and
//!   `PostgresStore` (closing the rewound-node re-infection loop).

// consolidated: promoted inner attribute to parent module

use ai_memory::federation::inbound_taint::InboundTaintOp;
use ai_memory::models::{
    ConfidenceSource, LifecycleState, Memory, MemoryKind, MemoryLink, MemoryLinkRelation, Tier,
};
use ai_memory::store::CallerContext;
use ai_memory::store::{MemoryStoreCore, MemoryStoreFederation, MemoryStoreSafety};

fn make_mem(id: &str, ns: &str, lifecycle_state: LifecycleState) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: format!("w1a-{id}"),
        content: format!("content-{id}"),
        tags: vec!["boid-w1a".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "api".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({ "agent_id": "ai:w1a-peer", "scope": "collective" }),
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

#[tokio::test]
async fn g05_sqlite_store_inbound_taint_blocks_descendant_reinfection() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("w1a-g05.db");
    let store = ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("open sqlite store");
    let admin = CallerContext::for_admin("operator:w1a-sqlite");
    let ns = format!("w1a-g05-{}", uuid::Uuid::new_v4().simple());

    let root_id = format!("root-{}", uuid::Uuid::new_v4().simple());
    let child_id = format!("child-{}", uuid::Uuid::new_v4().simple());
    let grandchild_id = format!("grand-{}", uuid::Uuid::new_v4().simple());

    // 1. Seed root as Open, then rewind (contaminate) it.
    let root = make_mem(&root_id, &ns, LifecycleState::Open);
    store.store(&admin, &root).await.expect("store root");
    store
        .swarm_rewind(&admin, &root_id, 5, "memory", &[], false)
        .await
        .expect("rewind root");

    // 2. Pre-apply ancestor check finds `root_id` via extra_parents.
    let found = store
        .inbound_taint_op(InboundTaintOp::FindContaminatedAncestor {
            memory_id: &child_id,
            extra_parents: std::slice::from_ref(&root_id),
        })
        .await
        .expect("find ancestor");
    assert_eq!(found.as_deref(), Some(root_id.as_str()));

    // 3. Seed child + grandchild as Open, then apply inbound `derived_from` link
    //    child -> root and grandchild -> child; PropagateLink must taint BOTH.
    let child = make_mem(&child_id, &ns, LifecycleState::Open);
    let grandchild = make_mem(&grandchild_id, &ns, LifecycleState::Open);
    store.store(&admin, &child).await.expect("store child");
    store
        .store(&admin, &grandchild)
        .await
        .expect("store grandchild");
    let gc_link = MemoryLink {
        source_id: grandchild_id.clone(),
        target_id: child_id.clone(),
        relation: MemoryLinkRelation::DerivedFrom,
        attest_level: Some("unsigned".to_string()),
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        source_cid: None,
        target_cid: None,
        observed_by: None,
        signature: None,
    };
    store
        .apply_remote_link_authorized(&admin, &gc_link, "unsigned", &|_, _| true)
        .await
        .expect("link grandchild -> child");
    let rc_link = MemoryLink {
        source_id: child_id.clone(),
        target_id: root_id.clone(),
        relation: MemoryLinkRelation::DerivedFrom,
        attest_level: Some("unsigned".to_string()),
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        source_cid: None,
        target_cid: None,
        observed_by: None,
        signature: None,
    };
    store
        .apply_remote_link_authorized(&admin, &rc_link, "unsigned", &|_, _| true)
        .await
        .expect("link child -> root");

    let stamped = store
        .inbound_taint_op(InboundTaintOp::PropagateLink {
            source_id: &child_id,
            target_id: &root_id,
            relation: MemoryLinkRelation::DerivedFrom.as_str(),
        })
        .await
        .expect("propagate link");
    assert_eq!(stamped.as_deref(), Some(child_id.as_str()));

    // Both child and grandchild are now hidden from ordinary get() (Contaminated).
    assert!(
        store.get(&admin, &child_id).await.is_err(),
        "child must be hidden after inbound link taint propagation"
    );
    assert!(
        store.get(&admin, &grandchild_id).await.is_err(),
        "grandchild must be transitively hidden after inbound link taint propagation"
    );
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn g05_postgres_store_inbound_taint_blocks_descendant_reinfection() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        return;
    };
    let pg = ai_memory::store::postgres::PostgresStore::connect(&url)
        .await
        .expect("connect postgres");
    let admin = CallerContext::for_admin("operator:w1a-pg");
    let ns = format!("w1a-g05-pg-{}", uuid::Uuid::new_v4().simple());

    let root_id = format!("root-pg-{}", uuid::Uuid::new_v4().simple());
    let child_id = format!("child-pg-{}", uuid::Uuid::new_v4().simple());
    let grandchild_id = format!("grand-pg-{}", uuid::Uuid::new_v4().simple());

    let root = make_mem(&root_id, &ns, LifecycleState::Open);
    pg.store(&admin, &root).await.expect("pg store root");
    pg.swarm_rewind(&admin, &root_id, 5, "memory", &[], false)
        .await
        .expect("pg rewind root");

    // 1. Pre-apply ancestor check finds `root_id`.
    let found = pg
        .inbound_taint_op(InboundTaintOp::FindContaminatedAncestor {
            memory_id: &child_id,
            extra_parents: std::slice::from_ref(&root_id),
        })
        .await
        .expect("pg find ancestor");
    assert_eq!(found.as_deref(), Some(root_id.as_str()));

    // 2. Seed child + grandchild as Open, link grandchild -> child -> root,
    //    and run PropagateLink on PG.
    let child = make_mem(&child_id, &ns, LifecycleState::Open);
    let grandchild = make_mem(&grandchild_id, &ns, LifecycleState::Open);
    pg.store(&admin, &child).await.expect("pg store child");
    pg.store(&admin, &grandchild)
        .await
        .expect("pg store grandchild");
    let gc_link = MemoryLink {
        source_id: grandchild_id.clone(),
        target_id: child_id.clone(),
        relation: MemoryLinkRelation::DerivedFrom,
        attest_level: Some("unsigned".to_string()),
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        source_cid: None,
        target_cid: None,
        observed_by: None,
        signature: None,
    };
    pg.apply_remote_link_authorized(&admin, &gc_link, "unsigned", &|_, _| true)
        .await
        .expect("pg link grandchild -> child");
    let rc_link = MemoryLink {
        source_id: child_id.clone(),
        target_id: root_id.clone(),
        relation: MemoryLinkRelation::DerivedFrom,
        attest_level: Some("unsigned".to_string()),
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        source_cid: None,
        target_cid: None,
        observed_by: None,
        signature: None,
    };
    pg.apply_remote_link_authorized(&admin, &rc_link, "unsigned", &|_, _| true)
        .await
        .expect("pg link child -> root");

    let stamped = pg
        .inbound_taint_op(InboundTaintOp::PropagateLink {
            source_id: &child_id,
            target_id: &root_id,
            relation: MemoryLinkRelation::DerivedFrom.as_str(),
        })
        .await
        .expect("pg propagate link");
    assert_eq!(stamped.as_deref(), Some(child_id.as_str()));

    assert!(
        pg.get(&admin, &child_id).await.is_err(),
        "pg child must be hidden after inbound link taint propagation"
    );
    assert!(
        pg.get(&admin, &grandchild_id).await.is_err(),
        "pg grandchild must be transitively hidden after inbound link taint propagation"
    );

    // Clean up our PG test rows.
    let _ = sqlx::query("DELETE FROM memory_links WHERE source_id = $1 OR source_id = $2")
        .bind(&child_id)
        .bind(&grandchild_id)
        .execute(pg.pool())
        .await;
    let _ = sqlx::query("DELETE FROM memories WHERE namespace = $1")
        .bind(&ns)
        .execute(pg.pool())
        .await;
}
