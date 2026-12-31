// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! High-yield SQLite unit coverage for `quarantine_archive.rs` and `recall_notify.rs`.

use super::*;
use crate::models::{LifecycleState, MemoryLink, MemoryLinkRelation, Tier};
use crate::store::{
    AdminImportRequest, CallerContext, Filter, LineageImportRequest, MemoryStoreCore, StoreError,
};

#[tokio::test]
async fn quarantine_and_decontaminate_lifecycle_covers_all_sqlite_impls() {
    let store = fresh_store();
    let admin = CallerContext::for_admin("ai:admin");
    let alice = CallerContext::for_agent("ai:alice");

    // Seed three quarantined memories + one contaminated root.
    let mut q1 = test_memory("q1", "quarantined payload one");
    q1.lifecycle_state = LifecycleState::Quarantined;
    q1.metadata = serde_json::json!({"agent_id": "alice", "attest_level": "agent_attested"});
    let q1_id = store.store(&admin, &q1).await.expect("store q1");

    let mut q2 = test_memory("q2", "quarantined payload two");
    q2.lifecycle_state = LifecycleState::Quarantined;
    let q2_id = store.store(&admin, &q2).await.expect("store q2");

    let mut q3 = test_memory("q3", "quarantined payload three");
    q3.lifecycle_state = LifecycleState::Quarantined;
    let q3_id = store.store(&admin, &q3).await.expect("store q3");

    let mut c1 = test_memory("c1", "contaminated root");
    c1.lifecycle_state = LifecycleState::Contaminated;
    let c1_id = store.store(&admin, &c1).await.expect("store c1");

    // Listing + content-for-release helpers.
    let listed = store
        .list_quarantined_impl(Some("sal-test"), 50)
        .await
        .expect("list_quarantined");
    assert!(listed.len() >= 3);

    let by_state = store
        .list_quarantined_by_state_impl(Some("sal-test"), Some("contaminated"), 50)
        .await
        .expect("list_quarantined_by_state");
    assert_eq!(by_state.len(), 1);
    assert_eq!(by_state[0].id, c1_id);

    let content = store
        .get_content_for_quarantine_release_impl(&admin, &q1_id)
        .await
        .expect("get_content_for_quarantine_release");
    assert_eq!(content.as_deref(), Some("quarantined payload one"));

    // Route-OUT dequarantine variants (#7068 retired unauthenticated dequarantine_impl).
    assert!(
        store
            .operator_dequarantine_impl(&admin, &q1_id)
            .await
            .expect("operator_dequarantine q1")
    );
    let mut verified_q2 = q2.clone();
    verified_q2.id = q2_id.clone();
    let _ = store
        .dequarantine_verified_impl(&q2_id, &verified_q2)
        .await
        .expect("dequarantine_verified");
    assert!(
        store
            .operator_dequarantine_impl(&admin, &q3_id)
            .await
            .expect("operator_dequarantine")
    );
    let _ = store
        .operator_dequarantine_with_key_impl(&admin, &q3_id, None)
        .await
        .expect("operator_dequarantine_with_key");

    // Subtree decontamination (dry-run and live).
    let dry = store
        .decontaminate_subtree_impl(&admin, &c1_id, 3, true, None)
        .await
        .expect("decontaminate_subtree dry_run");
    assert!(dry.dry_run);
    let live = store
        .decontaminate_subtree_impl(&admin, &c1_id, 3, false, None)
        .await
        .expect("decontaminate_subtree live");
    assert!(!live.dry_run);

    // Forget validation + distinct namespaces + gc + size_gc.
    let err = store
        .forget_impl(&alice, None, None, None, true)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::InvalidInput { .. }));
    let distinct = store
        .forget_distinct_namespaces_impl(Some("quarantined"), Some(&Tier::Mid))
        .await
        .expect("forget_distinct_namespaces");
    assert!(!distinct.is_empty());
    let _ = store
        .size_gc_impl("sal-test", 10_000_000, true)
        .await
        .expect("size_gc");
    let _ = store.run_gc_impl(true).await.expect("run_gc");
    let forgotten = store
        .forget_impl(&alice, Some("sal-test"), None, None, true)
        .await
        .expect("forget");
    assert!(forgotten >= 1);
}

#[tokio::test]
async fn archive_portability_export_import_and_lineage_cover_sqlite_impls() {
    let store = fresh_store();
    let admin = CallerContext::for_admin("ai:admin");
    let alice = CallerContext::for_agent("alice");
    let bob = CallerContext::for_agent("bob");

    let m1 = test_memory("arch-1", "alice body 1");
    let m2 = test_memory("arch-2", "alice body 2");
    let id1 = store.store(&alice, &m1).await.expect("store m1");
    let id2 = store.store(&alice, &m2).await.expect("store m2");
    store
        .link(
            &alice,
            &MemoryLink {
                source_id: id1.clone(),
                target_id: id2.clone(),
                relation: MemoryLinkRelation::RelatedTo,
                created_at: chrono::Utc::now().to_rfc3339(),
                valid_from: None,
                valid_until: None,
                observed_by: None,
                signature: None,
                attest_level: None,
                source_cid: None,
                target_cid: None,
            },
        )
        .await
        .expect("link");

    // Export surfaces (memories, links, paged memories/links, atom columns).
    let exported_mems = store.export_memories_impl().await.expect("export_memories");
    assert!(exported_mems.len() >= 2);
    let exported_links = store.export_links_impl().await.expect("export_links");
    assert_eq!(exported_links.len(), 1);
    let page = store
        .export_memories_page_impl(None, 10, chrono::Utc::now(), Some("sal-test"))
        .await
        .expect("export_memories_page");
    assert!(!page.memories.is_empty());
    let survivors: std::collections::HashSet<String> =
        [id1.clone(), id2.clone()].into_iter().collect();
    let link_page = store
        .export_links_page_impl(&page.scope, &survivors)
        .await
        .expect("export_links_page");
    assert_eq!(link_page.links.len(), 1);

    let atoms = store
        .read_atom_columns_impl(&admin, &[id1.clone()])
        .await
        .expect("read_atom_columns");
    let _ = store
        .apply_atom_columns_impl(&admin, &atoms)
        .await
        .expect("apply_atom_columns");

    // Archive by ids: bob refused on alice's row (atomic rollback), alice succeeds + skips absent id.
    let deny = store
        .archive_by_ids_impl(&bob, &[id1.clone()], Some("steal"))
        .await
        .unwrap_err();
    assert!(matches!(deny, StoreError::PermissionDenied { .. }));
    let moved = store
        .archive_by_ids_impl(
            &alice,
            &[
                id1.clone(),
                "00000000-0000-0000-0000-000000000000".to_string(),
            ],
            Some("done"),
        )
        .await
        .expect("archive_by_ids");
    assert_eq!(moved, 1);

    // Archive list, stats, export page, restore (bob denied -> false, alice succeeds), re-archive, import, purge.
    let archived = store
        .list_archived_impl(Some("sal-test"), 10, 0)
        .await
        .expect("list_archived");
    assert_eq!(archived.len(), 1);
    let stats = store.archive_stats_impl().await.expect("archive_stats");
    assert!(stats.is_object());
    let arch_page = store
        .export_archived_page_impl(Some("sal-test"), 10, 0)
        .await
        .expect("export_archived_page");
    assert_eq!(arch_page.len(), 1);

    assert!(
        !store
            .archive_restore_impl(&bob, &id1)
            .await
            .expect("bob restore")
    );
    assert!(
        store
            .archive_restore_impl(&alice, &id1)
            .await
            .expect("alice restore")
    );
    assert_eq!(
        store
            .archive_by_ids_impl(&admin, &[id1.clone(), id2.clone()], Some("admin-arch"))
            .await
            .expect("admin archive"),
        2
    );
    assert!(
        store
            .archive_restore_impl(&admin, &id2)
            .await
            .expect("admin restore")
    );
    let imp_arch = store
        .import_archived_impl(&arch_page)
        .await
        .expect("import_archived");
    assert!(imp_arch.written + imp_arch.skipped >= 1);

    let days = crate::validate::RetentionDays::try_from(30_i64).expect("30 days");
    let _ = store
        .archive_purge_impl(&alice, days)
        .await
        .expect("archive_purge alice");
    let _ = store
        .archive_purge_impl(&admin, days)
        .await
        .expect("archive_purge admin");

    // import_rows_impl: valid + invalid memory + _agents pubkey stripped + quarantine_unverified.
    let mut imp_valid = test_memory("imported-ok", "imported content");
    imp_valid.source = "api".to_string();
    let mut imp_agent = test_memory("agent:ai:stripped-cov", "agent registration");
    imp_agent.source = "api".to_string();
    imp_agent.namespace = crate::models::AGENTS_NAMESPACE.to_string();
    imp_agent.metadata = serde_json::json!({
        "agent_id": "ai:stripped-cov",
        "agent_pubkey": "bogus-unproven"
    });
    let mut imp_invalid = test_memory("", "empty title triggers validation error");
    imp_invalid.namespace = "".to_string();
    let outcome = store
        .import_rows_impl(
            &admin,
            AdminImportRequest {
                caller: "ai:admin".to_string(),
                memories: vec![imp_valid.clone(), imp_agent, imp_invalid],
                links: vec![],
                atom_entries: vec![],
                agent_lineage: vec![],
                signed_events: vec![],
                quarantine_unverified: true,
            },
        )
        .await
        .expect("import_rows");
    assert!(
        outcome.imported >= 1,
        "expected >= 1 imported, errors={:?}",
        outcome.errors
    );
    assert!(outcome.quarantined_unverified >= 1);
    assert!(!outcome.errors.is_empty());

    // Re-import the same row with newer timestamp (exercises existing-row branch inside in_row_savepoint).
    let mut imp_reimport = imp_valid;
    imp_reimport.updated_at = (chrono::Utc::now() + chrono::Duration::seconds(5)).to_rfc3339();
    imp_reimport.version = 2;
    let outcome2 = store
        .import_rows_impl(
            &admin,
            AdminImportRequest {
                caller: "ai:admin".to_string(),
                memories: vec![imp_reimport],
                links: vec![],
                atom_entries: vec![],
                agent_lineage: vec![],
                signed_events: vec![],
                quarantine_unverified: false,
            },
        )
        .await
        .expect("import_rows reimport");
    assert!(
        outcome2.imported <= 1,
        "reimport errors={:?}",
        outcome2.errors
    );

    // import_rows_impl with mismatched atom_entries fails closed before opening tx.
    let bad_atom = crate::store::AtomColumnsDto {
        id: "00000000-0000-0000-0000-000000000099".to_string(),
        atomised_into: None,
        atom_of: None,
        mentioned_entity_id: None,
        kind_provenance: None,
    };
    let atom_err = store
        .import_rows_impl(
            &admin,
            AdminImportRequest {
                caller: "ai:admin".to_string(),
                memories: vec![],
                links: vec![],
                atom_entries: vec![bad_atom],
                agent_lineage: vec![],
                signed_events: vec![],
                quarantine_unverified: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(atom_err, StoreError::InvalidInput { .. }));

    // import_lineage_impl happy path.
    let lineage_mem = test_memory("lineage-row", "lineage body");
    let lin_out = store
        .import_lineage_impl(
            &admin,
            LineageImportRequest {
                caller: "ai:admin".to_string(),
                memories: vec![lineage_mem],
                agent_lineage: vec![],
                signed_events: vec![],
            },
        )
        .await
        .expect("import_lineage");
    assert_eq!(lin_out.agent_lineage_staged, 0);
}

#[tokio::test]
async fn recall_notify_and_a2a_tasks_cover_sqlite_impls() {
    let store = fresh_store();
    let admin = CallerContext::for_admin("ai:admin");
    let alice = CallerContext::for_agent("ai:alice");

    // 1. Notify validation errors (invalid target, invalid idempotency key).
    assert!(matches!(
        store
            .notify_impl(&alice, "bad\ntarget", "t", "body", None, None, None)
            .await
            .unwrap_err(),
        StoreError::InvalidInput { .. }
    ));
    assert!(matches!(
        store
            .notify_outcome_impl(&alice, "ai:bob", "t", "body", None, None, None, Some(""))
            .await
            .unwrap_err(),
        StoreError::InvalidInput { .. }
    ));

    // 2. Self-notify, cross-agent notify with why_trace, notify_stamped with system_metadata.
    let self_id = store
        .notify_impl(
            &alice,
            "ai:alice",
            "self note",
            "remember milk",
            Some(7),
            Some(&Tier::Mid),
            Some("self-rationale"),
        )
        .await
        .expect("self notify");
    assert!(!self_id.is_empty());

    let mut sys_meta = serde_json::Map::new();
    sys_meta.insert("system_tag".to_string(), serde_json::json!("stamped"));
    let stamped_id = store
        .notify_stamped_impl(
            &admin,
            "ai:bob",
            "admin ping",
            "stamped payload",
            Some(8),
            Some(&Tier::Short),
            Some("admin-trace"),
            Some(&sys_meta),
        )
        .await
        .expect("notify_stamped");
    assert!(!stamped_id.is_empty());

    // 3. Keyed delivery: Inserted -> Hit -> Conflict.
    let k1 = store
        .notify_outcome_impl(
            &alice,
            "ai:bob",
            "job-1",
            "payload-A",
            Some(5),
            Some(&Tier::Short),
            None,
            Some("idem-key-1"),
        )
        .await
        .expect("keyed insert");
    assert!(!k1.dedup_hit);
    let k2 = store
        .notify_outcome_impl(
            &alice,
            "ai:bob",
            "job-1",
            "payload-A",
            Some(5),
            Some(&Tier::Short),
            None,
            Some("idem-key-1"),
        )
        .await
        .expect("keyed hit");
    assert!(k2.dedup_hit);
    assert_eq!(k2.id, k1.id);
    let k_conflict = store
        .notify_outcome_impl(
            &alice,
            "ai:bob",
            "job-1",
            "payload-DIFFERENT",
            Some(5),
            Some(&Tier::Short),
            None,
            Some("idem-key-1"),
        )
        .await
        .unwrap_err();
    assert!(matches!(k_conflict, StoreError::Conflict { .. }));

    // 4. Recall hybrid (keyword + embedding + precomputed HNSW + bypass + ledger) + touch + fold.
    let mut m = test_memory("quantum widget", "quantum entanglement accelerator widget");
    m.metadata = serde_json::json!({"agent_id": "ai:alice", "scope": "shared"});
    let m_id = store.store(&alice, &m).await.expect("store recall row");
    let mut filter_user = Filter::default();
    filter_user.namespace = Some("sal-test".to_string());
    filter_user.limit = 5;
    filter_user.skip_access_ledger = false;
    let kw_res = store
        .recall_hybrid_impl(&alice, "quantum", None, &filter_user)
        .await
        .expect("keyword recall");
    assert!(!kw_res.is_empty());

    let vec_q = vec![0.1_f32; 8];
    let hyb_res = store
        .recall_hybrid_impl(&admin, "quantum", Some(&vec_q), &filter_user)
        .await
        .expect("hybrid recall without hnsw");
    assert!(!hyb_res.is_empty());

    // Attach an HNSW vector index to exercise precomputed_hits + spawn_blocking path.
    let idx = crate::hnsw::VectorIndex::build(vec![(m_id.clone(), vec_q.clone())]);
    let store_with_hnsw = store.with_vector_index(std::sync::Arc::new(tokio::sync::RwLock::new(
        Some(Box::new(idx)),
    )));
    let hnsw_res = store_with_hnsw
        .recall_hybrid_impl(&alice, "quantum", Some(&vec_q), &filter_user)
        .await
        .expect("hybrid recall with hnsw");
    assert!(!hnsw_res.is_empty());

    // touch_after_recall (empty + non-empty) and fold_recall_accesses.
    store_with_hnsw
        .touch_after_recall_impl(&[])
        .await
        .expect("touch empty");
    store_with_hnsw
        .touch_after_recall_impl(&[m_id])
        .await
        .expect("touch non-empty");
    let _ = store_with_hnsw
        .fold_recall_accesses_impl()
        .await
        .expect("fold_recall_accesses");

    // 5. A2A tasks CRUD + transition + export (lines 585-693 of recall_notify.rs).
    let now = chrono::Utc::now().to_rfc3339();
    let task_id = uuid::Uuid::new_v4().to_string();
    let task = crate::storage::a2a_tasks::A2aTaskRow {
        id: task_id.clone(),
        context_id: "ctx-cov-1".to_string(),
        agent_id: "ai:alice".to_string(),
        state: "TASK_STATE_SUBMITTED".to_string(),
        status_timestamp: now.clone(),
        history: serde_json::json!([]),
        artifacts: serde_json::json!([]),
        metadata: serde_json::json!({}),
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    store_with_hnsw
        .a2a_task_insert_impl(&task)
        .await
        .expect("a2a insert");

    let fetched = store_with_hnsw
        .a2a_task_get_impl("ai:alice", &task_id)
        .await
        .expect("a2a get")
        .expect("task present");
    assert_eq!(fetched.id, task_id);

    let page = store_with_hnsw
        .a2a_task_list_impl(
            "ai:alice",
            &crate::storage::a2a_tasks::A2aTaskFilter {
                limit: 10,
                ..crate::storage::a2a_tasks::A2aTaskFilter::default()
            },
        )
        .await
        .expect("a2a list");
    assert_eq!(page.rows.len(), 1);

    let update = crate::storage::a2a_tasks::A2aTaskUpdate {
        status_timestamp: chrono::Utc::now().to_rfc3339(),
        history_append: None,
        artifact_append: None,
    };
    let moved = store_with_hnsw
        .a2a_task_transition_impl(
            "ai:alice",
            &task_id,
            &["TASK_STATE_SUBMITTED"],
            "TASK_STATE_WORKING",
            &update,
        )
        .await
        .expect("a2a transition");
    assert!(moved);

    let exported = store_with_hnsw
        .a2a_task_export_impl()
        .await
        .expect("a2a export");
    assert_eq!(exported.len(), 1);
    assert_eq!(exported[0].state, "TASK_STATE_WORKING");
}
