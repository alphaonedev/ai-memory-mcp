// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[tokio::test]
async fn default_schema_version_returns_zero() {
    let s = MinimalStore;
    assert_eq!(s.schema_version().await.expect("schema_version"), 0);
}

/// v1.0.0 #2638 (was: `default_store_with_embedding_falls_through_to_store`)
/// — the default no longer forwards to `store` while DROPPING `embedding`
/// + `space`. Reporting SUCCESS for a write that discarded a data-bearing
/// argument is the #2444 false-success class; an adapter that cannot
/// persist the vector must refuse so the vector cannot be lost.
#[tokio::test]
async fn default_store_with_embedding_refuses_rather_than_dropping_the_vector_2638() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    let mem = dummy_memory("with-emb");
    match s
        .store_with_embedding(&ctx, &mem, Some(&[0.1_f32, 0.2, 0.3]), Some("test#none"))
        .await
    {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "STORE_WITH_EMBEDDING");
        }
        Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
        Ok(id) => panic!("returned success ({id}) while discarding the embedding"),
    }
}

/// v1.0.0 #2638 — the batch default no longer loops `store`, which
/// silently downgraded the documented ALL-OR-NOTHING contract to
/// PARTIALLY-APPLIED under an unchanged response shape.
#[tokio::test]
async fn default_store_batch_refuses_rather_than_approximating_atomicity_2638() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    let batch = [dummy_memory("batch-a"), dummy_memory("batch-b")];
    match s.store_batch(&ctx, &batch).await {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "STORE_BATCH");
        }
        Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
        Ok(ids) => panic!(
            "returned success ({} id(s)) for a contract it cannot honour",
            ids.len()
        ),
    }
}

#[tokio::test]
async fn default_update_embedding_refuses_rather_than_dropping_the_vector_3242() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    match s
        .update_embedding(
            &ctx,
            "any",
            Some(&[0.5_f32]),
            &crate::embeddings::embedding_space_fingerprint("test-space"),
        )
        .await
    {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "UPDATE_EMBEDDING");
        }
        Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
        Ok(()) => panic!("returned success while discarding the embedding"),
    }
}

#[tokio::test]
async fn default_execute_pending_action_unsupported() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    let err = s.execute_pending_action(&ctx, "any").await.unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
}

#[tokio::test]
async fn default_lineage_walks_unsupported_1859() {
    // v0.9.0 G13-mem (#1859) — adapters that don't implement the
    // lineage-DAG walk surface report UnsupportedCapability from the
    // trait defaults (sqlite + postgres both override).
    let s = MinimalStore;
    let err = s.lineage_ancestors("any", 3).await.unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
    let err = s.lineage_descendants("any", 3).await.unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
}

#[tokio::test]
async fn default_undo_in_place_edit_unsupported() {
    // #1727 — adapters that don't implement the undo surface (in-memory /
    // test mocks) return UnsupportedCapability from the default body.
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    let err = s.undo_in_place_edit(&ctx, "any", false).await.unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
}

#[tokio::test]
async fn default_begin_transaction_returns_unsupported() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    // Box<dyn Transaction> is not Debug; map_err to a Debug-friendly
    // String first so we can call expect_err / matches! cleanly.
    let result = s.begin_transaction(&ctx).await.map(|_| "got txn");
    let err = match result {
        Ok(_) => panic!("expected UnsupportedCapability"),
        Err(e) => e,
    };
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
}

#[tokio::test]
async fn default_link_signed_forwards_and_reports_unsigned() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    let link = MemoryLink {
        source_id: "a".to_string(),
        target_id: "b".to_string(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    let level = s
        .link_signed(&ctx, &link, None)
        .await
        .expect("default link_signed");
    assert_eq!(level, "unsigned");
}

#[tokio::test]
async fn default_apply_remote_memory_unsupported() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    let err = s
        .apply_remote_memory(&ctx, &dummy_memory("rem"))
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
}

#[tokio::test]
async fn default_v07_v08_capability_methods_report_documented_defaults() {
    // #1709 SHIP-HARDEN — pin the SAL default bodies for the v0.7.x +
    // v0.8.0 capability methods a minimal in-memory adapter does not
    // implement: unsupported reads/writes surface `UnsupportedCapability`,
    // while the recall-ledger writes are permissive no-ops (`Ok(0)` /
    // `Ok(None)`) so a non-ledger adapter round-trips cleanly.
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");

    // Unsupported-capability read/write defaults.
    assert!(matches!(
        s.get_links_for_anchor("anchor").await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.get_reflection_origin("rid").await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.list_recall_observations(
            crate::observations::ObservationScope::All,
            None,
            None,
            None,
            None,
            10
        )
        .await
        .unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.revoke_agent_pubkey(&ctx, "agent").await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.lease_sweep_expired(0).await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    // v0.9.0 G13 (#1828) — identity-lineage defaults are LOUD
    // (Unsupported), never silently-dropped successions.
    let genesis = crate::identity::lineage::LineageRecord::genesis(
        "agent",
        "k0-b64",
        None,
        "2026-06-30T00:00:00+00:00",
    );
    assert!(matches!(
        s.append_lineage_record(&ctx, "agent", &genesis, &[0u8; 64])
            .await
            .unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.read_lineage("agent").await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.lineage_witness_hashes("agent").await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.current_authoritative_key("agent").await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));

    // Permissive defaults.
    assert_eq!(s.agent_pubkey("agent").await.expect("agent_pubkey"), None);
    assert_eq!(
        s.record_recall_observation("rid", &[], None, None)
            .await
            .expect("record_recall_observation default"),
        0
    );
    assert_eq!(
        s.mark_recall_consumed("rid", &[], "alice", None)
            .await
            .expect("mark_recall_consumed default"),
        0
    );
    assert_eq!(
        s.recall_observation_gc(7)
            .await
            .expect("recall_observation_gc default"),
        0
    );
}

#[tokio::test]
async fn default_apply_remote_link_forwards_to_link() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    let link = MemoryLink {
        source_id: "a".to_string(),
        target_id: "b".to_string(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    // Default forwards to link(); MinimalStore::link returns Ok.
    s.apply_remote_link(&ctx, &link, "unsigned")
        .await
        .expect("apply_remote_link default");
}

#[tokio::test]
async fn default_apply_remote_deletion_true_on_ok_false_on_notfound() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    // MinimalStore::delete returns Ok regardless → true.
    let gone = s
        .apply_remote_deletion(&ctx, "any")
        .await
        .expect("delete ok");
    assert!(gone, "Ok delete must surface as true");
    // Use the NotFound branch — wrap MinimalStore in a delegating
    // adapter that surfaces NotFound from delete().
    struct NotFoundDeleter;
    #[async_trait]
    impl crate::store::MemoryStoreCore for NotFoundDeleter {
        fn capabilities(&self) -> Capabilities {
            Capabilities::DURABLE
        }

        async fn store(&self, _: &CallerContext, m: &Memory) -> StoreResult<String> {
            Ok(m.id.clone())
        }

        async fn get(&self, _: &CallerContext, id: &str) -> StoreResult<Memory> {
            Err(StoreError::NotFound { id: id.to_string() })
        }

        async fn update(&self, _: &CallerContext, _: &str, _: UpdatePatch) -> StoreResult<()> {
            Ok(())
        }

        async fn delete(&self, _: &CallerContext, id: &str) -> StoreResult<()> {
            Err(StoreError::NotFound { id: id.to_string() })
        }

        async fn list(&self, _: &CallerContext, _: &Filter) -> StoreResult<Vec<Memory>> {
            Ok(vec![])
        }

        async fn search(&self, _: &CallerContext, _: &str, _: &Filter) -> StoreResult<Vec<Memory>> {
            Ok(vec![])
        }

        async fn verify(&self, _: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
            Ok(VerifyReport {
                memory_id: id.to_string(),
                integrity_ok: true,
                findings: vec![],
                signature_verified: false,
                cid_ok: None,
                cid_mismatch: None,
            })
        }

        async fn link(&self, _: &CallerContext, _: &MemoryLink) -> StoreResult<()> {
            Ok(())
        }

        async fn list_links(&self, _: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
            Ok(vec![])
        }
    }

    impl crate::store::MemoryStoreBatchEmbed for NotFoundDeleter {}

    impl crate::store::MemoryStoreSafety for NotFoundDeleter {}

    #[async_trait]
    impl crate::store::MemoryStoreIdentity for NotFoundDeleter {
        async fn register_agent(
            &self,
            _: &CallerContext,
            _: &AgentRegistration,
        ) -> StoreResult<()> {
            Ok(())
        }
    }

    impl crate::store::MemoryStoreCoordination for NotFoundDeleter {}

    impl crate::store::MemoryStoreGovernance for NotFoundDeleter {}

    #[async_trait]
    impl crate::store::MemoryStoreArchivePortability for NotFoundDeleter {
        async fn read_atom_columns(
            &self,
            _ctx: &crate::store::CallerContext,
            _ids: &[String],
        ) -> crate::store::StoreResult<Vec<crate::store::sal_portability_dto::AtomColumnsDto>>
        {
            Err(crate::store::StoreError::UnsupportedCapability {
                capability: "READ_ATOM_COLUMNS".to_string(),
            })
        }

        async fn apply_atom_columns(
            &self,
            _ctx: &crate::store::CallerContext,
            _entries: &[crate::store::sal_portability_dto::AtomColumnsDto],
        ) -> crate::store::StoreResult<crate::store::sal_portability_dto::AtomColumnsApplied>
        {
            Err(crate::store::StoreError::UnsupportedCapability {
                capability: "APPLY_ATOM_COLUMNS".to_string(),
            })
        }

        async fn import_rows(
            &self,
            _ctx: &crate::store::CallerContext,
            _req: crate::store::AdminImportRequest,
        ) -> crate::store::StoreResult<crate::store::AdminImportOutcome> {
            Err(crate::store::StoreError::UnsupportedCapability {
                capability: "IMPORT_ROWS".to_string(),
            })
        }
    }

    impl crate::store::MemoryStoreIntrospectionKg for NotFoundDeleter {}

    impl crate::store::MemoryStoreCognition for NotFoundDeleter {}

    impl crate::store::MemoryStoreFederation for NotFoundDeleter {}

    impl MemoryStore for NotFoundDeleter {}
    let n = NotFoundDeleter;
    let still = n
        .apply_remote_deletion(&ctx, "missing")
        .await
        .expect("notfound branch");
    assert!(!still, "NotFound must surface as false");
}

#[tokio::test]
async fn default_recall_hybrid_falls_back_to_search() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    let filter = Filter::default();
    let scored = s
        .recall_hybrid(&ctx, "q", None, &filter)
        .await
        .expect("default recall_hybrid");
    // MinimalStore::search returns 1 row; recall_hybrid scores it.
    assert_eq!(scored.len(), 1);
    assert!(scored[0].1 > 0.0);
}

#[tokio::test]
async fn default_touch_after_recall_is_ok_for_any_ids() {
    let s = MinimalStore;
    s.touch_after_recall(&["a".to_string(), "b".to_string()])
        .await
        .expect("touch default ok");
}

#[tokio::test]
async fn default_fold_recall_accesses_is_noop_zero() {
    // #1869 P0-1 — third-party adapters inherit a no-op fold
    // (documented deferral: their access counts freeze).
    let s = MinimalStore;
    assert_eq!(s.fold_recall_accesses().await.expect("fold default ok"), 0);
}

#[tokio::test]
async fn default_governance_methods_unsupported_or_safe_default() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");

    // pending_decide → UnsupportedCapability
    let err = s
        .pending_decide(&ctx, "any", true, "alice")
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));

    // get_pending → UnsupportedCapability
    let err = s.get_pending(&ctx, "any").await.unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));

    // set_namespace_standard → UnsupportedCapability
    let err = s
        .set_namespace_standard(&ctx, "ns", "sid", None)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));

    // clear_namespace_standard → UnsupportedCapability
    let err = s.clear_namespace_standard(&ctx, "ns").await.unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));

    // get_namespace_standard → UnsupportedCapability
    let err = s.get_namespace_standard(&ctx, "ns").await.unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));

    // governance_approve_with_consensus → UnsupportedCapability
    let err = s
        .governance_approve_with_consensus(&ctx, "pid", "alice")
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));

    // is_registered_agent → default false
    let yes = s.is_registered_agent("alice").await.expect("default");
    assert!(!yes);

    // enforce_governance_action → default Allow
    let decision = s
        .enforce_governance_action(
            GovernedAction::Store,
            "ns",
            "alice",
            None,
            None,
            &serde_json::json!({}),
            None,
        )
        .await
        .expect("default Allow");
    assert!(matches!(decision, crate::models::GovernanceDecision::Allow));

    // build_namespace_chain → single-element default
    let chain = s.build_namespace_chain("leaf").await.expect("chain");
    assert_eq!(chain, vec!["leaf".to_string()]);

    // resolve_governance_policy → None
    let policy = s.resolve_governance_policy("ns").await.expect("policy");
    assert!(policy.is_none());
}

#[tokio::test]
async fn default_lifecycle_methods_unsupported() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");

    assert!(matches!(
        s.forget(&ctx, Some("ns"), None, None, false)
            .await
            .unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.consolidate(&ctx, &[], "t", "s", "ns", &Tier::Mid, "src", "alice")
            .await
            .unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.run_gc(false).await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.archive_restore(&ctx, "id").await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.archive_purge(&ctx, crate::validate::RetentionDays::new(1).unwrap())
            .await
            .unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.archive_purge_all(&ctx).await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.archive_by_ids(&ctx, &[], None).await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.export_memories().await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.export_links().await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.notify(&ctx, "agent", "t", "p", None, None, None)
            .await
            .unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
}

#[tokio::test]
async fn default_quota_and_verify_methods_unsupported() {
    let s = MinimalStore;
    assert!(matches!(
        s.quota_status("agent").await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.quota_status_list().await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.verify_link(VerifyFilter::default()).await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    let ctx = CallerContext::for_agent("alice");
    assert!(matches!(
        s.find_paths(&ctx, "a", "b", None, None).await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
}

/// FX-F1 — covers `health_check`, `stats`, `find_by_title_namespace`,
/// `next_versioned_title`, `find_contradictions`,
/// `check_duplicate_with_text` defaults. Each returns the
/// `UnsupportedCapability` envelope so handlers can surface
/// `BACKEND_UNAVAILABLE` to the wire rather than silently degrading
/// to "everything's fine" / "no candidates".
#[tokio::test]
async fn default_probe_methods_unsupported() {
    let s = MinimalStore;
    assert!(matches!(
        s.health_check().await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.stats().await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.find_by_title_namespace("t", "ns", None)
            .await
            .unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.next_versioned_title("t", "ns").await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.find_contradictions("t", "ns").await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.check_duplicate_with_text(&[0.1_f32, 0.2], "title content", Some("ns"), 0.9)
            .await
            .unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
}

/// FX-F1 — covers the FX-C2-batch5 KG / archive default surface:
/// `kg_query`, `kg_timeline`, `entity_register`, `list_archived`,
/// `invalidate_link`. Each MUST surface `UnsupportedCapability`
/// rather than silently returning empty rows.
#[tokio::test]
async fn default_kg_archive_methods_unsupported() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    assert!(matches!(
        s.kg_query("src", 2, false).await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.kg_timeline("src", None, None, Some(10))
            .await
            .unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.entity_register(
            &ctx,
            "Acme",
            "ns",
            &["acme".to_string()],
            &serde_json::json!({}),
            Some("alice")
        )
        .await
        .unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.list_archived(Some("ns"), 10, 0).await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.invalidate_link(
            "src",
            "tgt",
            "related_to",
            Some("2026-01-01T00:00:00Z"),
            None
        )
        .await
        .unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
}

/// FX-F1 — covers the FX-C2-batch3 read-only probe defaults:
/// `list_namespaces`, `get_taxonomy`, `list_agents`,
/// `list_pending_actions`, `entity_get_by_alias`.
#[tokio::test]
async fn default_listing_methods_unsupported() {
    let s = MinimalStore;
    assert!(matches!(
        s.list_namespaces().await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.get_taxonomy(Some("ns"), 5, 100).await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.list_agents().await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.list_pending_actions(Some("pending"), 50)
            .await
            .unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.entity_get_by_alias("acme", Some("ns")).await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
}

/// FX-F1 — covers the v0.7.0 #1156 namespace-scoped quota defaults
/// (`quota_status_ns`, `quota_status_list_ns`). The non-NS forms
/// are pinned in `default_quota_and_verify_methods_unsupported`
/// above; this test pins the per-namespace siblings.
#[tokio::test]
async fn default_quota_namespace_scoped_unsupported() {
    let s = MinimalStore;
    assert!(matches!(
        s.quota_status_ns("alice", "ns").await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
    assert!(matches!(
        s.quota_status_list_ns("ns").await.unwrap_err(),
        StoreError::UnsupportedCapability { .. }
    ));
}

/// FX-F1 — `approve_with_approver_type` forwards to
/// `governance_approve_with_consensus` (the alias preserves
/// nominal parity with the SQLite primitive name). Pins the
/// forwarding-default arm.
#[tokio::test]
async fn default_approve_with_approver_type_forwards_to_consensus() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    // MinimalStore doesn't override governance_approve_with_consensus,
    // so the trait default fires and returns UnsupportedCapability.
    let err = s
        .approve_with_approver_type(&ctx, "pid", "alice")
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
}

/// FX-F1 — `decide_pending_action` forwards to `pending_decide`.
/// MinimalStore takes the default `pending_decide` path which
/// returns `UnsupportedCapability`; the forwarding default
/// surfaces the same envelope. Pins the alias contract.
#[tokio::test]
async fn default_decide_pending_action_forwards_to_pending_decide() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    let err = s
        .decide_pending_action(&ctx, "any", true, "alice")
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
}

/// FX-F1 — pin the `link_signed` forwarding contract: when no
/// signature is supplied the default reports `"unsigned"` while
/// still calling through to `link()`. The existing
/// `default_link_signed_forwards_and_reports_unsigned` test pins
/// the no-signature arm; this test pins the supplied-signature
/// arm, which still routes through the same default body
/// (signature is forwarded onto the link insertion via
/// `MemoryLink::signature`).
#[tokio::test]
async fn default_link_signed_with_signature_still_forwards() {
    let s = MinimalStore;
    let ctx = CallerContext::for_agent("alice");
    let link = MemoryLink {
        source_id: "a".to_string(),
        target_id: "b".to_string(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: Some(b"sig-bytes".to_vec()),
        attest_level: Some("ed25519".to_string()),
        source_cid: None,
        target_cid: None,
    };
    // The default body forwards to link() and reports the
    // (caller-supplied) attest_level when no signature override
    // was passed to link_signed. MinimalStore::link returns Ok,
    // so this is the success path.
    let level = s
        .link_signed(&ctx, &link, None)
        .await
        .expect("default link_signed forwards");
    // The default body returns "unsigned" because no signing key
    // is supplied to link_signed; the link row's pre-baked
    // signature is preserved through the forward but the
    // attestation level reported is "unsigned" (the trait default
    // does not introspect the link's own signature column —
    // adapters that do override).
    assert_eq!(level, "unsigned");
}

/// FX-F1 — pin the `verify_link` default behaviour with
/// non-default filters so the default body exercises every
/// non-`None` filter field. Covers the same default as
/// `default_quota_and_verify_methods_unsupported` but with a
/// populated `VerifyFilter`, hitting a code path llvm-cov may
/// have flagged unreachable when only the default filter was
/// passed.
#[tokio::test]
async fn default_verify_link_with_populated_filter_unsupported() {
    let s = MinimalStore;
    let filter = VerifyFilter {
        source_id: Some("src".to_string()),
        target_id: Some("tgt".to_string()),
        link_id: Some("lid".to_string()),
    };
    let err = s.verify_link(filter).await.unwrap_err();
    assert!(matches!(err, StoreError::UnsupportedCapability { .. }));
}

/// FX-F1 — pin the `schema_version` default behaviour: returns
/// zero. The existing `default_schema_version_returns_zero` test
/// covers the same body; this re-pin adds a second-shot guarantee
/// that the default body lands at zero so a future drift to (say)
/// returning `i64::MIN` is caught immediately.
#[tokio::test]
async fn default_schema_version_zero_invariant() {
    let s = MinimalStore;
    let v = s.schema_version().await.expect("default schema_version");
    assert_eq!(v, 0, "default body MUST return 0");
}

// ------------------------------------------------------------------
// #1579 A4 — serve-boot embedding-backfill sweep
// (`run_embedding_backfill_on_store`) loop-termination pins. The
// sweep re-scans `list_unembedded` until empty, so every "stop"
// arm (zero-progress, embedder fault, vector-count misalignment)
// is load-bearing against an infinite boot-task loop.
// ------------------------------------------------------------------
