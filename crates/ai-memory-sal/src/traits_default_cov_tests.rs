// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Exhaustive tests for every default `UnsupportedCapability` / fallback
//! method across all 11 `MemoryStore*` SAL domain supertraits.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use super::*;
use crate::models::{
    Action, ActionState, Checkpoint, CheckpointState, EdgeType, Memory, MemoryKind, MemoryLink,
    MemoryLinkRelation, PendingAction, ResolveMode, Routine, RoutineRun, RoutineRunState, Signal,
    SignalType, Tier,
};
use crate::{
    AdminImportOutcome, AdminImportRequest, AtomColumnsApplied, AtomColumnsDto, Capabilities,
    Filter, GovernedAction, KgBackend, LineageImportRequest, StoreError, UpdatePatch, VerifyFilter,
    VerifyReport,
};
use ai_memory_core::models::AgentRegistration;

struct MinimalStubStore;

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("MinimalStubStore default future unexpectedly returned Pending"),
    }
}

#[async_trait::async_trait]
impl MemoryStoreCore for MinimalStubStore {
    fn capabilities(&self) -> Capabilities {
        Capabilities::empty()
    }
    async fn store(&self, _ctx: &CallerContext, _memory: &Memory) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "STUB_STORE".into(),
        })
    }
    async fn get(&self, _ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
        Err(StoreError::NotFound { id: id.to_string() })
    }
    async fn update(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _patch: UpdatePatch,
    ) -> StoreResult<()> {
        Ok(())
    }
    async fn delete(&self, _ctx: &CallerContext, _id: &str) -> StoreResult<()> {
        Ok(())
    }
    async fn list(&self, _ctx: &CallerContext, _filter: &Filter) -> StoreResult<Vec<Memory>> {
        Ok(Vec::new())
    }
    async fn search(
        &self,
        _ctx: &CallerContext,
        _query: &str,
        _filter: &Filter,
    ) -> StoreResult<Vec<Memory>> {
        Ok(Vec::new())
    }
    async fn verify(&self, _ctx: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
        Err(StoreError::NotFound { id: id.to_string() })
    }
    async fn link(&self, _ctx: &CallerContext, _link: &MemoryLink) -> StoreResult<()> {
        Ok(())
    }
    async fn list_links(&self, _namespace: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
        Ok(Vec::new())
    }
}

#[async_trait::async_trait]
impl MemoryStoreArchivePortability for MinimalStubStore {
    async fn read_atom_columns(
        &self,
        _ctx: &CallerContext,
        _ids: &[String],
    ) -> StoreResult<Vec<AtomColumnsDto>> {
        Ok(Vec::new())
    }
    async fn apply_atom_columns(
        &self,
        _ctx: &CallerContext,
        _entries: &[AtomColumnsDto],
    ) -> StoreResult<AtomColumnsApplied> {
        Err(StoreError::UnsupportedCapability {
            capability: "STUB_ATOM".into(),
        })
    }
    async fn import_rows(
        &self,
        _ctx: &CallerContext,
        _req: AdminImportRequest,
    ) -> StoreResult<AdminImportOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "STUB_IMPORT".into(),
        })
    }
}

#[async_trait::async_trait]
impl MemoryStoreIdentity for MinimalStubStore {
    async fn register_agent(
        &self,
        _ctx: &CallerContext,
        _agent: &AgentRegistration,
    ) -> StoreResult<()> {
        Ok(())
    }
}

impl MemoryStoreBatchEmbed for MinimalStubStore {}
impl MemoryStoreSafety for MinimalStubStore {}
impl MemoryStoreFederation for MinimalStubStore {}
impl MemoryStoreGovernance for MinimalStubStore {}
impl MemoryStoreCognition for MinimalStubStore {}
impl MemoryStoreCoordination for MinimalStubStore {}
impl MemoryStoreIntrospectionKg for MinimalStubStore {}
impl MemoryStoreOffload for MinimalStubStore {}
impl MemoryStore for MinimalStubStore {}

fn sample_memory() -> Memory {
    serde_json::from_value(serde_json::json!({
        "id": "m-stub-1",
        "tier": "short",
        "namespace": "ns",
        "title": "t",
        "content": "c",
        "tags": [],
        "priority": 0,
        "confidence": 1.0,
        "source": "user",
        "access_count": 0,
        "created_at": "2026-12-30T00:00:00Z",
        "updated_at": "2026-12-30T00:00:00Z",
        "metadata": {}
    }))
    .expect("sample_memory")
}

fn sample_link() -> MemoryLink {
    MemoryLink {
        source_id: "a".into(),
        target_id: "b".into(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: "2026-12-30T00:00:00Z".into(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn sal_traits_default_methods_all_11_supertraits_cov() {
    let s = MinimalStubStore;
    let ctx = CallerContext::for_agent("ai:stub");
    let mem = sample_memory();
    let link = sample_link();
    let now = chrono::Utc::now();

    // dyn MemoryStore::retention_purge (None + Some)
    let dyn_s: &dyn MemoryStore = &s;
    assert_eq!(poll_ready(dyn_s.retention_purge(&ctx, None)).unwrap(), 0);
    let days = crate::validate::RetentionDays::new(7).expect("7 days");
    assert!(poll_ready(dyn_s.retention_purge(&ctx, Some(days))).is_err());

    // 1. MemoryStoreArchivePortability defaults
    assert!(poll_ready(s.run_gc(true)).is_err());
    assert!(poll_ready(s.size_gc("ns", 1024, true)).is_err());
    assert!(poll_ready(s.archive_restore(&ctx, "id")).is_err());
    assert!(poll_ready(s.archive_purge(&ctx, days)).is_err());
    assert!(poll_ready(s.archive_purge_all(&ctx)).is_err());
    assert!(poll_ready(s.archive_by_ids(&ctx, &["id".into()], None)).is_err());
    assert!(poll_ready(s.export_memories()).is_err());
    assert!(poll_ready(s.export_links()).is_err());
    assert!(
        poll_ready(s.import_lineage(
            &ctx,
            LineageImportRequest {
                caller: "ai:op".into(),
                memories: vec![],
                agent_lineage: vec![],
                signed_events: vec![],
            },
        ))
        .is_err()
    );
    assert!(poll_ready(s.export_memories_page(None, 10, now, None)).is_err());
    assert!(poll_ready(s.notify(&ctx, "b", "t", "p", None, None, None)).is_err());
    let task_row = crate::sal_a2a::A2aTaskRow {
        id: "t1".into(),
        context_id: "c1".into(),
        agent_id: "a1".into(),
        state: "TASK_STATE_SUBMITTED".into(),
        status_timestamp: "2026-12-30T00:00:00Z".into(),
        history: serde_json::json!([]),
        artifacts: serde_json::json!([]),
        metadata: serde_json::json!({}),
        created_at: "2026-12-30T00:00:00Z".into(),
        updated_at: "2026-12-30T00:00:00Z".into(),
    };
    assert!(poll_ready(s.a2a_task_insert(&task_row)).is_err());
    assert!(poll_ready(s.a2a_task_get("a1", "t1")).is_err());
    assert!(poll_ready(s.a2a_task_list("a1", &Default::default())).is_err());
    assert!(
        poll_ready(s.a2a_task_transition(
            "a1",
            "t1",
            &["TASK_STATE_SUBMITTED"],
            "TASK_STATE_WORKING",
            &Default::default(),
        ))
        .is_err()
    );
    assert!(poll_ready(s.a2a_task_export()).is_err());
    let deliv = crate::sal_a2a::NewA2aDeliveryEvent {
        message_id: "m1".into(),
        task_id: "t1".into(),
        recipient_agent_id: "a1".into(),
        namespace: "ns".into(),
        event_kind: crate::sal_a2a::A2aDeliveryEventKind::MessageDelivered,
        created_at: "2026-12-30T00:00:00Z".into(),
    };
    assert!(poll_ready(s.a2a_delivery_append(&deliv)).is_err());
    assert!(poll_ready(s.a2a_delivery_query_since("a1", 0, None, 10)).is_err());
    assert!(poll_ready(s.a2a_delivery_min_retained_seq()).is_err());
    assert!(poll_ready(s.a2a_delivery_prune_before(10)).is_err());
    assert!(poll_ready(s.notify_stamped(&ctx, "b", "t", "p", None, None, None, None)).is_err());
    assert!(poll_ready(s.notify_outcome(&ctx, "b", "t", "p", None, None, None, None)).is_err());
    assert!(poll_ready(s.list_archived(None, 10, 0)).is_err());
    assert!(poll_ready(s.export_archived_page(None, 10, 0)).is_err());
    assert!(poll_ready(s.import_archived(&[])).is_err());
    assert!(poll_ready(s.archive_stats()).is_err());

    // 2. MemoryStoreBatchEmbed defaults
    assert!(poll_ready(s.store_batch(&ctx, &[])).is_err());
    assert!(poll_ready(s.update_embedding(&ctx, "id", None, "sp")).is_err());
    assert!(poll_ready(s.list_unembedded(&ctx, 10)).is_err());
    assert!(poll_ready(s.prune_curator_reports(&ctx, false)).is_err());
    assert!(
        poll_ready(s.reown(
            &ctx,
            None,
            "ai:new",
            crate::sal_types::ReownSelect::OnlyUnowned,
            true
        ))
        .is_err()
    );
    let corr_in = crate::sal_signals::CorroborateInput {
        memory_id: "id".into(),
        writer_id: "ai:c".into(),
        model_family: None,
        evidence: None,
        source_memory_id: None,
        operator_endorsed: false,
    };
    assert!(poll_ready(s.corroborate_memory(&ctx, &corr_in, Default::default())).is_err());
    assert!(poll_ready(s.reclassify_memory_kind(&ctx, "id", MemoryKind::Observation)).is_err());
    assert!(poll_ready(s.undo_in_place_edit(&ctx, "id", true)).is_err());
    let rec_w = crate::models::RecoverTurnWrite {
        memory: mem.clone(),
        normalized_sha256: vec![0u8; 32],
        raw_sha256: vec![0u8; 32],
        host_kind: "claude-code".into(),
        transcript_path: "t.jsonl".into(),
        host_session_id: Some("s1".into()),
        host_turn_index: Some(1),
        recovered_at_ms: 0,
    };
    assert!(poll_ready(s.recover_turn_idempotent(&ctx, &rec_w)).is_err());
    assert!(
        poll_ready(s.agent_max_created_at("ai:a"))
            .unwrap()
            .is_none()
    );
    assert!(poll_ready(s.get_embedding(&ctx, "id")).is_err());
    assert!(poll_ready(s.get_embedding_with_space(&ctx, "id")).is_err());
    assert!(poll_ready(s.read_document_snapshot("id")).is_err());
    let snap = crate::sal_embed::DocumentSnapshot {
        title: "t".into(),
        content: "c".into(),
        envelope: None,
    };
    assert!(poll_ready(s.update_embedding_if_document("id", &[0.0], "sp", &snap)).is_err());

    // 3. MemoryStoreCognition defaults
    assert!(poll_ready(s.recall_hybrid(&ctx, "q", None, &Filter::default())).is_ok());
    assert!(poll_ready(s.touch_after_recall(&[])).is_ok());
    assert!(poll_ready(s.fold_recall_accesses()).is_ok());
    assert!(poll_ready(s.forget(&ctx, None, None, None, false)).is_err());
    assert!(poll_ready(s.forget_distinct_namespaces(None, None)).is_err());
    assert!(poll_ready(s.consolidate(&ctx, &[], "t", "s", "ns", &Tier::Long, "src", "a")).is_err());
    assert!(
        poll_ready(s.consolidate_with_expected_versions(
            &ctx,
            &[],
            "t",
            "s",
            "ns",
            &Tier::Long,
            "src",
            "a",
            Some(&[1]),
        ))
        .is_err()
    );
    assert!(
        poll_ready(s.consolidate_with_expected_versions(
            &ctx,
            &[],
            "t",
            "s",
            "ns",
            &Tier::Long,
            "src",
            "a",
            None,
        ))
        .is_err()
    );
    let rla: crate::sal_attest::RaiseLinkAttestRequest =
        serde_json::from_value(serde_json::json!({
            "source_id": "a",
            "target_id": "b",
            "relation": "related_to"
        }))
        .expect("rla");
    assert!(poll_ready(s.raise_link_attestation(&ctx, &rla)).is_err());
    assert!(poll_ready(s.set_row_metadata(&ctx, "id", "{}")).is_err());
    let refl = crate::sal_reflect::ReflectInput {
        source_ids: vec!["a".into()],
        title: "t".into(),
        content: "c".into(),
        namespace: Some("ns".into()),
        tier: Tier::Long,
        tags: vec![],
        priority: 0,
        confidence: 0.8,
        source: "nhi".into(),
        agent_id: "ai:a".into(),
        metadata: serde_json::json!({}),
    };
    assert!(poll_ready(s.reflect(&ctx, &refl, None)).is_err());
    assert!(poll_ready(s.get_reflection_origin("id")).is_err());
    assert!(
        poll_ready(s.list_recall_observations(
            crate::sal_signals::ObservationScope::All,
            None,
            None,
            None,
            None,
            10,
        ))
        .is_err()
    );
    assert_eq!(
        poll_ready(s.mark_recall_consumed("r1", &[], "a", None)).unwrap(),
        0
    );
    assert_eq!(poll_ready(s.recall_observation_gc(7)).unwrap(), 0);
    assert!(poll_ready(s.verify_link(VerifyFilter::default())).is_err());
    assert!(poll_ready(s.calibrate_confidence_report(&ctx, 7, now)).is_err());
    assert!(poll_ready(s.list_dependents_of_invalidated("id")).is_err());
    assert!(poll_ready(s.list_outbound_reflects_on("id")).is_err());
    assert!(poll_ready(s.load_reflection_for_export(&ctx, "id")).is_err());
    assert!(poll_ready(s.replay_transcript_union("id", None)).is_err());
    assert!(poll_ready(s.fetch_transcript_content("t1")).is_err());
    assert!(poll_ready(s.store_transcript("ns", "body")).is_err());
    assert!(poll_ready(s.link_memory_transcript("m1", "t1", None, None)).is_err());
    assert!(poll_ready(s.find_paths(&ctx, "a", "b", None, None)).is_err());
    assert!(poll_ready(s.get_latest_persona_memory(&ctx, "e1", "ns")).is_err());
    assert!(poll_ready(s.next_persona_version(&ctx, "e1", "ns")).is_err());
    assert!(poll_ready(s.load_reflections_for_entity(&ctx, "e1", None, 10, None)).is_err());
    assert!(
        poll_ready(s.persist_persona_atomic(&ctx, &mem, &[], "a", None, "self", None)).is_err()
    );

    // 4. MemoryStoreCoordination defaults
    let act = Action {
        id: "a1".into(),
        namespace: "ns".into(),
        kind: "task".into(),
        state: ActionState::Pending,
        title: "t".into(),
        payload: serde_json::json!({}),
        priority: 0,
        agent_id: Some("ai:a".into()),
        claimed_by: None,
        vector_clock: serde_json::json!({}),
        metadata: serde_json::json!({}),
        created_at: 0,
        updated_at: 0,
    };
    assert!(poll_ready(s.action_create(&ctx, &act)).is_err());
    assert!(poll_ready(s.action_get(&ctx, "a1")).is_err());
    assert!(poll_ready(s.action_transition(&ctx, "a1", ActionState::Claimed, None, 0)).is_err());
    assert!(
        poll_ready(s.action_transition_cas(
            &ctx,
            "a1",
            ActionState::Pending,
            ActionState::Claimed,
            None,
            0,
        ))
        .is_err()
    );
    assert!(
        poll_ready(s.action_transition_leased(&ctx, "a1", ActionState::Claimed, None, 0)).is_err()
    );
    assert!(poll_ready(s.action_list(&ctx, None, None, 10)).is_err());
    assert!(poll_ready(s.action_add_edge(&ctx, "a1", "a2", EdgeType::Blocks, 0)).is_err());
    assert!(poll_ready(s.action_edges_for(&ctx, "a1")).is_err());
    assert!(poll_ready(s.action_frontier(&ctx, "ns", 10)).is_err());
    assert!(poll_ready(s.action_next(&ctx, "ns", None)).is_err());
    assert!(poll_ready(s.lease_acquire(&ctx, "a1", "h", 0, 10)).is_err());
    assert!(poll_ready(s.lease_renew(&ctx, "a1", "h", 0, 10)).is_err());
    assert!(poll_ready(s.lease_release(&ctx, "a1", "h")).is_err());
    assert!(poll_ready(s.lease_get(&ctx, "a1")).is_err());
    assert!(poll_ready(s.lease_sweep_expired(0)).is_err());
    assert!(poll_ready(s.lease_sweep_expired_requeued(0)).is_err());
    assert!(poll_ready(s.sweep_pending_action_timeouts(60)).is_err());
    let sig = Signal {
        id: "s1".into(),
        namespace: "ns".into(),
        from_agent: "a".into(),
        to_agent: None,
        subject: "sub".into(),
        body: serde_json::json!({}),
        signal_type: SignalType::Notify,
        in_reply_to: None,
        correlation_id: None,
        reference_ids: serde_json::json!([]),
        created_at: 0,
        expires_at: None,
        delivered_at: None,
        read_at: None,
        acknowledged_at: None,
        signature: vec![],
        sender_pubkey: vec![],
    };
    assert!(poll_ready(s.signal_send(&ctx, &sig, None)).is_err());
    assert!(poll_ready(s.signal_get(&ctx, "s1")).is_err());
    assert!(poll_ready(s.signal_inbox(&ctx, "ns", None, 10)).is_err());
    assert!(poll_ready(s.signal_thread(&ctx, "c1")).is_err());
    assert!(poll_ready(s.signal_ack(&ctx, "s1", 0)).is_err());
    let cp = Checkpoint {
        id: "cp1".into(),
        namespace: "ns".into(),
        title: "t".into(),
        condition_type: crate::models::ConditionType::ALL[0],
        condition: serde_json::json!({}),
        state: CheckpointState::Pending,
        created_by: "ai:a".into(),
        resolved_by: None,
        resolution: None,
        resolution_note: None,
        signature: vec![],
        resolver_pubkey: vec![],
        created_at: 0,
        deadline_at: None,
        resolved_at: None,
        metadata: serde_json::json!({}),
    };
    assert!(poll_ready(s.checkpoint_create(&ctx, &cp)).is_err());
    assert!(poll_ready(s.checkpoint_get(&ctx, "cp1")).is_err());
    assert!(poll_ready(s.checkpoint_list(&ctx, "ns", None, 10)).is_err());
    assert!(
        poll_ready(s.checkpoint_resolve(
            &ctx,
            "cp1",
            CheckpointState::Resolved,
            "op",
            None,
            None,
            0,
            None,
        ))
        .is_err()
    );
    assert!(poll_ready(s.checkpoint_query(&ctx, "ns", None, None, 10)).is_err());
    let r = Routine {
        id: "r1".into(),
        namespace: "ns".into(),
        name: "name".into(),
        template: serde_json::json!({}),
        parameters: serde_json::json!([]),
        state: crate::models::RoutineState::Draft,
        created_by: "ai:a".into(),
        created_at: 0,
        frozen_at: None,
        signature: vec![],
        signer_pubkey: vec![],
        metadata: serde_json::json!({}),
    };
    assert!(poll_ready(s.routine_create(&ctx, &r)).is_err());
    assert!(poll_ready(s.routine_get(&ctx, "r1")).is_err());
    assert!(poll_ready(s.routine_list(&ctx, "ns", None, 10)).is_err());
    assert!(poll_ready(s.routine_freeze(&ctx, "r1", 0, None)).is_err());
    assert!(poll_ready(s.routine_materialize(&ctx, "r1", &serde_json::json!({}))).is_err());
    let rr = RoutineRun {
        id: "rr1".into(),
        routine_id: "r1".into(),
        namespace: "ns".into(),
        arguments: serde_json::json!({}),
        state: RoutineRunState::Running,
        created_action_ids: serde_json::json!([]),
        started_at: 0,
        finished_at: None,
        error: None,
        metadata: serde_json::json!({}),
    };
    assert!(poll_ready(s.routine_run_create(&ctx, &rr)).is_err());
    assert!(poll_ready(s.routine_run_get(&ctx, "rr1")).is_err());
    assert!(poll_ready(s.routine_runs_for(&ctx, "r1", 10)).is_err());
    assert!(
        poll_ready(s.routine_run_set_state(
            &ctx,
            "rr1",
            RoutineRunState::Completed,
            None,
            None,
            None,
        ))
        .is_err()
    );
    assert!(
        poll_ready(s.record_subscription_dlq(&ctx, "sub", "cor", "ev", "{}", 1, "e", "t", "t"))
            .is_err()
    );
    assert!(poll_ready(s.list_subscription_dlq_json(&ctx, None)).is_err());
    let csi = crate::models::compaction_anchor::CompactionSnapshotInput {
        session_id: "sess-1".into(),
        thread_id: None,
        exact_ids: vec![],
        paths: vec![],
        decisions: vec![],
        approvals: vec![],
        active_limits: vec![],
        open_obligations: vec![],
        summary_hint: None,
        referenced_memory_ids: vec![],
        scope_partial: false,
    };
    assert!(poll_ready(s.compaction_anchor_create(&ctx, "ns", "t", &csi, None)).is_err());
    assert!(poll_ready(s.compaction_anchor_verify(&ctx, "a1", None, None, false)).is_err());
    assert!(poll_ready(s.read_witness_db_snapshot(None, None)).is_err());

    // 5. MemoryStoreCore defaults
    assert!(poll_ready(s.write_durability()).is_err());
    let tmp = tempfile::tempfile().expect("tempfile");
    assert!(poll_ready(s.native_backup(tmp)).is_err());
    assert_eq!(poll_ready(s.schema_version()).unwrap(), 0);
    assert_eq!(s.kg_backend(), KgBackend::Cte);
    assert!(poll_ready(s.store_with_embedding(&ctx, &mem, None, None)).is_err());
    assert!(poll_ready(s.store_with_embedding_no_overwrite(&ctx, &mem, None, None)).is_err());
    assert!(poll_ready(s.restore_or_conflict(&ctx, &mem)).is_err());
    assert!(poll_ready(s.get_many(&ctx, &["id".into()])).is_ok());
    assert!(poll_ready(s.list_by_namespace_prefix(&ctx, "ns", 10)).is_err());
    assert!(poll_ready(s.begin_transaction(&ctx)).is_err());
    assert!(poll_ready(s.link_signed(&ctx, &link, None)).is_ok());
    assert!(
        poll_ready(s.resolve_link_atomic(&ctx, "a", "b", ResolveMode::Demote, None, 60, 60))
            .is_err()
    );
    let mut tally = crate::LinkAdmission::default();
    let mut warnings = Vec::new();
    let _ = poll_ready(s.restore_link(
        &ctx,
        &link,
        crate::LinkRestoreGates::Import,
        &mut tally,
        &mut warnings,
    ));
    let _ = poll_ready(s.latest_link_attest_levels(&["a"]));
    let _ = poll_ready(s.get_links_for_anchor("a"));
    assert!(poll_ready(s.delete_link(&ctx, "a", "b")).is_err());
    let _ = poll_ready(s.get_any("id"));
    assert!(
        poll_ready(s.update_with_expected_version(&ctx, "id", UpdatePatch::default(), Some(1)))
            .is_err()
    );
    let _ = poll_ready(s.update_with_expected_version(&ctx, "id", UpdatePatch::default(), None));
    poll_ready(s.refund_update_growth("a", "ns", 10));
    assert!(poll_ready(s.forget_returning_ids(&ctx, None, None, None, false)).is_err());
    assert!(s.as_any().is::<()>());

    // 6. MemoryStoreFederation defaults
    assert!(poll_ready(s.list_memories_updated_since(None, 10)).is_err());
    assert!(poll_ready(s.list_memories_updated_since_counted(None, 10)).is_err());
    assert!(poll_ready(s.list_memories_after_seq(0, 10)).is_err());
    assert!(poll_ready(s.apply_remote_memory(&ctx, &mem)).is_err());
    assert!(poll_ready(s.apply_remote_memory_outcome(&ctx, &mem)).is_err());
    assert!(poll_ready(s.merge_inbound(&ctx, &mem, false)).is_err());
    assert!(poll_ready(s.merge_inbound_authorized(&ctx, &mem, false, &|_| true)).is_err());
    let _ = poll_ready(s.apply_remote_link(&ctx, &link, "self"));
    let _ = poll_ready(s.namespace_by_id(&ctx, "id"));
    let _ = poll_ready(s.apply_remote_deletion(&ctx, "id"));
    assert!(poll_ready(s.archived_namespace_by_id(&ctx, "id")).is_err());
    assert!(poll_ready(s.apply_remote_archive(&ctx, "id")).is_err());
    assert!(poll_ready(s.apply_remote_restore(&ctx, "id")).is_err());
    assert!(poll_ready(s.apply_remote_deletion_authorized(&ctx, "id", &|_, _| true)).is_err());
    assert!(poll_ready(s.apply_remote_archive_authorized(&ctx, "id", &|_, _| true)).is_err());
    assert!(poll_ready(s.apply_remote_restore_authorized(&ctx, "id", &|_, _| true)).is_err());
    assert!(poll_ready(s.apply_remote_link_authorized(&ctx, &link, "self", &|_, _| true)).is_err());
    let pa = PendingAction {
        id: "pa1".into(),
        action_type: "store".into(),
        namespace: "ns".into(),
        memory_id: None,
        requested_by: "a".into(),
        requested_at: "2026-12-30T00:00:00Z".into(),
        status: "pending".into(),
        decided_by: None,
        decided_at: None,
        payload: serde_json::json!({}),
        approvals: vec![],
        decision_attestation: None,
    };
    assert!(poll_ready(s.apply_remote_pending_action(&ctx, &pa)).is_err());
    assert!(poll_ready(s.apply_remote_checkpoint_resolution(&ctx, &cp)).is_err());
    assert!(poll_ready(s.apply_remote_signal(&ctx, &sig)).is_err());
    let _ = poll_ready(s.fleet_control_acquire_lock("k", "i"));
    let _ = poll_ready(s.fleet_control_is_applied("k", "i"));
    let _ = poll_ready(s.fleet_control_record_applied("k", "i", "t", None, "{}"));
    let _ = poll_ready(s.fleet_control_record_outbound("k", "i", "t", None, "{}", "t", 10));
    let _ = poll_ready(s.fleet_control_recent_outbound("k", None, "t", 10));

    // 7. MemoryStoreGovernance defaults
    let _ = poll_ready(s.pending_decide(&ctx, "pa1", true, "op"));
    let _ = poll_ready(s.reject_with_approver_type(&ctx, "pa1", "op"));
    let _ = poll_ready(s.get_pending(&ctx, "pa1"));
    let _ = poll_ready(s.queue_pending_action(
        &ctx,
        GovernedAction::Store,
        "ns",
        None,
        "a",
        &serde_json::json!({}),
    ));
    let _ = poll_ready(s.set_namespace_standard(&ctx, "ns", "std", None));
    let _ = poll_ready(s.namespace_governing_ancestor("ns"));
    let _ = poll_ready(s.clear_namespace_standard(&ctx, "ns"));
    let _ = poll_ready(s.get_namespace_standard(&ctx, "ns"));
    assert_eq!(
        poll_ready(s.build_namespace_chain("ns")).unwrap(),
        vec!["ns".to_string()]
    );
    let _ = poll_ready(s.resolve_governance_policy("ns"));
    let _ = poll_ready(s.resolve_require_approval_above_depth("ns"));
    let _ = poll_ready(s.governance_approve_with_consensus(&ctx, "pa1", "op"));
    let _ = poll_ready(s.is_registered_agent("a"));
    let _ = poll_ready(s.enforce_governance_action(
        GovernedAction::Store,
        "ns",
        "a",
        None,
        None,
        &serde_json::json!({}),
        None,
    ));
    let _ = poll_ready(s.quota_status("a"));
    let _ = poll_ready(s.quota_status_ns("a", "ns"));
    let _ = poll_ready(s.check_memory_quota(&ctx, "ns", 1, 10));
    let _ = poll_ready(s.charge_update_growth(&ctx, "a", "ns", 0, 10));
    let _ = poll_ready(s.quota_status_list());
    let _ = poll_ready(s.quota_status_list_ns("ns"));
    let _ = poll_ready(s.approve_with_approver_type(&ctx, "pa1", "op"));
    let _ = poll_ready(s.decide_pending_action(&ctx, "pa1", true, "op"));
    let _ = poll_ready(s.list_pending_actions_filtered(None, None, 10));
    let _ = poll_ready(s.get_namespace_meta_entry("ns"));
    let _ = poll_ready(s.set_namespace_standard_federated(&|_| None, "ns", "std", None));
    let _ = poll_ready(s.list_governance_rules(None, true));
    let _ = poll_ready(s.list_pinned_governance_rules(&["ns".into()]));
    let aa = crate::governance::agent_action::AgentAction::Bash {
        command: "echo hi".into(),
        cwd: None,
    };
    let _ = poll_ready(s.check_agent_action("a", &aa));
    let _ = poll_ready(s.list_subscription_dlq(None, 10, "a", false));
    let _ =
        poll_ready(s.list_subscription_events_for_replay("sub", "2026-12-30T00:00:00Z", 10, "a"));
    let _ = poll_ready(s.prune_confidence_shadow(7));
    let _ = poll_ready(s.reset_daily_agent_quotas());
    let _ = poll_ready(s.sweep_transcript_lifecycle(&Default::default()));

    // 8. MemoryStoreIdentity defaults
    let _ = poll_ready(s.issue_pubkey_bind_challenge(&ctx, "a", "pk", "d"));
    let _ = poll_ready(s.consume_pubkey_bind_challenge(&ctx, "a", "n"));
    let _ = poll_ready(s.agent_pubkey_versions("a"));
    let _ = poll_ready(s.agent_pubkey_for_attestation_at("a", "2026-12-30T00:00:00Z"));
    let _ = poll_ready(s.lookup_verifying_keys_at("a", None));
    let _ = poll_ready(s.agent_pubkey("a"));
    let _ = poll_ready(s.admit_attested_write(b"fp", "a", "2026-12-30T00:00:00Z"));
    let _ = poll_ready(s.bind_agent_api_key(&ctx, "a", "h"));
    let _ = poll_ready(s.agent_id_for_api_key("h"));
    let _ = poll_ready(s.revoke_agent_api_key(&ctx, "a"));
    let _ = poll_ready(s.revoke_agent_api_key_unless_last(&ctx, "a"));
    let _ = poll_ready(s.list_agent_api_keys());
    let _ = poll_ready(s.revoke_agent_pubkey(&ctx, "a"));
    let _ = poll_ready(s.read_lineage("a"));
    let _ = poll_ready(s.lineage_witness_hashes("a"));
    let _ = poll_ready(s.current_authoritative_key("a"));
    let _ = poll_ready(s.list_lineage_records_since(None, 10));
    let _ = poll_ready(s.record_stop(&ctx, true, "op", "record_plane"));
    let _ = poll_ready(s.record_stop_status(&ctx));
    let _ = poll_ready(s.read_freeze_status(&ctx));
    assert!(s.record_stop_flag().is_none());
    let _ = poll_ready(s.force_emit_audit_head_witness());
    poll_ready(s.close());

    // 9. MemoryStoreIntrospectionKg defaults
    let _ = poll_ready(s.list_namespaces());
    let _ = poll_ready(s.get_taxonomy(None, 3, 10));
    let _ = poll_ready(s.list_agents());
    let _ = poll_ready(s.list_pending_actions(None, 10));
    let _ = poll_ready(s.entity_get_by_alias("al", None));
    let _ = poll_ready(s.health_check());
    let _ = poll_ready(s.stats());
    let _ = poll_ready(s.find_by_title_namespace("t", "ns", None));
    let _ = poll_ready(s.next_versioned_title("t", "ns"));
    let _ = poll_ready(s.find_contradictions("t", "ns"));
    let _ = poll_ready(s.invalidate_link("a", "b", "r", None, None));
    let _ = poll_ready(s.check_duplicate_with_text(&[0.0], "t", None, 0.9));
    let _ = poll_ready(s.kg_query("a", 2, false));
    let _ = poll_ready(s.lineage_ancestors("a", 2));
    let _ = poll_ready(s.lineage_descendants("a", 2));
    let _ = poll_ready(s.kg_timeline("a", None, None, None));
    let _ = poll_ready(s.entity_register(&ctx, "e", "ns", &[], &serde_json::json!({}), None));
    let _ = poll_ready(s.taxonomy_namespaces(None));
    let _ = poll_ready(s.conserve_contradiction("a", "b", None));
    let _ = poll_ready(s.cost_lineage_rollup("a", 2));
    let _ = poll_ready(s.cost_lineage_descendant_ids("a", 2));
    let _ = poll_ready(s.cost_lineage_nodes_rollup("a", &["a"]));
    let metrics = crate::metrics::Metrics::try_new().expect("metrics");
    let _ = poll_ready(s.refresh_cost_metrics(&metrics, 0));
    let _ = poll_ready(s.batch_recall_correction_annotations(&ctx, &["a"], None, None));
    let _ = poll_ready(s.close_superseded_memory(&ctx, "a", "2026-12-30T00:00:00Z"));
    let _ = poll_ready(s.recall_retracted_or_superseded(&ctx, "q", None, 5, None));

    // 10. MemoryStoreOffload defaults
    let oreq = OffloadPutRequest {
        namespace: "ns".into(),
        content: "c".into(),
        agent_id: "a".into(),
        ttl_seconds: None,
        max_blob_bytes: 1024,
        signature_b64: String::new(),
        stored_at: 0,
        ref_id: "r1".into(),
        content_sha256: "00".repeat(32),
        content_zstd: vec![],
        audit_payload: vec![],
    };
    let _ = poll_ready(s.offload_put(&oreq));
    let _ = poll_ready(s.offload_deref("r1", "ns", "a", &[]));
    let _ = poll_ready(s.offload_sweep_expired(0, 60));

    // 11. MemoryStoreSafety defaults
    let _ = poll_ready(s.swarm_rewind(&ctx, "a", 2, "quarantine", &[], true));
    let _ =
        poll_ready(s.swarm_rewind_with_auto_freeze(&ctx, "a", 2, "quarantine", &[], true, true));
    let _ =
        poll_ready(s.swarm_rewind_with_auto_freeze(&ctx, "a", 2, "quarantine", &[], false, true));
    let _ = poll_ready(s.stamp_contaminated_descendants(&ctx, "a", 2));
    let _ = poll_ready(s.swarm_rewind_with_options(
        &ctx,
        "a",
        2,
        "quarantine",
        &[],
        true,
        &Default::default(),
    ));
    let _ = poll_ready(s.dequarantine("a"));
    let _ = poll_ready(s.dequarantine_verified("a", &mem));
    let _ = poll_ready(s.operator_dequarantine(&ctx, "a"));
    let _ = poll_ready(s.operator_dequarantine_with_key(&ctx, "a", None));
    let _ = poll_ready(s.decontaminate_subtree(&ctx, "a", 2, true, None));
    let _ = poll_ready(s.list_quarantined(None, 10));
    let _ = poll_ready(s.list_quarantined_by_state(None, None, 10));
    let _ = poll_ready(s.list_quarantined_by_state(None, Some("quarantined"), 10));
    let _ = poll_ready(s.get_content_for_quarantine_release(&ctx, "a"));
    let _ = poll_ready(s.approve_execute_pending_action(&ctx, "pa1", "op"));
    let _ = poll_ready(s.execute_pending_action(&ctx, "pa1"));

    // 12. `sal_types::governance_helpers` + `role_grounding` (100% coverage)
    let bad_json_err = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
    crate::sal_types::governance_helpers::warn_corrupt_standard(
        "stub",
        "ns",
        "std-1",
        &crate::sal_types::CorruptReason::from_governance_error(&bad_json_err),
    );
    crate::sal_types::governance_helpers::warn_corrupt_governance_standards("stub", &[]);
    crate::sal_types::governance_helpers::warn_corrupt_governance_standards(
        "stub",
        &[crate::sal_types::CorruptStandard {
            namespace: "ns".into(),
            standard_id: "std-1".into(),
            error: "bad json".into(),
        }],
    );
    assert!(crate::sal_types::governance_helpers::consult_governance_pre_write(&mem).is_ok());

    let _ = crate::role_grounding::content_principal_from_caller_context(&ctx);
    assert!(
        poll_ready(crate::role_grounding::namespace_owner_via_store(
            &s, &ctx, "ns"
        ))
        .is_none()
    );
}
