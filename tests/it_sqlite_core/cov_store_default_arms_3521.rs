// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3521 — SAL `MemoryStore` DEFAULT-ARM contract pins.
//!
//! Every optional `MemoryStore` capability ships a default body so a new
//! adapter compiles without implementing the whole surface. The contract
//! for those bodies is FAIL-CLOSED: an adapter that has not implemented a
//! capability must surface `StoreError::UnsupportedCapability` naming that
//! capability — never a silent `Ok(())` that would let an upper layer
//! believe a federated apply / governance decision / record-stop landed
//! when nothing was written. A handful of defaults are deliberately
//! *benign* (`Ok(false)` / `Ok(None)` / `Ok(())`) because "this adapter
//! holds no such state" is the truthful answer and the caller degrades
//! rather than corrupts; those are pinned here too so the distinction
//! cannot be flipped silently.
//!
//! The probe adapter implements ONLY the eleven required trait methods, so
//! every call below executes the default body in `src/store/mod.rs`
//! verbatim (no override can mask a regression).

// consolidated: promoted inner attribute to parent module

use ai_memory::models::{
    AgentRegistration, CheckpointState, ConditionType, ConfidenceSource, LifecycleState, Memory,
    MemoryKind, MemoryLink, RoutineRunState, RoutineState, Tier,
};
use ai_memory::store::{
    CallerContext, Capabilities, Filter, MemoryStore, StoreError, StoreResult, UpdatePatch,
    VerifyReport,
};
use ai_memory::store::{
    MemoryStoreArchivePortability, MemoryStoreBatchEmbed, MemoryStoreCognition,
    MemoryStoreCoordination, MemoryStoreCore, MemoryStoreFederation, MemoryStoreGovernance,
    MemoryStoreIdentity, MemoryStoreSafety,
};

/// Minimal adapter: the eleven REQUIRED trait methods and nothing else.
struct DefaultsOnlyStore;

fn probe_memory() -> Memory {
    Memory {
        id: "m-3521".to_string(),
        tier: Tier::Long,
        namespace: "cov-3521".into(),
        title: "probe".into(),
        content: "body".into(),
        tags: Vec::new(),
        priority: 5,
        confidence: 1.0,
        source: "user".into(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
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
        lifecycle_state: LifecycleState::Open,
        cid: None,
        valid_from: None,
        valid_until: None,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

#[async_trait::async_trait]
impl ai_memory::store::MemoryStoreCore for DefaultsOnlyStore {
    fn capabilities(&self) -> Capabilities {
        Capabilities::empty()
    }

    async fn store(&self, _ctx: &CallerContext, memory: &Memory) -> StoreResult<String> {
        Ok(memory.id.clone())
    }

    async fn get(&self, _ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
        Err(StoreError::NotFound { id: id.to_string() })
    }

    async fn update(&self, _ctx: &CallerContext, id: &str, _patch: UpdatePatch) -> StoreResult<()> {
        Err(StoreError::NotFound { id: id.to_string() })
    }

    async fn delete(&self, _ctx: &CallerContext, id: &str) -> StoreResult<()> {
        Err(StoreError::NotFound { id: id.to_string() })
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
        Ok(VerifyReport {
            memory_id: id.to_string(),
            integrity_ok: true,
            findings: Vec::new(),
            signature_verified: false,
            cid_ok: None,
            cid_mismatch: None,
        })
    }

    async fn link(&self, _ctx: &CallerContext, _link: &MemoryLink) -> StoreResult<()> {
        Ok(())
    }

    async fn list_links(&self, _namespace: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
        Ok(Vec::new())
    }
}

impl ai_memory::store::MemoryStoreBatchEmbed for DefaultsOnlyStore {}

impl ai_memory::store::MemoryStoreSafety for DefaultsOnlyStore {}

#[async_trait::async_trait]
impl ai_memory::store::MemoryStoreIdentity for DefaultsOnlyStore {
    async fn register_agent(
        &self,
        _ctx: &CallerContext,
        _agent: &AgentRegistration,
    ) -> StoreResult<()> {
        Ok(())
    }
}

impl ai_memory::store::MemoryStoreCoordination for DefaultsOnlyStore {}

impl ai_memory::store::MemoryStoreGovernance for DefaultsOnlyStore {}

#[async_trait::async_trait]
impl ai_memory::store::MemoryStoreArchivePortability for DefaultsOnlyStore {
    async fn read_atom_columns(
        &self,
        _ctx: &ai_memory::store::CallerContext,
        _ids: &[String],
    ) -> ai_memory::store::StoreResult<Vec<ai_memory::portability::dto::AtomColumnsDto>> {
        Err(ai_memory::store::StoreError::UnsupportedCapability {
            capability: "READ_ATOM_COLUMNS".to_string(),
        })
    }

    async fn apply_atom_columns(
        &self,
        _ctx: &ai_memory::store::CallerContext,
        _entries: &[ai_memory::portability::dto::AtomColumnsDto],
    ) -> ai_memory::store::StoreResult<ai_memory::portability::atom_columns::AtomColumnsApplied>
    {
        Err(ai_memory::store::StoreError::UnsupportedCapability {
            capability: "APPLY_ATOM_COLUMNS".to_string(),
        })
    }

    async fn import_rows(
        &self,
        _ctx: &ai_memory::store::CallerContext,
        _req: ai_memory::store::AdminImportRequest,
    ) -> ai_memory::store::StoreResult<ai_memory::store::AdminImportOutcome> {
        Err(ai_memory::store::StoreError::UnsupportedCapability {
            capability: "IMPORT_ROWS".to_string(),
        })
    }
}

impl ai_memory::store::MemoryStoreIntrospectionKg for DefaultsOnlyStore {}

impl ai_memory::store::MemoryStoreCognition for DefaultsOnlyStore {}

impl ai_memory::store::MemoryStoreFederation for DefaultsOnlyStore {}

impl ai_memory::store::MemoryStoreOffload for DefaultsOnlyStore {}
impl MemoryStore for DefaultsOnlyStore {}

/// Assert a default arm refused with `UnsupportedCapability` naming
/// `capability`, and return nothing useful — the refusal IS the contract.
#[track_caller]
fn refused<T: std::fmt::Debug>(res: StoreResult<T>, capability: &str) {
    match res {
        Err(StoreError::UnsupportedCapability { capability: got }) => {
            assert_eq!(got, capability, "default arm named the wrong capability");
        }
        other => panic!("expected UnsupportedCapability({capability}), got {other:?}"),
    }
}

/// Every unimplemented WRITE / federated-apply / governance capability
/// refuses loudly, naming itself. Nothing here may ever become `Ok`.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn unimplemented_default_arms_refuse_naming_their_capability() {
    let s = DefaultsOnlyStore;
    let ctx = CallerContext::for_agent("cov-3521".to_string());
    let mem = probe_memory();
    let now = chrono::Utc::now().to_rfc3339();

    // --- write funnels -------------------------------------------------
    refused(
        s.store_with_embedding_no_overwrite(&ctx, &mem, None, None)
            .await,
        "STORE_WITH_EMBEDDING_NO_OVERWRITE",
    );
    refused(
        s.restore_or_conflict(&ctx, &mem).await,
        "RESTORE_OR_CONFLICT",
    );
    refused(
        s.set_row_metadata(&ctx, &mem.id, "{}").await,
        "SET_ROW_METADATA",
    );
    refused(
        s.reclassify_memory_kind(&ctx, &mem.id, MemoryKind::Reflection)
            .await,
        "RECLASSIFY_MEMORY_KIND",
    );
    refused(
        s.reown(
            &ctx,
            Some("ns"),
            "agent-b",
            ai_memory::storage::ReownSelect::Owned,
            true,
        )
        .await,
        "REOWN",
    );
    refused(s.size_gc("ns", 1_024, false).await, "SIZE_GC");
    // #9140 / #9192 — an adapter that cannot make the nonce claim refuses, so
    // the caller fails closed (503 `nonce_store_unavailable`, never fresh).
    let fresh_nonce = uuid::Uuid::new_v4().to_string();
    let nonce_key = ai_memory::identity::replay::NonceClaimKey::for_verifying_key(
        &[0_u8; 32],
        "ai:peer-9140",
        &fresh_nonce,
    )
    .expect("nonce key in bounds");
    refused(
        s.federation_nonce_claim(&nonce_key).await,
        "FEDERATION_NONCE_CLAIM",
    );
    refused(s.delete_link(&ctx, "a", "b").await, "DELETE_LINK");

    // --- curator / confidence -----------------------------------------
    refused(
        s.prune_curator_reports(&ctx, false).await,
        "PRUNE_CURATOR_REPORTS",
    );
    refused(
        s.calibrate_confidence_report(&ctx, 30, chrono::Utc::now())
            .await,
        "CALIBRATE_CONFIDENCE",
    );

    // --- quarantine ----------------------------------------------------
    refused(
        s.operator_dequarantine(&ctx, &mem.id).await,
        "OPERATOR_DEQUARANTINE",
    );
    refused(s.list_quarantined(None, 10).await, "LIST_QUARANTINED");

    // --- turn capture / recovery ---------------------------------------
    refused(
        s.recover_turn_idempotent(
            &ctx,
            &ai_memory::models::RecoverTurnWrite {
                memory: probe_memory(),
                normalized_sha256: vec![0_u8; 32],
                raw_sha256: vec![1_u8; 32],
                host_kind: "claude-code".to_string(),
                transcript_path: "/dev/null".to_string(),
                host_session_id: None,
                host_turn_index: None,
                recovered_at_ms: 0,
            },
        )
        .await,
        "L2_RECOVER_TURN",
    );

    // --- identity / attestation ----------------------------------------
    refused(
        s.agent_pubkey_versions("agent-a").await,
        "AGENT_PUBKEY_VERSIONS",
    );
    refused(
        s.agent_pubkey_for_attestation_at("agent-a", &now).await,
        "AGENT_PUBKEY_FOR_ATTESTATION_AT",
    );
    refused(
        s.admit_attested_write(&[0_u8; 32], "agent-a", &now).await,
        "ATTESTED_WRITE_REPLAY_LEDGER",
    );

    // --- record-stop (the fleet halt switch) ---------------------------
    refused(
        s.record_stop(&ctx, true, "operator", "global").await,
        "RECORD_STOP",
    );
    refused(s.record_stop_status(&ctx).await, "RECORD_STOP");

    // --- federation apply arms ------------------------------------------
    refused(
        s.list_memories_updated_since_counted(None, 10).await,
        "FEDERATION_LIST_SINCE",
    );
    // #9147 C5 — the typed-outcome apply arm fails closed like its id twin.
    refused(
        s.apply_remote_memory_outcome(&ctx, &mem).await,
        "FEDERATION_APPLY_REMOTE",
    );
    refused(
        s.merge_inbound(&ctx, &mem, false).await,
        "FEDERATION_MERGE_INBOUND",
    );
    // #4023 — the authorized sibling must ALSO fail closed on an adapter that
    // cannot re-check inside its merge transaction (never a silent unchecked
    // merge). Distinct capability name from the unchecked arm above.
    refused(
        s.merge_inbound_authorized(&ctx, &mem, false, &|_: &str| true)
            .await,
        "FEDERATION_MERGE_INBOUND_AUTHORIZED",
    );
    // #4447 — the four by-id authorized siblings fail closed too (one distinct
    // capability each), never a silent unchecked write.
    refused(
        s.apply_remote_deletion_authorized(&ctx, &mem.id, &|_: &str, _: &str| true)
            .await,
        "APPLY_REMOTE_DELETION_AUTHORIZED",
    );
    refused(
        s.apply_remote_archive_authorized(&ctx, &mem.id, &|_: &str, _: &str| true)
            .await,
        "APPLY_REMOTE_ARCHIVE_AUTHORIZED",
    );
    refused(
        s.apply_remote_restore_authorized(&ctx, &mem.id, &|_: &str, _: &str| true)
            .await,
        "APPLY_REMOTE_RESTORE_AUTHORIZED",
    );
    refused(
        s.apply_remote_link_authorized(
            &ctx,
            &MemoryLink {
                source_id: mem.id.clone(),
                target_id: mem.id.clone(),
                relation: ai_memory::models::MemoryLinkRelation::DerivedFrom,
                created_at: "2026-01-01T00:00:00+00:00".to_string(),
                valid_from: None,
                valid_until: None,
                observed_by: None,
                signature: None,
                attest_level: None,
                source_cid: None,
                target_cid: None,
            },
            "unsigned",
            &|_: &str, _: &str| true,
        )
        .await,
        "APPLY_REMOTE_LINK_AUTHORIZED",
    );
    refused(
        s.archived_namespace_by_id(&ctx, &mem.id).await,
        "ARCHIVED_NAMESPACE_BY_ID",
    );
    refused(
        s.apply_remote_archive(&ctx, &mem.id).await,
        "APPLY_REMOTE_ARCHIVE",
    );
    refused(
        s.apply_remote_restore(&ctx, &mem.id).await,
        "APPLY_REMOTE_RESTORE",
    );

    // --- governance -----------------------------------------------------
    refused(
        s.reject_with_approver_type(&ctx, "pending-1", "approver-a")
            .await,
        "GOVERNANCE_PENDING_REJECT",
    );
    refused(
        s.forget_distinct_namespaces(None, Some(&Tier::Long)).await,
        "FORGET_DISTINCT_NAMESPACES",
    );

    // --- actions / signals ----------------------------------------------
    refused(
        s.action_create(
            &ctx,
            &ai_memory::models::Action {
                id: "act-3521".to_string(),
                namespace: "cov-3521".to_string(),
                kind: "probe".to_string(),
                state: ai_memory::models::ActionState::default(),
                title: "probe".to_string(),
                payload: serde_json::json!({}),
                priority: 5,
                agent_id: None,
                claimed_by: None,
                vector_clock: serde_json::json!({}),
                metadata: serde_json::json!({}),
                created_at: 0,
                updated_at: 0,
            },
        )
        .await,
        "ACTIONS",
    );

    // --- checkpoints ------------------------------------------------------
    refused(s.checkpoint_get(&ctx, "cp-1").await, "CHECKPOINTS");
    refused(
        s.checkpoint_list(&ctx, "ns", Some(CheckpointState::Pending), 10)
            .await,
        "CHECKPOINTS",
    );
    refused(
        s.checkpoint_resolve(
            &ctx,
            "cp-1",
            CheckpointState::Resolved,
            "operator",
            None,
            None,
            0,
            None,
        )
        .await,
        "CHECKPOINTS",
    );
    refused(
        s.checkpoint_query(&ctx, "ns", Some(ConditionType::Approval), None, 10)
            .await,
        "CHECKPOINTS",
    );

    // --- routines ---------------------------------------------------------
    refused(s.routine_get(&ctx, "r-1").await, "ROUTINES");
    refused(
        s.routine_list(&ctx, "ns", Some(RoutineState::Draft), 10)
            .await,
        "ROUTINES",
    );
    refused(s.routine_freeze(&ctx, "r-1", 0, None).await, "ROUTINES");
    refused(
        s.routine_materialize(&ctx, "r-1", &serde_json::json!({}))
            .await,
        "ROUTINES",
    );
    refused(s.routine_run_get(&ctx, "run-1").await, "ROUTINES");
    refused(s.routine_runs_for(&ctx, "r-1", 10).await, "ROUTINES");
    refused(
        s.routine_run_set_state(
            &ctx,
            "run-1",
            RoutineRunState::Failed,
            None,
            None,
            Some("boom"),
        )
        .await,
        "ROUTINES",
    );

    // --- lineage / transcripts ---------------------------------------------
    refused(
        s.list_dependents_of_invalidated(&mem.id).await,
        "LIST_DEPENDENTS_OF_INVALIDATED",
    );
    refused(
        s.list_outbound_reflects_on(&mem.id).await,
        "LIST_OUTBOUND_REFLECTS_ON",
    );
    refused(
        s.replay_transcript_union(&mem.id, Some(2)).await,
        "REPLAY_TRANSCRIPT_UNION",
    );
    refused(
        s.fetch_transcript_content("t-1").await,
        "FETCH_TRANSCRIPT_CONTENT",
    );
    refused(s.store_transcript("ns", "text").await, "STORE_TRANSCRIPT");
    refused(
        s.link_memory_transcript(&mem.id, "t-1", None, None).await,
        "LINK_MEMORY_TRANSCRIPT",
    );

    // --- derived-artifact reads (regenerable, still fail closed) ----------
    refused(
        s.get_embedding_with_space(&ctx, &mem.id).await,
        "GET_EMBEDDING",
    );
}

/// The deliberately BENIGN defaults. "This adapter holds no such state" is
/// the truthful answer, so the caller degrades (fewer results / no
/// short-circuit) instead of seeing a spurious refusal. Pinned so none of
/// them can drift into a silent success for a capability that DOES write.
#[tokio::test]
async fn benign_default_arms_degrade_without_refusing() {
    let s = DefaultsOnlyStore;
    let ctx = CallerContext::for_agent("cov-3521".to_string());

    // No quarantine state → nothing to release, and that is not an error.
    assert!(
        !s.dequarantine("m-3521")
            .await
            .expect("dequarantine default")
    );
    // #4208 — the evidence-bound release default is FAIL-CLOSED: an adapter that
    // cannot prove the stored surface never releases a quarantine.
    let mut verified = probe_memory();
    verified.metadata = serde_json::json!({"agent_id": "a", "attest_level": "agent_attested"});
    assert!(
        !s.dequarantine_verified("m-3521", &verified)
            .await
            .expect("dequarantine_verified default")
    );
    // No watermark → the federation catch-up never short-circuits.
    assert!(
        s.agent_max_created_at("agent-a")
            .await
            .expect("agent_max_created_at default")
            .is_none()
    );
    // No attestation ledger → an empty map, never a fabricated level.
    assert!(
        s.latest_link_attest_levels(&["a", "b"])
            .await
            .expect("latest_link_attest_levels default")
            .is_empty()
    );
    // No quota accounting → admit the write rather than refuse it.
    s.check_memory_quota(&ctx, "ns", 1, 1_024)
        .await
        .expect("check_memory_quota default admits");
    // `namespace_by_id` lifts the required `get`'s NotFound into Ok(None)
    // so a missing row can never be mistaken for a backend fault.
    assert!(
        s.namespace_by_id(&ctx, "missing")
            .await
            .expect("namespace_by_id default")
            .is_none()
    );
}

fn restore_probe_link(source: &str, target: &str) -> MemoryLink {
    MemoryLink {
        source_id: source.to_string(),
        target_id: target.to_string(),
        relation: ai_memory::models::MemoryLinkRelation::RelatedTo,
        created_at: "2026-11-01T00:00:00+00:00".to_string(),
        valid_from: Some("2026-11-02T00:00:00+00:00".to_string()),
        valid_until: None,
        observed_by: Some("ai:peer-10388".to_string()),
        signature: Some(vec![9; 64]),
        attest_level: Some("peer_attested".to_string()),
        source_cid: None,
        target_cid: None,
    }
}

/// #10388 / #10393 (3-agent vote (71472661) T-1, T-6) — the default
/// `restore_link` refuses with `RESTORE_LINK`, and the admin import's store
/// loop turns that into ONE warning and a refused count for every link,
/// never an error part-way through the batch and never a silent success.
#[tokio::test]
async fn store_without_restore_link_is_one_refusal_10388() {
    use ai_memory::portability::link_restore::{
        LinkAdmission, LinkReceipt, restore_links_via_store,
    };
    let s = DefaultsOnlyStore;
    let ctx = CallerContext::for_agent("ai:importer-10388");

    let mut tally = LinkAdmission::default();
    let mut warnings = Vec::new();
    let direct = s
        .restore_link(
            &ctx,
            &restore_probe_link("a", "b"),
            ai_memory::portability::link_restore::LinkRestoreGates::Import,
            &mut tally,
            &mut warnings,
        )
        .await;
    assert!(
        matches!(&direct, Err(StoreError::UnsupportedCapability { capability })
            if capability == "RESTORE_LINK"),
        "the default restore_link must refuse with RESTORE_LINK, got {direct:?}"
    );

    let a = "11111111-1111-4111-8111-111111111111";
    let b = "22222222-2222-4222-8222-222222222222";
    let c = "33333333-3333-4333-8333-333333333333";
    let links = vec![
        restore_probe_link(a, b),
        restore_probe_link(b, c),
        restore_probe_link(a, c),
    ];
    let (receipt, landed): (LinkReceipt, _) =
        restore_links_via_store(&s, &ctx, links, |_| "internal error").await;
    assert!(
        landed.is_empty(),
        "nothing may land on a store without RESTORE_LINK"
    );
    assert_eq!(
        (
            receipt.applied(),
            receipt.admission.lowered,
            receipt.admission.forged_skipped,
            receipt.refused
        ),
        (0, 0, 0, 3),
        "every link is counted refused"
    );
    assert_eq!(
        receipt.accounted(),
        3,
        "the receipt accounts for every link"
    );
    assert_eq!(
        receipt.warnings.len(),
        1,
        "one refusal, not one per link: {:?}",
        receipt.warnings
    );
    assert!(
        receipt.warnings[0].contains("RESTORE_LINK") && receipt.warnings[0].contains("3 of 3"),
        "the refusal names the capability and the count: {:?}",
        receipt.warnings
    );
}
