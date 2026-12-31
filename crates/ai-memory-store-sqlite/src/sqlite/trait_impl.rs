// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `MemoryStore` trait implementation for [`SqliteStore`], delegating to domain submodules.

use crate::db;
use crate::models::{AgentRegistration, Memory, MemoryLink, Tier};
use crate::quotas::QuotaStatus;
use crate::store::{
    ArchiveImportOutcome, CallerContext, Capabilities, CaptureTurnResult, CaptureTurnWrite, Filter,
    MemoryStore, ReplayTranscriptEntry, StoreResult, UpdatePatch, VerifyFilter, VerifyLinkReport,
    VerifyReport,
};

use super::SqliteStore;
use super::errors::{box_err, write_funnel_err};

#[async_trait::async_trait]
impl crate::store::MemoryStoreCore for SqliteStore {
    async fn write_durability(&self) -> StoreResult<crate::write_receipt::WriteDurability> {
        self.write_durability_impl().await
    }

    fn capabilities(&self) -> Capabilities {
        self.capabilities_impl()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self.as_any_impl()
    }

    async fn schema_version(&self) -> StoreResult<i64> {
        self.schema_version_impl().await
    }

    async fn store(&self, ctx: &CallerContext, memory: &Memory) -> StoreResult<String> {
        self.gate_record_stop()?;
        let is_operator = ctx.bypass_visibility || crate::identity::is_admin_agent(&ctx.agent_id);
        crate::models::validate_authority_origin_write(memory.authority_origin, is_operator)
            .map_err(|reason| crate::store::StoreError::PermissionDenied {
                action: crate::models::ACTION_STORE_AUTHORITY_ORIGIN.to_string(),
                target: memory.namespace.clone(),
                reason,
            })?;
        self.store_impl(ctx, memory).await
    }

    async fn store_with_embedding_no_overwrite(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
        embedding: Option<&[f32]>,
        space: Option<&str>,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        let is_operator = ctx.bypass_visibility || crate::identity::is_admin_agent(&ctx.agent_id);
        crate::models::validate_authority_origin_write(memory.authority_origin, is_operator)
            .map_err(|reason| crate::store::StoreError::PermissionDenied {
                action: crate::models::ACTION_STORE_AUTHORITY_ORIGIN.to_string(),
                target: memory.namespace.clone(),
                reason,
            })?;
        self.store_with_embedding_no_overwrite_impl(ctx, memory, embedding, space)
            .await
    }

    async fn restore_or_conflict(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        self.restore_or_conflict_impl(ctx, memory).await
    }

    async fn get(&self, ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
        self.gate_read_freeze()?;
        self.get_impl(ctx, id).await
    }

    async fn update(&self, ctx: &CallerContext, id: &str, patch: UpdatePatch) -> StoreResult<()> {
        self.gate_record_stop()?;
        self.update_impl(ctx, id, patch).await
    }

    async fn delete(&self, ctx: &CallerContext, id: &str) -> StoreResult<()> {
        self.gate_record_stop()?;
        self.delete_impl(ctx, id).await
    }

    async fn list(&self, ctx: &CallerContext, filter: &Filter) -> StoreResult<Vec<Memory>> {
        self.gate_read_freeze()?;
        self.list_impl(ctx, filter).await
    }

    async fn list_by_namespace_prefix(
        &self,
        ctx: &CallerContext,
        prefix: &str,
        limit: usize,
    ) -> StoreResult<Vec<Memory>> {
        self.gate_read_freeze()?;
        self.list_by_namespace_prefix_impl(ctx, prefix, limit).await
    }

    async fn search(
        &self,
        ctx: &CallerContext,
        query: &str,
        filter: &Filter,
    ) -> StoreResult<Vec<Memory>> {
        self.gate_read_freeze()?;
        self.search_impl(ctx, query, filter).await
    }

    async fn verify(&self, ctx: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
        self.gate_read_freeze()?;
        self.verify_impl(ctx, id).await
    }

    async fn link(&self, _ctx: &CallerContext, link: &MemoryLink) -> StoreResult<()> {
        self.gate_record_stop()?;
        self.link_impl(_ctx, link).await
    }

    async fn restore_link(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        gates: crate::store::LinkRestoreGates,
        tally: &mut crate::store::LinkAdmission,
        warnings: &mut Vec<String>,
    ) -> StoreResult<crate::store::LinkRestoreOutcome> {
        self.restore_link_impl(ctx, link, gates, tally, warnings)
            .await
    }

    async fn link_signed(
        &self,
        _ctx: &CallerContext,
        link: &MemoryLink,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        self.gate_record_stop()?;
        self.link_signed_impl(_ctx, link, keypair).await
    }

    async fn resolve_link_atomic(
        &self,
        ctx: &CallerContext,
        winner_id: &str,
        loser_id: &str,
        mode: crate::models::ResolveMode,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
        short_extend: i64,
        mid_extend: i64,
    ) -> StoreResult<crate::models::ResolveOutcome> {
        self.gate_record_stop()?;
        self.resolve_link_atomic_impl(
            ctx,
            winner_id,
            loser_id,
            mode,
            keypair,
            short_extend,
            mid_extend,
        )
        .await
    }

    async fn get_links_for_anchor(&self, anchor_id: &str) -> StoreResult<Vec<MemoryLink>> {
        self.gate_read_freeze()?;
        self.get_links_for_anchor_impl(anchor_id).await
    }

    async fn delete_link(
        &self,
        ctx: &CallerContext,
        source_id: &str,
        target_id: &str,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.delete_link_impl(ctx, source_id, target_id).await
    }

    async fn list_links(&self, namespace: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
        self.gate_read_freeze()?;
        self.list_links_impl(namespace).await
    }

    async fn latest_link_attest_levels(
        &self,
        ids: &[&str],
    ) -> StoreResult<std::collections::HashMap<String, String>> {
        self.latest_link_attest_levels_impl(ids).await
    }

    async fn get_any(&self, id: &str) -> StoreResult<Option<Memory>> {
        self.gate_read_freeze()?;
        self.get_any_impl(id).await
    }

    async fn update_with_expected_version(
        &self,
        ctx: &CallerContext,
        id: &str,
        patch: UpdatePatch,
        expected_version: Option<i64>,
    ) -> StoreResult<i64> {
        self.gate_record_stop()?;
        self.update_with_expected_version_impl(ctx, id, patch, expected_version)
            .await
    }

    async fn forget_returning_ids(
        &self,
        ctx: &CallerContext,
        namespace: Option<&str>,
        pattern: Option<&str>,
        tier: Option<&Tier>,
        archive: bool,
    ) -> StoreResult<Vec<(String, String)>> {
        self.gate_record_stop()?;
        self.forget_returning_ids_impl(ctx, namespace, pattern, tier, archive)
            .await
    }
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreBatchEmbed for SqliteStore {
    async fn store_batch(
        &self,
        ctx: &CallerContext,
        memories: &[Memory],
    ) -> StoreResult<Vec<String>> {
        self.gate_record_stop()?;
        self.store_batch_impl(ctx, memories).await
    }

    async fn capture_turn_idempotent(
        &self,
        ctx: &CallerContext,
        write: &CaptureTurnWrite,
    ) -> StoreResult<CaptureTurnResult> {
        self.gate_record_stop()?;
        self.capture_turn_idempotent_impl(ctx, write).await
    }

    async fn recover_turn_idempotent(
        &self,
        ctx: &CallerContext,
        write: &crate::models::RecoverTurnWrite,
    ) -> StoreResult<crate::models::RecoverTurnResult> {
        self.gate_record_stop()?;
        self.recover_turn_idempotent_impl(ctx, write).await
    }

    async fn agent_max_created_at(&self, agent_id: &str) -> StoreResult<Option<String>> {
        self.agent_max_created_at_impl(agent_id).await
    }

    async fn reown(
        &self,
        ctx: &CallerContext,
        namespace: Option<&str>,
        to_id: &str,
        select: crate::storage::ReownSelect,
        dry_run: bool,
    ) -> StoreResult<crate::storage::ReownReport> {
        self.reown_impl(ctx, namespace, to_id, select, dry_run)
            .await
    }

    async fn corroborate_memory(
        &self,
        _ctx: &CallerContext,
        input: &crate::corroboration::CorroborateInput,
        policy: crate::corroboration::ResolvedCorroborationConfig,
    ) -> Result<crate::corroboration::CorroborationOutcome, crate::corroboration::CorroborationError>
    {
        self.gate_record_stop()?;
        self.corroborate_memory_impl(_ctx, input, policy).await
    }

    async fn reclassify_memory_kind(
        &self,
        ctx: &CallerContext,
        id: &str,
        new_kind: crate::models::MemoryKind,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.reclassify_memory_kind_impl(ctx, id, new_kind).await
    }

    async fn undo_in_place_edit(
        &self,
        ctx: &CallerContext,
        id: &str,
        dry_run: bool,
    ) -> StoreResult<crate::store::UndoOutcome> {
        self.gate_record_stop()?;
        self.undo_in_place_edit_impl(ctx, id, dry_run).await
    }

    async fn update_embedding(
        &self,
        _ctx: &CallerContext,
        id: &str,
        embedding: Option<&[f32]>,
        space: &str,
    ) -> StoreResult<()> {
        self.update_embedding_impl(_ctx, id, embedding, space).await
    }

    async fn list_unembedded(
        &self,
        ctx: &CallerContext,
        limit: usize,
    ) -> StoreResult<Vec<(String, String, String)>> {
        self.list_unembedded_impl(ctx, limit).await
    }

    async fn prune_curator_reports(
        &self,
        ctx: &CallerContext,
        apply: bool,
    ) -> StoreResult<crate::store::PruneReport> {
        self.prune_curator_reports_impl(ctx, apply).await
    }

    async fn set_embeddings_batch(
        &self,
        _ctx: &CallerContext,
        entries: &[(String, Vec<f32>)],
        space: &str,
    ) -> StoreResult<usize> {
        self.set_embeddings_batch_impl(_ctx, entries, space).await
    }

    async fn get_embedding(&self, _ctx: &CallerContext, id: &str) -> StoreResult<Option<Vec<f32>>> {
        self.get_embedding_impl(_ctx, id).await
    }

    async fn get_embedding_with_space(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<(Vec<f32>, Option<String>)>> {
        self.get_embedding_with_space_impl(_ctx, id).await
    }

    async fn read_document_snapshot(
        &self,
        id: &str,
    ) -> StoreResult<Option<crate::store::sal_embed::DocumentSnapshot>> {
        SqliteStore::read_document_snapshot(self, id).await
    }

    async fn update_embedding_if_document(
        &self,
        id: &str,
        embedding: &[f32],
        space: &str,
        expected: &crate::store::sal_embed::DocumentSnapshot,
    ) -> StoreResult<u64> {
        SqliteStore::update_embedding_if_document(self, id, embedding, space, expected).await
    }
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreSafety for SqliteStore {
    async fn dequarantine_verified(
        &self,
        id: &str,
        verified_inbound: &crate::models::Memory,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.dequarantine_verified_impl(id, verified_inbound).await
    }

    async fn operator_dequarantine(&self, ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.operator_dequarantine_impl(ctx, id).await
    }

    async fn operator_dequarantine_with_key(
        &self,
        ctx: &CallerContext,
        id: &str,
        operator_key: Option<&crate::storage::decontaminate::OperatorDecontaminateKey>,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.operator_dequarantine_with_key_impl(ctx, id, operator_key)
            .await
    }

    async fn decontaminate_subtree(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        dry_run: bool,
        operator_key: Option<&crate::storage::decontaminate::OperatorDecontaminateKey>,
    ) -> StoreResult<crate::storage::decontaminate::SubtreeDecontaminateReport> {
        self.decontaminate_subtree_impl(ctx, root_id, max_depth, dry_run, operator_key)
            .await
    }

    async fn list_quarantined(
        &self,
        namespace: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<crate::models::QuarantinedMemory>> {
        self.list_quarantined_impl(namespace, limit).await
    }

    async fn list_quarantined_by_state(
        &self,
        namespace: Option<&str>,
        state: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<crate::models::QuarantinedMemory>> {
        self.list_quarantined_by_state_impl(namespace, state, limit)
            .await
    }

    async fn get_content_for_quarantine_release(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<String>> {
        self.get_content_for_quarantine_release_impl(_ctx, id).await
    }

    async fn swarm_rewind(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        dry_run: bool,
    ) -> StoreResult<crate::storage::SwarmRewindReport> {
        self.swarm_rewind_impl(
            ctx,
            root_id,
            max_depth,
            target_kind,
            freeze_routine_ids,
            dry_run,
        )
        .await
    }

    async fn swarm_rewind_with_auto_freeze(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        auto_freeze_routines: bool,
        dry_run: bool,
    ) -> StoreResult<crate::storage::SwarmRewindReport> {
        self.swarm_rewind_with_auto_freeze_impl(
            ctx,
            root_id,
            max_depth,
            target_kind,
            freeze_routine_ids,
            auto_freeze_routines,
            dry_run,
        )
        .await
    }

    async fn inbound_taint_op(
        &self,
        op: crate::store::InboundTaintOp<'_>,
    ) -> StoreResult<Option<String>> {
        self.inbound_taint_op_impl(op).await
    }

    async fn stamp_contaminated_descendants(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<crate::storage::ContaminationStampReport> {
        self.gate_record_stop()?;
        self.stamp_contaminated_descendants_impl(ctx, root_id, max_depth)
            .await
    }

    async fn swarm_rewind_with_options(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        dry_run: bool,
        options: &crate::storage::SwarmRewindOptions,
    ) -> StoreResult<crate::storage::SwarmRewindReport> {
        self.swarm_rewind_with_options_impl(
            ctx,
            root_id,
            max_depth,
            target_kind,
            freeze_routine_ids,
            dry_run,
            options,
        )
        .await
    }

    async fn execute_pending_action(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
    ) -> StoreResult<Option<String>> {
        self.gate_record_stop()?;
        self.execute_pending_action_impl(ctx, pending_id).await
    }

    async fn approve_execute_pending_action(
        &self,
        _ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<crate::storage::FederatedApproveOutcome> {
        self.gate_record_stop()?;
        self.approve_execute_pending_action_impl(_ctx, pending_id, approver_agent_id)
            .await
    }
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreIdentity for SqliteStore {
    async fn record_stop(
        &self,
        _ctx: &CallerContext,
        engage: bool,
        issued_by: &str,
        scope: &str,
    ) -> StoreResult<bool> {
        self.record_stop_impl(_ctx, engage, issued_by, scope).await
    }

    async fn record_stop_status(
        &self,
        _ctx: &CallerContext,
    ) -> StoreResult<crate::store::record_stop::RecordStopStatus> {
        self.record_stop_status_impl(_ctx).await
    }

    fn record_stop_flag(&self) -> Option<crate::store::record_stop::RecordStopFlag> {
        if !crate::signed_events::record_stop_gate::is_key_seeded(&self.record_stop_key) {
            return None;
        }
        Some(crate::signed_events::record_stop_gate::flag_for_key(
            &self.record_stop_key,
        ))
    }

    async fn emit_swarm_guard_trip(
        &self,
        snap: &crate::swarm_guard::TripSnapshot,
    ) -> StoreResult<()> {
        let snap = snap.clone();
        self.with_write(move |conn| {
            crate::storage::swarm_guard_stop::emit_trip_audit_sqlite(conn, &snap);
            Ok(())
        })
        .await
    }

    async fn register_agent(
        &self,
        _ctx: &CallerContext,
        agent: &AgentRegistration,
    ) -> StoreResult<()> {
        self.register_agent_impl(_ctx, agent).await
    }

    async fn bind_agent_pubkey(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        pubkey_b64: &str,
        // v1.0.0 #3464 — the possession witness. Threaded straight through to
        // the storage funnel, which is where the append-only history is kept.
        proof: crate::identity::pubkey_bind::PossessionProof,
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        self.bind_agent_pubkey_impl(_ctx, agent_id, pubkey_b64, proof)
            .await
    }

    async fn issue_pubkey_bind_challenge(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        pubkey_b64: &str,
        issuer_daemon_id: &str,
    ) -> StoreResult<crate::identity::pubkey_bind::BindChallenge> {
        self.gate_record_stop()?;
        self.issue_pubkey_bind_challenge_impl(_ctx, agent_id, pubkey_b64, issuer_daemon_id)
            .await
    }

    async fn consume_pubkey_bind_challenge(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        nonce_b64: &str,
    ) -> StoreResult<Option<crate::identity::pubkey_bind::ConsumedBindChallenge>> {
        self.gate_record_stop()?;
        self.consume_pubkey_bind_challenge_impl(_ctx, agent_id, nonce_b64)
            .await
    }

    async fn agent_pubkey_versions(
        &self,
        agent_id: &str,
    ) -> StoreResult<Vec<crate::storage::AgentPubkeyVersion>> {
        self.agent_pubkey_versions_impl(agent_id).await
    }

    async fn agent_pubkey_for_attestation_at(
        &self,
        agent_id: &str,
        at_rfc3339: &str,
    ) -> StoreResult<crate::storage::AttestationPubkeyAt> {
        self.agent_pubkey_for_attestation_at_impl(agent_id, at_rfc3339)
            .await
    }

    async fn agent_pubkey(&self, agent_id: &str) -> StoreResult<Option<String>> {
        self.agent_pubkey_impl(agent_id).await
    }

    async fn admit_attested_write(
        &self,
        fingerprint: &[u8],
        agent_id: &str,
        created_at: &str,
    ) -> StoreResult<bool> {
        self.admit_attested_write_impl(fingerprint, agent_id, created_at)
            .await
    }

    async fn federation_nonce_claim(
        &self,
        key: &crate::identity::replay::NonceClaimKey,
    ) -> StoreResult<crate::identity::replay::NonceClaim> {
        self.federation_nonce_claim_impl(key).await
    }

    async fn revoke_agent_pubkey(&self, _ctx: &CallerContext, agent_id: &str) -> StoreResult<()> {
        self.revoke_agent_pubkey_impl(_ctx, agent_id).await
    }

    async fn bind_agent_api_key(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        token_sha256: &str,
    ) -> StoreResult<crate::storage::BindApiKeyOutcome> {
        self.bind_agent_api_key_impl(_ctx, agent_id, token_sha256)
            .await
    }

    async fn agent_id_for_api_key(&self, token_sha256: &str) -> StoreResult<Option<String>> {
        self.agent_id_for_api_key_impl(token_sha256).await
    }

    async fn revoke_agent_api_key(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
    ) -> StoreResult<usize> {
        self.revoke_agent_api_key_impl(_ctx, agent_id).await
    }

    async fn revoke_agent_api_key_unless_last(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
    ) -> StoreResult<crate::storage::RevokeUnlessLastOutcome> {
        self.revoke_agent_api_key_unless_last_impl(_ctx, agent_id)
            .await
    }

    async fn list_agent_api_keys(&self) -> StoreResult<Vec<(String, String)>> {
        self.list_agent_api_keys_impl().await
    }

    async fn append_lineage_record(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        record: &crate::identity::lineage::LineageRecord,
        signature: &[u8],
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        self.append_lineage_record_impl(_ctx, agent_id, record, signature)
            .await
    }

    async fn read_lineage(
        &self,
        agent_id: &str,
    ) -> StoreResult<Vec<(crate::identity::lineage::LineageRecord, Vec<u8>)>> {
        self.read_lineage_impl(agent_id).await
    }

    async fn lineage_witness_hashes(&self, agent_id: &str) -> StoreResult<Vec<Vec<u8>>> {
        self.lineage_witness_hashes_impl(agent_id).await
    }

    async fn current_authoritative_key(&self, agent_id: &str) -> StoreResult<Option<String>> {
        self.current_authoritative_key_impl(agent_id).await
    }

    async fn list_lineage_records_since(
        &self,
        since: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<crate::identity::lineage::WireLineageRecord>> {
        self.list_lineage_records_since_impl(since, limit).await
    }

    async fn apply_inbound_lineage_record(
        &self,
        _ctx: &CallerContext,
        record: &crate::identity::lineage::WireLineageRecord,
    ) -> StoreResult<crate::identity::lineage::InboundLineageOutcome> {
        self.gate_record_stop()?;
        self.apply_inbound_lineage_record_impl(record).await
    }

    async fn recover_rebind(
        &self,
        _ctx: &CallerContext,
        anchor_dir: &std::path::Path,
        req: &crate::storage::recovery_rebind::RecoveryRequest<'_>,
        arm: crate::storage::recovery_rebind::RecoveryArm<'_>,
    ) -> StoreResult<crate::storage::recovery_rebind::RecoveryOutcome> {
        self.gate_record_stop()?;
        self.recover_rebind_impl(_ctx, anchor_dir, req, arm).await
    }
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreCoordination for SqliteStore {
    async fn action_create(
        &self,
        _ctx: &CallerContext,
        action: &crate::models::Action,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        self.action_create_impl(_ctx, action).await
    }

    async fn action_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::Action>> {
        self.action_get_impl(_ctx, id).await
    }

    async fn action_transition(
        &self,
        _ctx: &CallerContext,
        id: &str,
        to: crate::models::ActionState,
        claimed_by: Option<&str>,
        now: i64,
    ) -> StoreResult<crate::models::Action> {
        self.gate_record_stop()?;
        self.action_transition_impl(_ctx, id, to, claimed_by, now)
            .await
    }

    async fn action_transition_cas(
        &self,
        _ctx: &CallerContext,
        id: &str,
        from: crate::models::ActionState,
        to: crate::models::ActionState,
        claimed_by: Option<&str>,
        now: i64,
    ) -> StoreResult<crate::actions::CasOutcome> {
        self.gate_record_stop()?;
        self.action_transition_cas_impl(_ctx, id, from, to, claimed_by, now)
            .await
    }

    async fn action_transition_leased(
        &self,
        ctx: &CallerContext,
        id: &str,
        to: crate::models::ActionState,
        claimed_by: Option<&str>,
        now: i64,
    ) -> StoreResult<crate::store::sal_workflows::LeasedTransitionOutcome> {
        self.gate_record_stop()?;
        self.action_transition_leased_impl(ctx, id, to, claimed_by, now)
            .await
    }

    async fn action_transition_cas_once(
        &self,
        _ctx: &CallerContext,
        t: &crate::actions::RemoteTransition<'_>,
    ) -> StoreResult<crate::actions::RemoteCasOutcome> {
        self.gate_record_stop()?;
        self.action_transition_cas_once_impl(_ctx, t).await
    }

    async fn action_list(
        &self,
        _ctx: &CallerContext,
        namespace: Option<&str>,
        state: Option<crate::models::ActionState>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Action>> {
        self.action_list_impl(_ctx, namespace, state, limit).await
    }

    async fn action_add_edge(
        &self,
        ctx: &CallerContext,
        from_action: &str,
        to_action: &str,
        edge_type: crate::models::EdgeType,
        now: i64,
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        self.action_add_edge_impl(ctx, from_action, to_action, edge_type, now)
            .await
    }

    async fn action_edges_for(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
    ) -> StoreResult<Vec<crate::models::ActionEdge>> {
        self.action_edges_for_impl(_ctx, action_id).await
    }

    async fn action_frontier(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Action>> {
        self.action_frontier_impl(_ctx, namespace, limit).await
    }

    async fn action_next(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        agent_id: Option<&str>,
    ) -> StoreResult<Option<crate::models::Action>> {
        self.action_next_impl(_ctx, namespace, agent_id).await
    }

    async fn lease_acquire(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
        now: i64,
        expires_at: i64,
    ) -> StoreResult<crate::models::Lease> {
        self.gate_record_stop()?;
        self.lease_acquire_impl(_ctx, action_id, holder, now, expires_at)
            .await
    }

    async fn lease_renew(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
        now: i64,
        expires_at: i64,
    ) -> StoreResult<crate::models::Lease> {
        self.gate_record_stop()?;
        self.lease_renew_impl(_ctx, action_id, holder, now, expires_at)
            .await
    }

    async fn lease_release(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.lease_release_impl(_ctx, action_id, holder).await
    }

    async fn lease_get(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
    ) -> StoreResult<Option<crate::models::Lease>> {
        self.lease_get_impl(_ctx, action_id).await
    }

    async fn lease_sweep_expired(&self, now: i64) -> StoreResult<usize> {
        self.gate_record_stop()?;
        self.lease_sweep_expired_impl(now).await
    }

    async fn lease_sweep_expired_requeued(
        &self,
        now: i64,
    ) -> StoreResult<(usize, Vec<crate::store::sal_workflows::RequeuedLeaseAction>)> {
        self.gate_record_stop()?;
        self.lease_sweep_expired_requeued_impl(now).await
    }

    async fn sweep_pending_action_timeouts(
        &self,
        default_secs: i64,
    ) -> StoreResult<Vec<(String, String)>> {
        self.gate_record_stop()?;
        self.sweep_pending_action_timeouts_impl(default_secs).await
    }

    async fn signal_send(
        &self,
        _ctx: &CallerContext,
        signal: &crate::models::Signal,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        self.gate_record_stop()?;
        self.signal_send_impl(_ctx, signal, keypair).await
    }

    async fn signal_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::Signal>> {
        self.signal_get_impl(_ctx, id).await
    }

    async fn signal_inbox(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        to_agent: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Signal>> {
        self.signal_inbox_impl(_ctx, namespace, to_agent, limit)
            .await
    }

    async fn signal_thread(
        &self,
        _ctx: &CallerContext,
        correlation_id: &str,
    ) -> StoreResult<Vec<crate::models::Signal>> {
        self.signal_thread_impl(_ctx, correlation_id).await
    }

    async fn signal_ack(&self, _ctx: &CallerContext, id: &str, now: i64) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.signal_ack_impl(_ctx, id, now).await
    }

    async fn checkpoint_create(
        &self,
        _ctx: &CallerContext,
        cp: &crate::models::Checkpoint,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        self.checkpoint_create_impl(_ctx, cp).await
    }

    async fn checkpoint_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::Checkpoint>> {
        self.checkpoint_get_impl(_ctx, id).await
    }

    async fn checkpoint_list(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        state: Option<crate::models::CheckpointState>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Checkpoint>> {
        self.checkpoint_list_impl(_ctx, namespace, state, limit)
            .await
    }

    async fn checkpoint_resolve(
        &self,
        _ctx: &CallerContext,
        id: &str,
        state: crate::models::CheckpointState,
        resolved_by: &str,
        resolution: Option<&str>,
        resolution_note: Option<&str>,
        resolved_at: i64,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<crate::checkpoints::ResolveOutcome> {
        self.gate_record_stop()?;
        self.checkpoint_resolve_impl(
            _ctx,
            id,
            state,
            resolved_by,
            resolution,
            resolution_note,
            resolved_at,
            keypair,
        )
        .await
    }

    async fn checkpoint_query(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        condition_type: Option<crate::models::ConditionType>,
        state: Option<crate::models::CheckpointState>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Checkpoint>> {
        self.checkpoint_query_impl(_ctx, namespace, condition_type, state, limit)
            .await
    }

    async fn compaction_anchor_create(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        title: &str,
        input: &crate::models::compaction_anchor::CompactionSnapshotInput,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<crate::models::compaction_anchor::CompactionAnchorCreated> {
        self.gate_record_stop()?;
        self.compaction_anchor_create_impl(ctx, namespace, title, input, keypair)
            .await
    }

    async fn compaction_anchor_verify(
        &self,
        ctx: &CallerContext,
        anchor_id: &str,
        caller: Option<&str>,
        expected_pubkey: Option<&[u8; 32]>,
        require_offbox_witness: bool,
    ) -> StoreResult<crate::models::compaction_anchor::ContinuityVerificationReport> {
        self.compaction_anchor_verify_impl(
            ctx,
            anchor_id,
            caller,
            expected_pubkey,
            require_offbox_witness,
        )
        .await
    }

    async fn read_witness_db_snapshot(
        &self,
        anchored_seq: Option<i64>,
        audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
    ) -> StoreResult<ai_memory_security::signed_events::witness_push::WitnessDbSnapshot> {
        self.read_witness_db_snapshot_impl(anchored_seq, audit_pubkey)
            .await
    }

    async fn routine_create(
        &self,
        _ctx: &CallerContext,
        r: &crate::models::Routine,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        self.routine_create_impl(_ctx, r).await
    }

    async fn routine_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::Routine>> {
        self.routine_get_impl(_ctx, id).await
    }

    async fn routine_list(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        state: Option<crate::models::RoutineState>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::Routine>> {
        self.routine_list_impl(_ctx, namespace, state, limit).await
    }

    async fn routine_freeze(
        &self,
        _ctx: &CallerContext,
        id: &str,
        frozen_at: i64,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<Option<crate::models::Routine>> {
        self.gate_record_stop()?;
        self.routine_freeze_impl(_ctx, id, frozen_at, keypair).await
    }

    async fn routine_materialize(
        &self,
        ctx: &CallerContext,
        routine_id: &str,
        arguments: &serde_json::Value,
    ) -> StoreResult<Vec<String>> {
        self.gate_record_stop()?;
        self.routine_materialize_impl(ctx, routine_id, arguments)
            .await
    }

    async fn routine_run_create(
        &self,
        _ctx: &CallerContext,
        run: &crate::models::RoutineRun,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        self.routine_run_create_impl(_ctx, run).await
    }

    async fn routine_run_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::RoutineRun>> {
        self.routine_run_get_impl(_ctx, id).await
    }

    async fn routine_runs_for(
        &self,
        _ctx: &CallerContext,
        routine_id: &str,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::RoutineRun>> {
        self.routine_runs_for_impl(_ctx, routine_id, limit).await
    }

    async fn routine_run_set_state(
        &self,
        _ctx: &CallerContext,
        run_id: &str,
        state: crate::models::RoutineRunState,
        finished_at: Option<i64>,
        created_action_ids: Option<&serde_json::Value>,
        error: Option<&str>,
    ) -> StoreResult<Option<crate::models::RoutineRun>> {
        self.gate_record_stop()?;
        self.routine_run_set_state_impl(_ctx, run_id, state, finished_at, created_action_ids, error)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_subscription_dlq(
        &self,
        _ctx: &CallerContext,
        subscription_id: &str,
        correlation_id: &str,
        event_type: &str,
        payload_json: &str,
        retry_count: i32,
        last_error: &str,
        first_failed_at: &str,
        last_failed_at: &str,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let sub_id = subscription_id.to_string();
        let corr_id = correlation_id.to_string();
        let ev = event_type.to_string();
        let payload = payload_json.to_string();
        let err_str = last_error.to_string();
        let first_ts = first_failed_at.to_string();
        let last_ts = last_failed_at.to_string();
        self.with_write(move |conn| {
            const DLQ_CAP: i64 = 1_000;
            let inserted = conn
                .execute(
                    "INSERT INTO subscription_dlq \
                        (subscription_id, correlation_id, event_type, payload, \
                         retry_count, last_error, first_failed_at, last_failed_at) \
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8 \
                      WHERE (SELECT COUNT(*) FROM subscription_dlq WHERE subscription_id = ?1) < ?9",
                    rusqlite::params![
                        sub_id, corr_id, ev, payload, retry_count, err_str, first_ts, last_ts,
                        DLQ_CAP
                    ],
                )
                .map_err(|e| box_err(anyhow::Error::new(e)))?;
            Ok(inserted > 0)
        })
        .await
    }

    async fn list_subscription_dlq_json(
        &self,
        _ctx: &CallerContext,
        subscription_id: Option<&str>,
    ) -> StoreResult<Vec<serde_json::Value>> {
        let sub_filter = subscription_id.map(str::to_string);
        self.with_read(move |conn| {
            let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<serde_json::Value> {
                let entry = ai_memory_sal::traits::SubscriptionDlqJsonRow {
                    id: r.get(0)?,
                    subscription_id: r.get(1)?,
                    correlation_id: r.get(2)?,
                    event_type: r.get(3)?,
                    payload: r.get(4)?,
                    retry_count: r.get(5)?,
                    last_error: r.get(6)?,
                    first_failed_at: r.get(7)?,
                    last_failed_at: r.get(8)?,
                };
                serde_json::to_value(entry)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
            };
            let limit = ai_memory_sal::traits::SUBSCRIPTION_DLQ_LIST_LIMIT;
            let rows = if let Some(ref sid) = sub_filter {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, subscription_id, correlation_id, event_type, payload, \
                                retry_count, last_error, first_failed_at, last_failed_at \
                         FROM subscription_dlq WHERE subscription_id = ?1 \
                         ORDER BY id ASC LIMIT ?2",
                    )
                    .map_err(|e| box_err(anyhow::Error::new(e)))?;
                stmt.query_map(rusqlite::params![sid, limit], map_row)
                    .map_err(|e| box_err(anyhow::Error::new(e)))?
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(|e| box_err(anyhow::Error::new(e)))?
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, subscription_id, correlation_id, event_type, payload, \
                                retry_count, last_error, first_failed_at, last_failed_at \
                         FROM subscription_dlq ORDER BY id ASC LIMIT ?1",
                    )
                    .map_err(|e| box_err(anyhow::Error::new(e)))?;
                stmt.query_map(rusqlite::params![limit], map_row)
                    .map_err(|e| box_err(anyhow::Error::new(e)))?
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(|e| box_err(anyhow::Error::new(e)))?
            };
            Ok(rows)
        })
        .await
    }
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreGovernance for SqliteStore {
    async fn pending_decide(
        &self,
        _ctx: &CallerContext,
        id: &str,
        approve: bool,
        decided_by: &str,
    ) -> StoreResult<bool> {
        self.pending_decide_impl(_ctx, id, approve, decided_by)
            .await
    }

    async fn get_pending(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<crate::models::PendingAction>> {
        self.get_pending_impl(_ctx, id).await
    }

    async fn queue_pending_action(
        &self,
        _ctx: &CallerContext,
        action: crate::store::GovernedAction,
        namespace: &str,
        memory_id: Option<&str>,
        requested_by: &str,
        payload: &serde_json::Value,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        self.queue_pending_action_impl(_ctx, action, namespace, memory_id, requested_by, payload)
            .await
    }

    async fn set_namespace_standard(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        standard_id: &str,
        parent: Option<&str>,
    ) -> StoreResult<()> {
        self.set_namespace_standard_impl(ctx, namespace, standard_id, parent)
            .await
    }

    async fn namespace_governing_ancestor(
        &self,
        namespace: &str,
    ) -> StoreResult<crate::ns_standard_ancestor::GoverningAncestor> {
        self.namespace_governing_ancestor_impl(namespace).await
    }

    async fn clear_namespace_standard(
        &self,
        ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<bool> {
        self.clear_namespace_standard_impl(ctx, namespace).await
    }

    async fn get_namespace_standard(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<Option<(String, Option<String>)>> {
        self.get_namespace_standard_impl(_ctx, namespace).await
    }

    async fn get_namespace_standard_state(
        &self,
        ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<crate::store::traits::NamespaceStandardState> {
        self.get_namespace_standard_state_impl(ctx, namespace).await
    }

    async fn build_namespace_chain(&self, namespace: &str) -> StoreResult<Vec<String>> {
        self.build_namespace_chain_impl(namespace).await
    }

    async fn resolve_governance_policy(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<crate::models::GovernancePolicy>> {
        self.resolve_governance_policy_impl(namespace).await
    }

    async fn resolve_require_approval_above_depth(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<u32>> {
        self.resolve_require_approval_above_depth_impl(namespace)
            .await
    }

    async fn governance_approve_with_consensus(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<crate::store::ApproveOutcome> {
        self.governance_approve_with_consensus_impl(ctx, pending_id, approver_agent_id)
            .await
    }

    async fn is_registered_agent(&self, agent_id: &str) -> StoreResult<bool> {
        self.is_registered_agent_impl(agent_id).await
    }

    async fn enforce_governance_action(
        &self,
        action: crate::store::GovernedAction,
        namespace: &str,
        agent_id: &str,
        memory_id: Option<&str>,
        memory_owner: Option<&str>,
        payload: &serde_json::Value,
        capability: Option<&crate::governance::capability::CapabilityToken>,
    ) -> StoreResult<crate::models::GovernanceDecision> {
        self.enforce_governance_action_impl(
            action,
            namespace,
            agent_id,
            memory_id,
            memory_owner,
            payload,
            capability,
        )
        .await
    }

    async fn check_memory_quota(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        additional_count: i64,
        additional_bytes: i64,
    ) -> StoreResult<()> {
        self.check_memory_quota_impl(ctx, namespace, additional_count, additional_bytes)
            .await
    }

    async fn quota_status(&self, agent_id: &str) -> StoreResult<QuotaStatus> {
        self.quota_status_impl(agent_id).await
    }

    async fn quota_status_ns(&self, agent_id: &str, namespace: &str) -> StoreResult<QuotaStatus> {
        self.quota_status_ns_impl(agent_id, namespace).await
    }

    async fn charge_update_growth(
        &self,
        _ctx: &CallerContext,
        owner: &str,
        ns: &str,
        old_bytes: i64,
        new_bytes: i64,
    ) -> StoreResult<i64> {
        self.charge_update_growth_impl(_ctx, owner, ns, old_bytes, new_bytes)
            .await
    }

    async fn quota_status_list(&self) -> StoreResult<Vec<QuotaStatus>> {
        self.quota_status_list_impl().await
    }

    async fn quota_status_list_ns(&self, namespace: &str) -> StoreResult<Vec<QuotaStatus>> {
        self.quota_status_list_ns_impl(namespace).await
    }

    async fn approve_with_approver_type(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<crate::store::ApproveOutcome> {
        self.approve_with_approver_type_impl(ctx, pending_id, approver_agent_id)
            .await
    }

    async fn reject_with_approver_type(
        &self,
        _ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<crate::store::RejectOutcome> {
        self.reject_with_approver_type_impl(_ctx, pending_id, approver_agent_id)
            .await
    }

    async fn decide_pending_action(
        &self,
        _ctx: &CallerContext,
        id: &str,
        approve: bool,
        decided_by: &str,
    ) -> StoreResult<bool> {
        self.decide_pending_action_impl(_ctx, id, approve, decided_by)
            .await
    }

    async fn list_pending_actions_filtered(
        &self,
        status: Option<&str>,
        namespace: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<serde_json::Value>> {
        self.list_pending_actions_filtered_impl(status, namespace, limit)
            .await
    }

    async fn get_namespace_meta_entry(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<crate::models::NamespaceMetaEntry>> {
        self.get_namespace_meta_entry_impl(namespace).await
    }

    async fn set_namespace_standard_federated(
        &self,
        actor_for: &(dyn for<'a> Fn(Option<&'a str>) -> Option<String> + Send + Sync),
        namespace: &str,
        standard_id: &str,
        parent: Option<&str>,
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        self.set_namespace_standard_federated_impl(actor_for, namespace, standard_id, parent)
            .await
    }

    async fn list_governance_rules(
        &self,
        kind: Option<&str>,
        enabled_only: bool,
    ) -> StoreResult<Vec<crate::governance::rules_store::Rule>> {
        self.list_governance_rules_impl(kind, enabled_only).await
    }

    async fn list_pinned_governance_rules(
        &self,
        namespaces: &[String],
    ) -> StoreResult<Vec<crate::governance::rules_store::Rule>> {
        self.list_pinned_governance_rules_impl(namespaces).await
    }

    async fn import_governance_rules(
        &self,
        rules: &[crate::governance::rules_store::Rule],
    ) -> StoreResult<(usize, usize)> {
        self.gate_record_stop()?;
        let rules = rules.to_vec();
        self.with_write(move |conn| {
            let tx = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            let mut written = 0usize;
            let mut skipped = 0usize;
            for r in &rules {
                let n = conn
                    .execute(
                        "INSERT OR IGNORE INTO governance_rules \
                            (id, kind, matcher, severity, reason, namespace, created_by, \
                             created_at, enabled, signature, attest_level, pinned) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                        rusqlite::params![
                            r.id,
                            r.kind,
                            r.matcher,
                            r.severity,
                            r.reason,
                            r.namespace,
                            r.created_by,
                            r.created_at,
                            i64::from(r.enabled),
                            r.signature,
                            r.attest_level,
                            i64::from(r.pinned),
                        ],
                    )
                    .map_err(box_err)?;
                if n > 0 {
                    written += 1;
                } else {
                    skipped += 1;
                }
            }
            tx.commit().map_err(box_err)?;
            Ok((written, skipped))
        })
        .await
    }

    async fn check_agent_action(
        &self,
        agent_id: &str,
        action: &crate::governance::agent_action::AgentAction,
    ) -> StoreResult<crate::governance::agent_action::Decision> {
        self.check_agent_action_impl(agent_id, action).await
    }

    async fn list_subscription_dlq(
        &self,
        sub_id: Option<&str>,
        limit: usize,
        caller: &str,
        is_admin: bool,
    ) -> StoreResult<Vec<crate::store::SalSubscriptionDlqEntry>> {
        self.list_subscription_dlq_impl(sub_id, limit, caller, is_admin)
            .await
    }

    async fn list_subscription_events_for_replay(
        &self,
        sub_id: &str,
        since_rfc3339: &str,
        limit: usize,
        caller: &str,
    ) -> StoreResult<crate::store::SalSubscriptionReplayResult> {
        self.list_subscription_events_for_replay_impl(sub_id, since_rfc3339, limit, caller)
            .await
    }

    async fn prune_confidence_shadow(&self, retention_days: i64) -> StoreResult<usize> {
        self.gate_record_stop()?;
        self.prune_confidence_shadow_impl(retention_days).await
    }

    async fn reset_daily_agent_quotas(&self) -> StoreResult<usize> {
        self.gate_record_stop()?;
        self.reset_daily_agent_quotas_impl().await
    }

    async fn sweep_transcript_lifecycle(
        &self,
        cfg: &crate::config::TranscriptsConfig,
    ) -> StoreResult<crate::store::SalTranscriptSweepReport> {
        self.gate_record_stop()?;
        self.sweep_transcript_lifecycle_impl(cfg).await
    }
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreArchivePortability for SqliteStore {
    async fn run_gc(&self, archive: bool) -> StoreResult<usize> {
        self.gate_record_stop()?;
        self.run_gc_impl(archive).await
    }

    async fn size_gc(
        &self,
        namespace: &str,
        max_corpus_bytes: i64,
        archive: bool,
    ) -> StoreResult<usize> {
        self.gate_record_stop()?;
        self.size_gc_impl(namespace, max_corpus_bytes, archive)
            .await
    }

    async fn archive_restore(&self, ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.archive_restore_impl(ctx, id).await
    }

    async fn archive_purge(
        &self,
        ctx: &CallerContext,
        older_than: crate::validate::RetentionDays,
    ) -> StoreResult<usize> {
        self.archive_purge_impl(ctx, older_than).await
    }

    async fn archive_purge_all(&self, ctx: &CallerContext) -> StoreResult<usize> {
        self.archive_purge_all_impl(ctx).await
    }

    async fn archive_by_ids(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        reason: Option<&str>,
    ) -> StoreResult<usize> {
        self.gate_record_stop()?;
        self.archive_by_ids_impl(ctx, ids, reason).await
    }

    async fn export_memories(&self) -> StoreResult<Vec<Memory>> {
        self.export_memories_impl().await
    }

    async fn export_links(&self) -> StoreResult<Vec<MemoryLink>> {
        self.export_links_impl().await
    }

    async fn read_atom_columns(
        &self,
        ctx: &CallerContext,
        ids: &[String],
    ) -> StoreResult<Vec<crate::store::AtomColumnsDto>> {
        self.read_atom_columns_impl(ctx, ids).await
    }

    async fn apply_atom_columns(
        &self,
        ctx: &CallerContext,
        entries: &[crate::store::AtomColumnsDto],
    ) -> StoreResult<crate::store::AtomColumnsApplied> {
        self.apply_atom_columns_impl(ctx, entries).await
    }

    #[allow(clippy::too_many_lines)]
    async fn import_rows(
        &self,
        ctx: &CallerContext,
        req: crate::store::AdminImportRequest,
    ) -> StoreResult<crate::store::AdminImportOutcome> {
        self.import_rows_impl(ctx, req).await
    }

    async fn import_lineage(
        &self,
        _ctx: &CallerContext,
        req: crate::store::LineageImportRequest,
    ) -> StoreResult<crate::store::LineageImportOutcome> {
        self.gate_record_stop()?;
        self.import_lineage_impl(_ctx, req).await
    }

    async fn export_memories_page(
        &self,
        cursor: Option<&crate::export_paging::ExportCursor>,
        limit: usize,
        as_of: chrono::DateTime<chrono::Utc>,
        namespace: Option<&str>,
    ) -> StoreResult<crate::export_paging::ExportMemoriesPage> {
        self.export_memories_page_impl(cursor, limit, as_of, namespace)
            .await
    }

    async fn export_links_page(
        &self,
        scope: &crate::export_paging::ExportPageScope,
        survivors: &std::collections::HashSet<String>,
    ) -> StoreResult<crate::export_paging::ExportLinksPage> {
        self.export_links_page_impl(scope, survivors).await
    }

    async fn notify(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
    ) -> StoreResult<String> {
        self.notify_impl(ctx, target_agent, title, payload, priority, tier, why_trace)
            .await
    }

    async fn a2a_task_insert(
        &self,
        task: &crate::storage::a2a_tasks::A2aTaskRow,
    ) -> StoreResult<()> {
        self.a2a_task_insert_impl(task).await
    }

    async fn a2a_task_get(
        &self,
        agent_id: &str,
        id: &str,
    ) -> StoreResult<Option<crate::storage::a2a_tasks::A2aTaskRow>> {
        self.a2a_task_get_impl(agent_id, id).await
    }

    async fn a2a_task_list(
        &self,
        agent_id: &str,
        filter: &crate::storage::a2a_tasks::A2aTaskFilter,
    ) -> StoreResult<crate::storage::a2a_tasks::A2aTaskPage> {
        self.a2a_task_list_impl(agent_id, filter).await
    }

    async fn a2a_task_transition(
        &self,
        agent_id: &str,
        id: &str,
        from_states: &[&str],
        to_state: &str,
        update: &crate::storage::a2a_tasks::A2aTaskUpdate,
    ) -> StoreResult<bool> {
        self.a2a_task_transition_impl(agent_id, id, from_states, to_state, update)
            .await
    }

    async fn a2a_task_export(&self) -> StoreResult<Vec<crate::storage::a2a_tasks::A2aTaskRow>> {
        self.a2a_task_export_impl().await
    }

    async fn a2a_delivery_append(
        &self,
        event: &ai_memory_sal::sal_a2a::NewA2aDeliveryEvent,
    ) -> StoreResult<ai_memory_sal::sal_a2a::A2aDeliveryEvent> {
        self.a2a_delivery_append_impl(event).await
    }

    async fn a2a_delivery_query_since(
        &self,
        recipient_agent_id: &str,
        since_seq: i64,
        namespace: Option<&str>,
        limit: usize,
    ) -> StoreResult<ai_memory_sal::sal_a2a::A2aDeliveryPage> {
        self.a2a_delivery_query_since_impl(recipient_agent_id, since_seq, namespace, limit)
            .await
    }

    async fn a2a_delivery_min_retained_seq(&self) -> StoreResult<i64> {
        self.a2a_delivery_min_retained_seq_impl().await
    }

    async fn a2a_delivery_prune_before(&self, cutoff_seq: i64) -> StoreResult<usize> {
        self.a2a_delivery_prune_before_impl(cutoff_seq).await
    }

    async fn notify_stamped(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
        system_metadata: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> StoreResult<String> {
        self.notify_stamped_impl(
            ctx,
            target_agent,
            title,
            payload,
            priority,
            tier,
            why_trace,
            system_metadata,
        )
        .await
    }

    async fn notify_outcome(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<crate::store::NotifyOutcome> {
        self.notify_outcome_impl(
            ctx,
            target_agent,
            title,
            payload,
            priority,
            tier,
            why_trace,
            idempotency_key,
        )
        .await
    }

    async fn list_archived(
        &self,
        namespace: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> StoreResult<Vec<serde_json::Value>> {
        self.list_archived_impl(namespace, limit, offset).await
    }

    async fn export_archived_page(
        &self,
        namespace: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> StoreResult<Vec<crate::store::ArchivedMemoryRow>> {
        self.export_archived_page_impl(namespace, limit, offset)
            .await
    }

    async fn import_archived(
        &self,
        rows: &[crate::store::ArchivedMemoryRow],
    ) -> StoreResult<ArchiveImportOutcome> {
        self.gate_record_stop()?;
        self.import_archived_impl(rows).await
    }

    async fn export_archived_links_page(
        &self,
        namespace: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> StoreResult<Vec<crate::store::ArchivedMemoryLinkRow>> {
        self.export_archived_links_page_impl(namespace, limit, offset)
            .await
    }

    async fn import_archived_links(
        &self,
        rows: &[crate::store::ArchivedMemoryLinkRow],
    ) -> StoreResult<ArchiveImportOutcome> {
        self.gate_record_stop()?;
        self.import_archived_links_impl(rows).await
    }

    async fn archive_stats(&self) -> StoreResult<serde_json::Value> {
        self.archive_stats_impl().await
    }
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreIntrospectionKg for SqliteStore {
    async fn lineage_ancestors(
        &self,
        id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<crate::models::LineageNode>> {
        self.lineage_ancestors_impl(id, max_depth).await
    }

    async fn lineage_descendants(
        &self,
        id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<crate::models::LineageNode>> {
        self.lineage_descendants_impl(id, max_depth).await
    }

    async fn list_namespaces(&self) -> StoreResult<Vec<crate::models::NamespaceCount>> {
        self.list_namespaces_impl().await
    }

    async fn stored_embedding_dim(&self) -> StoreResult<Option<i32>> {
        self.with_read(|conn| {
            use rusqlite::OptionalExtension as _;
            let dim: Option<i32> = conn
                .query_row(
                    "SELECT embedding_dim FROM memories \
                     WHERE embedding IS NOT NULL AND embedding_dim IS NOT NULL \
                     GROUP BY embedding_dim ORDER BY COUNT(*) DESC, embedding_dim ASC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .map_err(box_err)?;
            Ok(dim)
        })
        .await
    }

    async fn get_taxonomy(
        &self,
        namespace_prefix: Option<&str>,
        max_depth: usize,
        limit: usize,
    ) -> StoreResult<crate::models::Taxonomy> {
        self.get_taxonomy_impl(namespace_prefix, max_depth, limit)
            .await
    }

    async fn list_agents(&self) -> StoreResult<Vec<AgentRegistration>> {
        self.list_agents_impl().await
    }

    async fn list_pending_actions(
        &self,
        status: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<crate::models::PendingAction>> {
        self.list_pending_actions_impl(status, limit).await
    }

    async fn entity_get_by_alias(
        &self,
        alias: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Option<crate::models::EntityRecord>> {
        self.entity_get_by_alias_impl(alias, namespace).await
    }

    async fn health_check(&self) -> StoreResult<bool> {
        self.health_check_impl().await
    }

    async fn stats(&self) -> StoreResult<crate::models::Stats> {
        self.stats_impl().await
    }

    async fn find_by_title_namespace(
        &self,
        title: &str,
        namespace: &str,
        viewer: Option<&str>,
    ) -> StoreResult<Option<String>> {
        self.find_by_title_namespace_impl(title, namespace, viewer)
            .await
    }

    async fn next_versioned_title(&self, base_title: &str, namespace: &str) -> StoreResult<String> {
        self.next_versioned_title_impl(base_title, namespace).await
    }

    async fn find_contradictions(&self, title: &str, namespace: &str) -> StoreResult<Vec<Memory>> {
        self.find_contradictions_impl(title, namespace).await
    }

    async fn invalidate_link(
        &self,
        source_id: &str,
        target_id: &str,
        relation: &str,
        valid_until: Option<&str>,
        actor: Option<&str>,
    ) -> StoreResult<crate::store::KgInvalidateRow> {
        self.invalidate_link_impl(source_id, target_id, relation, valid_until, actor)
            .await
    }

    async fn check_duplicate_with_text(
        &self,
        query_embedding: &[f32],
        query_text: &str,
        namespace: Option<&str>,
        threshold: f32,
    ) -> StoreResult<crate::models::DuplicateCheck> {
        self.check_duplicate_with_text_impl(query_embedding, query_text, namespace, threshold)
            .await
    }

    async fn kg_query(
        &self,
        source_id: &str,
        max_depth: usize,
        include_invalidated: bool,
    ) -> StoreResult<Vec<crate::store::KgQueryRow>> {
        self.kg_query_impl(source_id, max_depth, include_invalidated)
            .await
    }

    async fn kg_timeline(
        &self,
        source_id: &str,
        since: Option<&str>,
        until: Option<&str>,
        limit: Option<usize>,
    ) -> StoreResult<Vec<crate::store::KgTimelineRow>> {
        self.kg_timeline_impl(source_id, since, until, limit).await
    }

    async fn entity_register(
        &self,
        ctx: &CallerContext,
        canonical_name: &str,
        namespace: &str,
        aliases: &[String],
        extra_metadata: &serde_json::Value,
        agent_id: Option<&str>,
    ) -> StoreResult<crate::models::EntityRegistration> {
        self.entity_register_impl(
            ctx,
            canonical_name,
            namespace,
            aliases,
            extra_metadata,
            agent_id,
        )
        .await
    }

    async fn taxonomy_namespaces(&self, prefix: Option<&str>) -> StoreResult<Vec<(String, i64)>> {
        self.taxonomy_namespaces_impl(prefix).await
    }

    async fn conserve_contradiction(
        &self,
        loser_id: &str,
        winner_id: &str,
        confidence: Option<f64>,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.conserve_contradiction_impl(loser_id, winner_id, confidence)
            .await
    }

    async fn cost_execute_query(
        &self,
        query: &crate::cost::CostQuery,
    ) -> StoreResult<crate::cost::CostReport> {
        self.cost_execute_query_impl(query).await
    }

    async fn cost_lineage_rollup(
        &self,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<crate::cost::CostRollup> {
        self.cost_lineage_rollup_impl(root_id, max_depth).await
    }

    async fn cost_lineage_descendant_ids(
        &self,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<String>> {
        self.cost_lineage_descendant_ids_impl(root_id, max_depth)
            .await
    }

    async fn cost_lineage_nodes_rollup(
        &self,
        root_id: &str,
        node_ids: &[&str],
    ) -> StoreResult<crate::cost::CostRollup> {
        self.cost_lineage_nodes_rollup_impl(root_id, node_ids).await
    }

    async fn refresh_cost_metrics(
        &self,
        metrics: &crate::metrics::Metrics,
        now_unix: i64,
    ) -> StoreResult<()> {
        self.refresh_cost_metrics_impl(metrics, now_unix).await
    }

    async fn batch_recall_correction_annotations(
        &self,
        ctx: &CallerContext,
        ids: &[&str],
        namespace: Option<&str>,
        as_agent: Option<&str>,
    ) -> StoreResult<std::collections::HashMap<String, crate::models::RecallAnnotations>> {
        self.gate_read_freeze()?;
        let id_vec: Vec<String> = ids.iter().map(|s| (*s).to_string()).collect();
        let caller = (!ctx.bypass_visibility).then(|| ctx.effective_principal().to_string());
        let ns = namespace.map(str::to_string);
        let scope = as_agent.map(str::to_string);
        self.with_read(move |conn| {
            let id_refs: Vec<&str> = id_vec.iter().map(String::as_str).collect();
            db::batch_recall_correction_annotations(
                conn,
                &id_refs,
                caller.as_deref(),
                ns.as_deref(),
                scope.as_deref(),
            )
            .map_err(box_err)
        })
        .await
    }

    async fn close_superseded_memory(
        &self,
        ctx: &CallerContext,
        target_id: &str,
        closed_at: &str,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let target = target_id.to_string();
        let closed = closed_at.to_string();
        self.with_write(move |conn| {
            crate::sqlite::owner_gate::assert_caller_owns_for_mutation(
                conn,
                &ctx,
                &target,
                "supersede_close",
                false,
                crate::identity::owner_stamp::funnel::UPDATE,
            )?;
            db::close_superseded_memory(conn, &target, &closed).map_err(box_err)
        })
        .await
    }

    async fn recall_retracted_or_superseded(
        &self,
        ctx: &CallerContext,
        context: &str,
        namespace: Option<&str>,
        limit: usize,
        as_agent: Option<&str>,
    ) -> StoreResult<Vec<(Memory, f64)>> {
        self.gate_read_freeze()?;
        let ctx_str = context.to_string();
        let ns = namespace.map(str::to_string);
        let scope = as_agent.map(str::to_string);
        let caller = (!ctx.bypass_visibility).then(|| ctx.effective_principal().to_string());
        self.with_read(move |conn| {
            db::recall_retracted_or_superseded(
                conn,
                &ctx_str,
                ns.as_deref(),
                limit,
                None,
                None,
                None,
                scope.as_deref(),
                caller.as_deref(),
            )
            .map_err(box_err)
        })
        .await
    }
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreCognition for SqliteStore {
    async fn list_dependents_of_invalidated(
        &self,
        memory_id: &str,
    ) -> StoreResult<Vec<crate::store::InvalidationDependent>> {
        self.list_dependents_of_invalidated_impl(memory_id).await
    }

    async fn list_outbound_reflects_on(
        &self,
        memory_id: &str,
    ) -> StoreResult<Vec<crate::store::OutboundReflectsOn>> {
        self.list_outbound_reflects_on_impl(memory_id).await
    }

    async fn load_reflection_for_export(
        &self,
        ctx: &CallerContext,
        memory_id: &str,
    ) -> StoreResult<crate::store::ReflectionExportBundle> {
        self.load_reflection_for_export_impl(ctx, memory_id).await
    }

    async fn replay_transcript_union(
        &self,
        memory_id: &str,
        depth: Option<u32>,
    ) -> StoreResult<Vec<ReplayTranscriptEntry>> {
        self.replay_transcript_union_impl(memory_id, depth).await
    }

    async fn fetch_transcript_content(&self, transcript_id: &str) -> StoreResult<Option<String>> {
        self.fetch_transcript_content_impl(transcript_id).await
    }

    async fn store_transcript(
        &self,
        namespace: &str,
        content: &str,
    ) -> StoreResult<crate::store::Transcript> {
        self.store_transcript_impl(namespace, content).await
    }

    async fn link_memory_transcript(
        &self,
        memory_id: &str,
        transcript_id: &str,
        span_start: Option<i64>,
        span_end: Option<i64>,
    ) -> StoreResult<()> {
        self.link_memory_transcript_impl(memory_id, transcript_id, span_start, span_end)
            .await
    }

    async fn recall_hybrid(
        &self,
        ctx: &CallerContext,
        query: &str,
        query_embedding: Option<&[f32]>,
        filter: &Filter,
    ) -> StoreResult<Vec<(Memory, f64)>> {
        self.gate_read_freeze()?;
        self.recall_hybrid_impl(ctx, query, query_embedding, filter)
            .await
    }

    async fn touch_after_recall(&self, ids: &[String]) -> StoreResult<()> {
        self.touch_after_recall_impl(ids).await
    }

    async fn fold_recall_accesses(&self) -> StoreResult<usize> {
        self.gate_record_stop()?;
        self.fold_recall_accesses_impl().await
    }

    async fn forget(
        &self,
        _ctx: &CallerContext,
        namespace: Option<&str>,
        pattern: Option<&str>,
        tier: Option<&Tier>,
        archive: bool,
    ) -> StoreResult<usize> {
        self.gate_record_stop()?;
        self.forget_impl(_ctx, namespace, pattern, tier, archive)
            .await
    }

    async fn forget_distinct_namespaces(
        &self,
        pattern: Option<&str>,
        tier: Option<&Tier>,
    ) -> StoreResult<Vec<String>> {
        self.forget_distinct_namespaces_impl(pattern, tier).await
    }

    async fn consolidate(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        title: &str,
        summary: &str,
        namespace: &str,
        tier: &Tier,
        source: &str,
        consolidator_agent_id: &str,
    ) -> StoreResult<String> {
        self.consolidate_impl(
            ctx,
            ids,
            title,
            summary,
            namespace,
            tier,
            source,
            consolidator_agent_id,
        )
        .await
    }

    async fn consolidate_with_expected_versions(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        title: &str,
        summary: &str,
        namespace: &str,
        tier: &Tier,
        source: &str,
        consolidator_agent_id: &str,
        expected_versions: Option<&[i64]>,
    ) -> StoreResult<String> {
        self.consolidate_with_expected_versions_impl(
            ctx,
            ids,
            title,
            summary,
            namespace,
            tier,
            source,
            consolidator_agent_id,
            expected_versions,
        )
        .await
    }

    async fn set_row_metadata(
        &self,
        _ctx: &CallerContext,
        id: &str,
        metadata_json: &str,
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        self.set_row_metadata_impl(_ctx, id, metadata_json).await
    }

    async fn raise_link_attestation(
        &self,
        _ctx: &CallerContext,
        req: &crate::storage::RaiseLinkAttestRequest,
    ) -> StoreResult<crate::storage::RaiseLinkAttestOutcome> {
        self.gate_record_stop()?;
        self.raise_link_attestation_impl(_ctx, req).await
    }

    async fn reflect(
        &self,
        ctx: &CallerContext,
        input: &crate::storage::reflect::ReflectInput,
        signing_key: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> Result<crate::storage::reflect::ReflectOutcome, crate::storage::reflect::ReflectError>
    {
        self.reflect_impl(ctx, input, signing_key).await
    }

    async fn get_reflection_origin(
        &self,
        id: &str,
    ) -> StoreResult<Option<crate::store::ReflectionOrigin>> {
        self.get_reflection_origin_impl(id).await
    }

    async fn list_recall_observations(
        &self,
        scope: crate::observations::ObservationScope<'_>,
        recall_id: Option<&str>,
        consumed: Option<bool>,
        since: Option<&str>,
        until: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<crate::observations::Observation>> {
        self.list_recall_observations_impl(scope, recall_id, consumed, since, until, limit)
            .await
    }

    async fn record_recall_observation(
        &self,
        recall_id: &str,
        candidates: &[(String, String, i64, f64)],
        agent_id: Option<&str>,
        namespace: Option<&str>,
    ) -> StoreResult<usize> {
        self.record_recall_observation_impl(recall_id, candidates, agent_id, namespace)
            .await
    }

    async fn mark_recall_consumed(
        &self,
        recall_id: &str,
        cited_memory_ids: &[String],
        consumed_by: &str,
        consuming_agent: Option<&str>,
    ) -> StoreResult<usize> {
        self.mark_recall_consumed_impl(recall_id, cited_memory_ids, consumed_by, consuming_agent)
            .await
    }

    async fn recall_observation_gc(&self, ttl_days: i64) -> StoreResult<usize> {
        self.recall_observation_gc_impl(ttl_days).await
    }

    async fn calibrate_confidence_report(
        &self,
        ctx: &CallerContext,
        days: i64,
        now: chrono::DateTime<chrono::Utc>,
    ) -> StoreResult<crate::confidence::calibrate::CalibrationReport> {
        self.calibrate_confidence_report_impl(ctx, days, now).await
    }

    async fn verify_link(&self, filter: VerifyFilter) -> StoreResult<VerifyLinkReport> {
        self.verify_link_impl(filter).await
    }

    async fn find_paths(
        &self,
        ctx: &CallerContext,
        source_id: &str,
        target_id: &str,
        max_depth: Option<usize>,
        max_results: Option<usize>,
    ) -> StoreResult<Vec<Vec<String>>> {
        self.find_paths_impl(ctx, source_id, target_id, max_depth, max_results)
            .await
    }

    async fn get_latest_persona_memory(
        &self,
        ctx: &CallerContext,
        entity_id: &str,
        namespace: &str,
    ) -> StoreResult<Option<Memory>> {
        self.get_latest_persona_memory_impl(ctx, entity_id, namespace)
            .await
    }

    async fn next_persona_version(
        &self,
        _ctx: &CallerContext,
        entity_id: &str,
        namespace: &str,
    ) -> StoreResult<i32> {
        self.next_persona_version_impl(entity_id, namespace).await
    }

    async fn load_reflections_for_entity(
        &self,
        _ctx: &CallerContext,
        entity_id: &str,
        namespace: Option<&str>,
        limit: usize,
        reader: Option<&str>,
    ) -> StoreResult<Vec<Memory>> {
        self.load_reflections_for_entity_impl(entity_id, namespace, limit, reader)
            .await
    }

    async fn persist_persona_atomic(
        &self,
        _ctx: &CallerContext,
        persona_mem: &Memory,
        source_ids: &[String],
        agent_id: &str,
        signature: Option<&[u8]>,
        attest_level: &str,
        signer: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        self.persist_persona_atomic_impl(
            persona_mem,
            source_ids,
            agent_id,
            signature,
            attest_level,
            signer,
        )
        .await
    }
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreFederation for SqliteStore {
    async fn list_memories_updated_since(
        &self,
        since: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<Memory>> {
        let since = since.map(str::to_string);
        self.with_read(move |conn| {
            let since = since.as_deref();
            let capped = limit.clamp(1, 10_000);
            db::memories_updated_since(conn, since, capped).map_err(box_err)
        })
        .await
    }

    async fn list_memories_updated_since_counted(
        &self,
        since: Option<&str>,
        limit: usize,
    ) -> StoreResult<(Vec<Memory>, usize)> {
        let since = since.map(str::to_string);
        self.with_read(move |conn| {
            let since = since.as_deref();
            let capped = limit.clamp(1, 10_000);
            db::memories_updated_since_counted(conn, since, capped).map_err(box_err)
        })
        .await
    }

    async fn list_memories_after_seq(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> StoreResult<crate::storage::sync_seq::SeqPage> {
        self.list_memories_after_seq_impl(after_seq, limit).await
    }

    async fn apply_remote_memory(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<String> {
        self.apply_remote_memory_impl(ctx, memory).await
    }

    async fn apply_remote_memory_outcome(
        &self,
        _ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<crate::storage::InboundMergeOutcome> {
        self.gate_record_stop()?;
        self.apply_remote_memory_outcome_impl(_ctx, memory).await
    }

    async fn merge_inbound(
        &self,
        _ctx: &CallerContext,
        inbound: &Memory,
        receiver_verified: bool,
    ) -> StoreResult<String> {
        self.gate_record_stop()?;
        let inbound = inbound.clone();
        self.with_write(move |conn| {
            let inbound = &inbound;
            db::merge_inbound(conn, inbound, receiver_verified).map_err(write_funnel_err)
        })
        .await
    }

    async fn merge_inbound_authorized(
        &self,
        _ctx: &CallerContext,
        inbound: &Memory,
        receiver_verified: bool,
        authorize_stored: crate::storage::StoredNamespaceAuthorizer<'_>,
    ) -> StoreResult<crate::storage::InboundMergeOutcome> {
        self.gate_record_stop()?;
        self.merge_inbound_authorized_impl(_ctx, inbound, receiver_verified, authorize_stored)
            .await
    }

    async fn apply_remote_link(
        &self,
        _ctx: &CallerContext,
        link: &MemoryLink,
        attest_level: &str,
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        self.apply_remote_link_impl(_ctx, link, attest_level).await
    }

    async fn namespace_by_id(&self, _ctx: &CallerContext, id: &str) -> StoreResult<Option<String>> {
        self.namespace_by_id_impl(_ctx, id).await
    }

    async fn apply_remote_deletion(&self, _ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.apply_remote_deletion_impl(_ctx, id).await
    }

    async fn apply_remote_deletion_authorized(
        &self,
        _ctx: &CallerContext,
        id: &str,
        authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.apply_remote_deletion_authorized_impl(_ctx, id, authorize_stored)
            .await
    }

    async fn apply_remote_archive_authorized(
        &self,
        _ctx: &CallerContext,
        id: &str,
        authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.apply_remote_archive_authorized_impl(_ctx, id, authorize_stored)
            .await
    }

    async fn apply_remote_restore_authorized(
        &self,
        _ctx: &CallerContext,
        id: &str,
        authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.apply_remote_restore_authorized_impl(_ctx, id, authorize_stored)
            .await
    }

    async fn apply_remote_link_authorized(
        &self,
        _ctx: &CallerContext,
        link: &MemoryLink,
        attest_level: &str,
        authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        self.apply_remote_link_authorized_impl(_ctx, link, attest_level, authorize_stored)
            .await
    }

    async fn apply_remote_pending_action(
        &self,
        _ctx: &CallerContext,
        pa: &crate::models::PendingAction,
    ) -> StoreResult<()> {
        self.gate_record_stop()?;
        self.apply_remote_pending_action_impl(_ctx, pa).await
    }

    async fn apply_remote_checkpoint_resolution(
        &self,
        _ctx: &CallerContext,
        incoming: &crate::models::Checkpoint,
    ) -> StoreResult<crate::checkpoints::InboundResolutionOutcome> {
        self.gate_record_stop()?;
        self.apply_remote_checkpoint_resolution_impl(_ctx, incoming)
            .await
    }

    async fn archived_namespace_by_id(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<String>> {
        self.archived_namespace_by_id_impl(_ctx, id).await
    }

    async fn apply_remote_archive(&self, _ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.apply_remote_archive_impl(_ctx, id).await
    }

    async fn apply_remote_restore(&self, _ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        self.gate_record_stop()?;
        self.apply_remote_restore_impl(_ctx, id).await
    }

    async fn fleet_control_is_applied(
        &self,
        entry_kind: &str,
        entry_id: &str,
    ) -> StoreResult<bool> {
        self.fleet_control_is_applied_impl(entry_kind, entry_id)
            .await
    }

    async fn fleet_control_record_applied(
        &self,
        entry_kind: &str,
        entry_id: &str,
        issued_at: &str,
        root_namespace: Option<&str>,
        envelope_json: &str,
    ) -> StoreResult<bool> {
        self.fleet_control_record_applied_impl(
            entry_kind,
            entry_id,
            issued_at,
            root_namespace,
            envelope_json,
        )
        .await
    }

    async fn fleet_control_record_outbound(
        &self,
        entry_kind: &str,
        entry_id: &str,
        issued_at: &str,
        root_namespace: Option<&str>,
        envelope_json: &str,
        cutoff_rfc3339: &str,
        max_entries: usize,
    ) -> StoreResult<()> {
        self.fleet_control_record_outbound_impl(
            entry_kind,
            entry_id,
            issued_at,
            root_namespace,
            envelope_json,
            cutoff_rfc3339,
            max_entries,
        )
        .await
    }

    async fn fleet_control_recent_outbound(
        &self,
        entry_kind: &str,
        since: Option<&str>,
        cutoff_rfc3339: &str,
        max_entries: usize,
    ) -> StoreResult<Vec<(String, Option<String>)>> {
        self.fleet_control_recent_outbound_impl(entry_kind, since, cutoff_rfc3339, max_entries)
            .await
    }
}

#[async_trait::async_trait]
impl crate::store::MemoryStoreOffload for SqliteStore {
    async fn offload_put(
        &self,
        req: &crate::store::OffloadPutRequest,
    ) -> StoreResult<crate::store::OffloadPutResult> {
        self.gate_record_stop()?;
        self.offload_put_impl(req).await
    }

    async fn offload_deref(
        &self,
        ref_id: &str,
        namespace: &str,
        agent_id: &str,
        verify_keys: &[ed25519_dalek::VerifyingKey],
    ) -> StoreResult<crate::store::OffloadDerefResult> {
        self.gate_read_freeze()?;
        self.offload_deref_impl(ref_id, namespace, agent_id, verify_keys)
            .await
    }

    async fn offload_sweep_expired(
        &self,
        now: i64,
        orphan_max_age_secs: i64,
    ) -> StoreResult<usize> {
        self.gate_record_stop()?;
        self.offload_sweep_expired_impl(now, orphan_max_age_secs)
            .await
    }
}

impl MemoryStore for SqliteStore {}

#[cfg(test)]
mod pull_read_tests {
    use super::super::sqlite_tests::{fresh_store, test_memory};
    use crate::store::CallerContext;
    use crate::store::{MemoryStoreCore, MemoryStoreFederation};

    #[tokio::test]
    async fn list_memories_updated_since_no_filter() {
        let store = fresh_store();
        let ctx = CallerContext::for_agent("alice");
        let mem = test_memory("since-test", "content for since-query test");
        store.store(&ctx, &mem).await.expect("store");
        let all = store
            .list_memories_updated_since(None, 100)
            .await
            .expect("list_since none");
        assert!(
            all.iter().any(|m| m.title == "since-test"),
            "no-since filter must return all memories"
        );
    }
}
