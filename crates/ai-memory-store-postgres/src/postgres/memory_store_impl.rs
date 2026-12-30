// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[async_trait]
impl ai_memory_sal::MemoryStoreCore for PostgresStore {
    async fn native_backup(
        &self,
        data: std::fs::File,
    ) -> StoreResult<ai_memory_sal::native_backup::NativeDumpBody> {
        native_backup::native_backup_pg(&self.pool, data).await
    }

    async fn native_restore(
        &self,
        backup: ai_memory_sal::native_backup::VerifiedPgBackup,
    ) -> StoreResult<ai_memory_sal::native_backup::NativeRestoreReport> {
        native_backup::native_restore_pg(&self.pool, backup).await
    }

    async fn write_durability(
        &self,
    ) -> StoreResult<ai_memory_core::write_receipt::WriteDurability> {
        self.write_durability_inner().await
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::TRANSACTIONS
            | Capabilities::NATIVE_VECTOR
            | Capabilities::FULLTEXT
            | Capabilities::DURABLE
            | Capabilities::STRONG_CONSISTENCY
            | Capabilities::ATOMIC_MULTI_WRITE
    }

    /// PR-C pg-parity (5-agent vote `4d3ea1c5`) — surface the AGE-vs-CTE
    /// posture this pool resolved at connect time (the inherent
    /// [`PostgresStore::kg_backend`] field accessor) through the SAL trait
    /// so `/api/v1/capabilities.kg_backend` reports `age` on an
    /// AGE-enabled postgres daemon and `cte` otherwise, instead of the
    /// pre-PR-C `None` (field omitted).
    fn kg_backend(&self) -> KgBackend {
        self.kg_backend
    }

    async fn schema_version(&self) -> StoreResult<i64> {
        self.schema_version_inner().await
    }

    async fn store(&self, ctx: &CallerContext, memory: &Memory) -> StoreResult<String> {
        self.store_inner(ctx, memory).await
    }

    async fn store_with_embedding(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
        embedding: Option<&[f32]>,
        space: Option<&str>,
    ) -> StoreResult<String> {
        self.store_with_embedding_inner(
            ctx,
            memory,
            embedding,
            space,
            ai_memory_sal::sal_types::InsertConflictArm::Merge,
            None,
        )
        .await
    }

    async fn store_with_embedding_no_overwrite(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
        embedding: Option<&[f32]>,
        space: Option<&str>,
    ) -> StoreResult<String> {
        self.store_with_embedding_no_overwrite_inner(ctx, memory, embedding, space)
            .await
    }

    async fn restore_or_conflict(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<String> {
        self.restore_or_conflict_inner(ctx, memory).await
    }

    async fn get(&self, ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
        self.gate_read_freeze().await?;
        self.get_inner(ctx, id).await
    }

    async fn get_many(
        &self,
        ctx: &CallerContext,
        ids: &[String],
    ) -> StoreResult<std::collections::HashMap<String, Memory>> {
        self.gate_read_freeze().await?;
        self.get_many_pg(ctx, ids).await
    }

    async fn update(&self, ctx: &CallerContext, id: &str, patch: UpdatePatch) -> StoreResult<()> {
        self.update_inner(ctx, id, patch).await
    }

    async fn delete(&self, ctx: &CallerContext, id: &str) -> StoreResult<()> {
        self.delete_inner(ctx, id).await
    }

    async fn list(&self, ctx: &CallerContext, filter: &Filter) -> StoreResult<Vec<Memory>> {
        self.gate_read_freeze().await?;
        self.list_inner(ctx, filter).await
    }

    async fn list_by_namespace_prefix(
        &self,
        ctx: &CallerContext,
        prefix: &str,
        limit: usize,
    ) -> StoreResult<Vec<Memory>> {
        self.gate_read_freeze().await?;
        self.list_by_namespace_prefix_inner(ctx, prefix, limit)
            .await
    }

    async fn search(
        &self,
        ctx: &CallerContext,
        query: &str,
        filter: &Filter,
    ) -> StoreResult<Vec<Memory>> {
        self.gate_read_freeze().await?;
        self.search_inner(ctx, query, filter).await
    }

    async fn verify(&self, ctx: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
        self.gate_read_freeze().await?;
        self.verify_inner(ctx, id).await
    }

    async fn link(&self, ctx: &CallerContext, link: &MemoryLink) -> StoreResult<()> {
        self.gate_record_stop().await?;
        // F6 Gap 3 (v0.7.0) — unsigned link write. The trait method
        // does not surface a keypair so we always land the row with
        // `attest_level = "unsigned"`. Callers that want signing route
        // through [`MemoryStore::link_signed`].
        // #3194 — pass the real ctx; `link_internal` now gates on it.
        self.link_internal(ctx, link, None).await.map(|_| ())
    }

    async fn link_signed(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        keypair: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        self.link_signed_inner(ctx, link, keypair).await
    }

    async fn resolve_link_atomic(
        &self,
        ctx: &CallerContext,
        winner_id: &str,
        loser_id: &str,
        mode: ai_memory_core::models::ResolveMode,
        keypair: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
        short_extend: i64,
        mid_extend: i64,
    ) -> StoreResult<ai_memory_core::models::ResolveOutcome> {
        self.resolve_link_atomic_inner(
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

    async fn restore_link(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        gates: ai_memory_sal::sal_portability::link_restore_pure::LinkRestoreGates,
        tally: &mut ai_memory_sal::sal_portability::link_restore_pure::LinkAdmission,
        warnings: &mut Vec<String>,
    ) -> StoreResult<ai_memory_sal::sal_portability::link_restore_pure::LinkRestoreOutcome> {
        self.restore_link_inner(ctx, link, gates, tally, warnings)
            .await
    }

    async fn list_links(&self, namespace: Option<&str>) -> StoreResult<Vec<MemoryLink>> {
        self.gate_read_freeze().await?;
        self.list_links_inner(namespace).await
    }

    async fn latest_link_attest_levels(
        &self,
        ids: &[&str],
    ) -> StoreResult<std::collections::HashMap<String, String>> {
        self.latest_link_attest_levels_inner(ids).await
    }

    async fn get_links_for_anchor(&self, anchor_id: &str) -> StoreResult<Vec<MemoryLink>> {
        self.gate_read_freeze().await?;
        self.get_links_for_anchor_inner(anchor_id).await
    }

    async fn delete_link(
        &self,
        ctx: &CallerContext,
        source_id: &str,
        target_id: &str,
    ) -> StoreResult<bool> {
        self.delete_link_inner(ctx, source_id, target_id).await
    }

    async fn get_any(&self, id: &str) -> StoreResult<Option<Memory>> {
        self.get_any(id).await
    }

    async fn update_with_expected_version(
        &self,
        ctx: &CallerContext,
        id: &str,
        patch: UpdatePatch,
        expected_version: Option<i64>,
    ) -> StoreResult<i64> {
        self.update_with_expected_version(ctx, id, patch, expected_version)
            .await
    }

    async fn refund_update_growth(&self, owner: &str, namespace: &str, delta_bytes: i64) {
        self.refund_update_growth(owner, namespace, delta_bytes)
            .await;
    }

    async fn forget_returning_ids(
        &self,
        ctx: &CallerContext,
        namespace: Option<&str>,
        pattern: Option<&str>,
        tier: Option<&Tier>,
        archive: bool,
    ) -> StoreResult<Vec<(String, String)>> {
        self.forget_returning_ids(ctx, namespace, pattern, tier, archive)
            .await
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[async_trait]
impl ai_memory_sal::MemoryStoreBatchEmbed for PostgresStore {
    async fn store_batch(
        &self,
        ctx: &CallerContext,
        memories: &[Memory],
    ) -> StoreResult<Vec<String>> {
        self.store_batch_inner(ctx, memories).await
    }

    async fn capture_turn_idempotent(
        &self,
        ctx: &CallerContext,
        write: &CaptureTurnWrite,
    ) -> StoreResult<CaptureTurnResult> {
        self.capture_turn_idempotent_inner(ctx, write).await
    }

    async fn recover_turn_idempotent(
        &self,
        ctx: &CallerContext,
        write: &ai_memory_core::models::RecoverTurnWrite,
    ) -> StoreResult<ai_memory_core::models::RecoverTurnResult> {
        self.recover_turn_idempotent_inner(ctx, write).await
    }

    async fn agent_max_created_at(&self, agent_id: &str) -> StoreResult<Option<String>> {
        self.agent_max_created_at_inner(agent_id).await
    }

    async fn update_embedding(
        &self,
        _ctx: &CallerContext,
        id: &str,
        embedding: Option<&[f32]>,
        space: &str,
    ) -> StoreResult<()> {
        self.update_embedding_inner(_ctx, id, embedding, space)
            .await
    }

    async fn list_unembedded(
        &self,
        ctx: &CallerContext,
        limit: usize,
    ) -> StoreResult<Vec<(String, String, String)>> {
        self.list_unembedded_inner(ctx, limit).await
    }

    async fn prune_curator_reports(
        &self,
        ctx: &CallerContext,
        apply: bool,
    ) -> StoreResult<ai_memory_sal::sal_curator_reports::PruneReport> {
        self.prune_curator_reports_inner(ctx, apply).await
    }

    async fn set_embeddings_batch(
        &self,
        _ctx: &CallerContext,
        entries: &[(String, Vec<f32>)],
        space: &str,
    ) -> StoreResult<usize> {
        self.set_embeddings_batch_inner(_ctx, entries, space).await
    }

    async fn reown(
        &self,
        ctx: &CallerContext,
        namespace: Option<&str>,
        to_id: &str,
        select: ai_memory_sal::sal_types::ReownSelect,
        dry_run: bool,
    ) -> StoreResult<ai_memory_sal::sal_types::ReownReport> {
        self.reown_inner(ctx, namespace, to_id, select, dry_run)
            .await
    }

    async fn corroborate_memory(
        &self,
        _ctx: &CallerContext,
        input: &ai_memory_sal::sal_signals::CorroborateInput,
        policy: ai_memory_sal::sal_signals::ResolvedCorroborationConfig,
    ) -> Result<
        ai_memory_sal::sal_signals::CorroborationOutcome,
        ai_memory_sal::sal_signals::CorroborationError,
    > {
        self.corroborate_memory_pg(input, policy).await
    }

    async fn reclassify_memory_kind(
        &self,
        ctx: &CallerContext,
        id: &str,
        new_kind: ai_memory_core::models::MemoryKind,
    ) -> StoreResult<bool> {
        self.reclassify_memory_kind_inner(ctx, id, new_kind).await
    }

    async fn undo_in_place_edit(
        &self,
        ctx: &CallerContext,
        id: &str,
        dry_run: bool,
    ) -> StoreResult<ai_memory_sal::UndoOutcome> {
        self.undo_in_place_edit_inner(ctx, id, dry_run).await
    }

    async fn get_embedding(&self, _ctx: &CallerContext, id: &str) -> StoreResult<Option<Vec<f32>>> {
        self.get_embedding_inner(_ctx, id).await
    }

    async fn get_embedding_with_space(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<(Vec<f32>, Option<String>)>> {
        self.get_embedding_with_space_inner(_ctx, id).await
    }

    async fn read_document_snapshot(
        &self,
        id: &str,
    ) -> StoreResult<Option<ai_memory_sal::sal_embed::DocumentSnapshot>> {
        self.read_document_snapshot(id).await
    }

    async fn update_embedding_if_document(
        &self,
        id: &str,
        embedding: &[f32],
        space: &str,
        expected: &ai_memory_sal::sal_embed::DocumentSnapshot,
    ) -> StoreResult<u64> {
        self.update_embedding_if_document(id, embedding, space, expected)
            .await
    }
}

#[async_trait]
impl ai_memory_sal::MemoryStoreSafety for PostgresStore {
    /// v1.0.0 R19/A3 (#1948) — route-OUT dequarantine (delegates to the
    /// inherent [`PostgresStore::dequarantine_raw`]).
    async fn dequarantine(&self, id: &str) -> StoreResult<bool> {
        // Wave-2 B8 — sqlite twin gates at the trait method (ERRORS-09).
        self.gate_record_stop().await?;
        self.dequarantine_raw(id).await
    }

    async fn dequarantine_verified(
        &self,
        id: &str,
        verified_inbound: &ai_memory_core::models::Memory,
    ) -> StoreResult<bool> {
        self.dequarantine_verified_inner(id, verified_inbound).await
    }

    async fn operator_dequarantine(&self, ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        self.operator_dequarantine_inner(ctx, id).await
    }

    async fn operator_dequarantine_with_key(
        &self,
        ctx: &CallerContext,
        id: &str,
        operator_key: Option<&ai_memory_sal::sal_quarantine::OperatorDecontaminateKey>,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        self.operator_dequarantine_pg(ctx, id, operator_key).await
    }

    async fn decontaminate_subtree(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        dry_run: bool,
        operator_key: Option<&ai_memory_sal::sal_quarantine::OperatorDecontaminateKey>,
    ) -> StoreResult<ai_memory_sal::sal_quarantine::SubtreeDecontaminateReport> {
        self.decontaminate_subtree_inner(ctx, root_id, max_depth, dry_run, operator_key)
            .await
    }

    async fn list_quarantined(
        &self,
        namespace: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<ai_memory_core::models::QuarantinedMemory>> {
        self.list_quarantined_inner(namespace, limit).await
    }

    async fn list_quarantined_by_state(
        &self,
        namespace: Option<&str>,
        state: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<ai_memory_core::models::QuarantinedMemory>> {
        self.list_quarantined_in_pg(namespace, state, limit).await
    }

    async fn get_content_for_quarantine_release(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<String>> {
        self.get_content_for_quarantine_release_pg(id).await
    }

    async fn swarm_rewind(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        target_kind: &str,
        freeze_routine_ids: &[String],
        dry_run: bool,
    ) -> StoreResult<ai_memory_sal::sal_types::SwarmRewindReport> {
        self.swarm_rewind_inner(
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
    ) -> StoreResult<ai_memory_sal::sal_types::SwarmRewindReport> {
        self.swarm_rewind_with_auto_freeze_inner(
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

    async fn inbound_taint_op(&self, op: InboundTaintOp<'_>) -> StoreResult<Option<String>> {
        if !matches!(op, InboundTaintOp::FindContaminatedAncestor { .. }) {
            self.gate_record_stop().await?;
        }
        self.inbound_taint_op_pg(op).await
    }

    async fn stamp_contaminated_descendants(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<ai_memory_sal::sal_types::ContaminationStampReport> {
        self.stamp_contaminated_descendants_inner(ctx, root_id, max_depth)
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
        options: &ai_memory_sal::sal_types::SwarmRewindOptions,
    ) -> StoreResult<ai_memory_sal::sal_types::SwarmRewindReport> {
        self.swarm_rewind_with_options_inner(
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
        self.execute_pending_action_inner(ctx, pending_id).await
    }

    async fn approve_execute_pending_action(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<ai_memory_sal::sal_types::FederatedApproveOutcome> {
        self.approve_execute_pending_action_inner(ctx, pending_id, approver_agent_id)
            .await
    }
}

#[async_trait]
impl ai_memory_sal::MemoryStoreIdentity for PostgresStore {
    async fn record_stop(
        &self,
        _ctx: &CallerContext,
        engage: bool,
        issued_by: &str,
        scope: &str,
    ) -> StoreResult<bool> {
        self.record_stop_inner(_ctx, engage, issued_by, scope).await
    }

    async fn record_stop_status(
        &self,
        _ctx: &CallerContext,
    ) -> StoreResult<ai_memory_sal::record_stop::RecordStopStatus> {
        self.record_stop_status_inner(_ctx).await
    }

    async fn read_freeze_status(
        &self,
        _ctx: &CallerContext,
    ) -> StoreResult<ai_memory_sal::record_stop::RecordStopStatus> {
        self.refresh_record_stop_if_stale().await;
        Ok(self.record_stop.status())
    }

    fn record_stop_flag(&self) -> Option<ai_memory_sal::record_stop::RecordStopFlag> {
        Some(self.record_stop.clone())
    }

    async fn emit_swarm_guard_trip(
        &self,
        snap: &ai_memory_security::swarm_guard::TripSnapshot,
    ) -> StoreResult<()> {
        self.emit_swarm_guard_trip_pg(snap).await
    }

    async fn force_emit_audit_head_witness(&self) -> StoreResult<()> {
        self.try_force_emit_audit_head_witness().await
    }

    async fn close(&self) {
        self.pool.close().await;
    }

    async fn register_agent(
        &self,
        ctx: &CallerContext,
        agent: &AgentRegistration,
    ) -> StoreResult<()> {
        self.register_agent_inner(ctx, agent).await
    }

    async fn bind_agent_pubkey(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        pubkey_b64: &str,
        // v1.0.0 #3464 — the possession witness. Unforgeable by construction
        // (no public constructor), so this adapter cannot be asked to bind a
        // key whose private half nobody demonstrated holding.
        proof: ai_memory_security::identity::pubkey_bind::PossessionProof,
    ) -> StoreResult<()> {
        self.bind_agent_pubkey_inner(_ctx, agent_id, pubkey_b64, proof)
            .await
    }

    async fn issue_pubkey_bind_challenge(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        pubkey_b64: &str,
        issuer_daemon_id: &str,
    ) -> StoreResult<ai_memory_security::identity::pubkey_bind::BindChallenge> {
        self.issue_pubkey_bind_challenge_inner(_ctx, agent_id, pubkey_b64, issuer_daemon_id)
            .await
    }

    async fn consume_pubkey_bind_challenge(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        nonce_b64: &str,
    ) -> StoreResult<Option<ai_memory_security::identity::pubkey_bind::ConsumedBindChallenge>> {
        self.consume_pubkey_bind_challenge_inner(_ctx, agent_id, nonce_b64)
            .await
    }

    async fn agent_pubkey_versions(
        &self,
        agent_id: &str,
    ) -> StoreResult<Vec<ai_memory_sal::sal_types::AgentPubkeyVersion>> {
        self.agent_pubkey_versions_inner(agent_id).await
    }

    async fn agent_pubkey_for_attestation_at(
        &self,
        agent_id: &str,
        at_rfc3339: &str,
    ) -> StoreResult<ai_memory_sal::sal_types::AttestationPubkeyAt> {
        self.agent_pubkey_for_attestation_at_inner(agent_id, at_rfc3339)
            .await
    }

    async fn agent_pubkey(&self, agent_id: &str) -> StoreResult<Option<String>> {
        self.agent_pubkey_inner(agent_id).await
    }

    async fn admit_attested_write(
        &self,
        fingerprint: &[u8],
        agent_id: &str,
        created_at: &str,
    ) -> StoreResult<bool> {
        self.admit_attested_write_inner(fingerprint, agent_id, created_at)
            .await
    }

    async fn federation_nonce_claim(
        &self,
        key: &ai_memory_security::identity::replay::NonceClaimKey,
    ) -> StoreResult<ai_memory_security::identity::replay::NonceClaim> {
        self.federation_nonce_claim_inner(key).await
    }

    async fn revoke_agent_pubkey(&self, _ctx: &CallerContext, agent_id: &str) -> StoreResult<()> {
        self.revoke_agent_pubkey_inner(_ctx, agent_id).await
    }

    async fn bind_agent_api_key(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        token_sha256: &str,
    ) -> StoreResult<ai_memory_sal::sal_types::BindApiKeyOutcome> {
        self.bind_agent_api_key_inner(_ctx, agent_id, token_sha256)
            .await
    }

    async fn agent_id_for_api_key(&self, token_sha256: &str) -> StoreResult<Option<String>> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT agent_id FROM agent_api_keys WHERE token_sha256 = $1")
                .bind(token_sha256)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err("agent_id_for_api_key", e))?;
        Ok(row.map(|(a,)| a))
    }

    async fn revoke_agent_api_key(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
    ) -> StoreResult<usize> {
        self.revoke_agent_api_key_inner(_ctx, agent_id).await
    }

    async fn revoke_agent_api_key_unless_last(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
    ) -> StoreResult<ai_memory_sal::sal_types::RevokeUnlessLastOutcome> {
        self.revoke_agent_api_key_unless_last_inner(_ctx, agent_id)
            .await
    }

    async fn list_agent_api_keys(&self) -> StoreResult<Vec<(String, String)>> {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT token_sha256, agent_id FROM agent_api_keys")
                .fetch_all(&self.pool)
                .await
                .map_err(|e| to_store_err("list_agent_api_keys", e))?;
        Ok(rows)
    }

    async fn append_lineage_record(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        record: &ai_memory_security::identity::lineage::LineageRecord,
        signature: &[u8],
    ) -> StoreResult<()> {
        self.append_lineage_record_inner(_ctx, agent_id, record, signature)
            .await
    }

    async fn read_lineage(
        &self,
        agent_id: &str,
    ) -> StoreResult<
        Vec<(
            ai_memory_security::identity::lineage::LineageRecord,
            Vec<u8>,
        )>,
    > {
        Self::read_lineage_on(&self.pool, agent_id).await
    }

    async fn lineage_witness_hashes(&self, agent_id: &str) -> StoreResult<Vec<Vec<u8>>> {
        Self::lineage_witness_hashes_on(&self.pool, agent_id).await
    }

    async fn current_authoritative_key(&self, agent_id: &str) -> StoreResult<Option<String>> {
        self.current_authoritative_key_inner(agent_id).await
    }

    async fn list_lineage_records_since(
        &self,
        since: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_security::identity::lineage::WireLineageRecord>> {
        self.list_lineage_records_since_inner(since, limit).await
    }

    async fn apply_inbound_lineage_record(
        &self,
        ctx: &CallerContext,
        record: &ai_memory_security::identity::lineage::WireLineageRecord,
    ) -> StoreResult<ai_memory_security::identity::lineage::InboundLineageOutcome> {
        self.apply_inbound_lineage_record_inner(ctx, record).await
    }

    async fn recover_rebind(
        &self,
        _ctx: &CallerContext,
        _anchor_dir: &std::path::Path,
        _req: &ai_memory_sal::sal_attest::RecoveryRequest<'_>,
        _arm: ai_memory_sal::sal_attest::RecoveryArm<'_>,
    ) -> StoreResult<ai_memory_sal::sal_attest::RecoveryOutcome> {
        self.recover_rebind_inner(_ctx, _anchor_dir, _req, _arm)
            .await
    }
}

#[async_trait]
impl ai_memory_sal::MemoryStoreCoordination for PostgresStore {
    async fn action_create(
        &self,
        _ctx: &CallerContext,
        action: &ai_memory_core::models::Action,
    ) -> StoreResult<String> {
        self.action_create_inner(_ctx, action).await
    }

    async fn action_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::Action>> {
        self.action_get_inner(_ctx, id).await
    }

    async fn action_transition(
        &self,
        _ctx: &CallerContext,
        id: &str,
        to: ai_memory_core::models::ActionState,
        claimed_by: Option<&str>,
        now: i64,
    ) -> StoreResult<ai_memory_core::models::Action> {
        self.action_transition_inner(_ctx, id, to, claimed_by, now)
            .await
    }

    async fn action_transition_cas(
        &self,
        _ctx: &CallerContext,
        id: &str,
        from: ai_memory_core::models::ActionState,
        to: ai_memory_core::models::ActionState,
        claimed_by: Option<&str>,
        now: i64,
    ) -> StoreResult<ai_memory_sal::sal_workflows::CasOutcome> {
        self.action_transition_cas_inner(_ctx, id, from, to, claimed_by, now)
            .await
    }

    async fn action_transition_leased(
        &self,
        ctx: &CallerContext,
        id: &str,
        to: ai_memory_core::models::ActionState,
        claimed_by: Option<&str>,
        now: i64,
    ) -> StoreResult<ai_memory_sal::sal_workflows::LeasedTransitionOutcome> {
        self.action_transition_leased_inner(ctx, id, to, claimed_by, now)
            .await
    }

    async fn action_transition_cas_once(
        &self,
        _ctx: &CallerContext,
        t: &ai_memory_sal::sal_workflows::RemoteTransition<'_>,
    ) -> StoreResult<ai_memory_sal::sal_workflows::RemoteCasOutcome> {
        self.action_transition_cas_once_inner(_ctx, t).await
    }

    async fn action_list(
        &self,
        _ctx: &CallerContext,
        namespace: Option<&str>,
        state: Option<ai_memory_core::models::ActionState>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::Action>> {
        self.action_list_inner(_ctx, namespace, state, limit).await
    }

    async fn action_add_edge(
        &self,
        ctx: &CallerContext,
        from_action: &str,
        to_action: &str,
        edge_type: ai_memory_core::models::EdgeType,
        now: i64,
    ) -> StoreResult<()> {
        self.action_add_edge_inner(ctx, from_action, to_action, edge_type, now)
            .await
    }

    async fn action_edges_for(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
    ) -> StoreResult<Vec<ai_memory_core::models::ActionEdge>> {
        self.action_edges_for_inner(_ctx, action_id).await
    }

    async fn action_frontier(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::Action>> {
        self.action_frontier_inner(_ctx, namespace, limit).await
    }

    async fn action_next(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        agent_id: Option<&str>,
    ) -> StoreResult<Option<ai_memory_core::models::Action>> {
        self.action_next_inner(_ctx, namespace, agent_id).await
    }

    async fn lease_acquire(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
        now: i64,
        expires_at: i64,
    ) -> StoreResult<ai_memory_core::models::Lease> {
        self.lease_acquire_inner(_ctx, action_id, holder, now, expires_at)
            .await
    }

    async fn lease_renew(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
        now: i64,
        expires_at: i64,
    ) -> StoreResult<ai_memory_core::models::Lease> {
        self.lease_renew_inner(_ctx, action_id, holder, now, expires_at)
            .await
    }

    async fn lease_release(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
        holder: &str,
    ) -> StoreResult<bool> {
        self.lease_release_inner(_ctx, action_id, holder).await
    }

    async fn lease_get(
        &self,
        _ctx: &CallerContext,
        action_id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::Lease>> {
        self.lease_get_inner(_ctx, action_id).await
    }

    async fn lease_sweep_expired(&self, now: i64) -> StoreResult<usize> {
        self.lease_sweep_expired_inner(now).await
    }

    async fn lease_sweep_expired_requeued(
        &self,
        now: i64,
    ) -> StoreResult<(
        usize,
        Vec<ai_memory_sal::sal_workflows::RequeuedLeaseAction>,
    )> {
        self.lease_sweep_expired_requeued_inner(now).await
    }

    async fn sweep_pending_action_timeouts(
        &self,
        default_secs: i64,
    ) -> StoreResult<Vec<(String, String)>> {
        self.sweep_pending_action_timeouts_inner(default_secs).await
    }

    async fn signal_send(
        &self,
        _ctx: &CallerContext,
        signal: &ai_memory_core::models::Signal,
        keypair: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        self.signal_send_inner(_ctx, signal, keypair).await
    }

    async fn signal_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::Signal>> {
        self.signal_get_inner(_ctx, id).await
    }

    async fn signal_inbox(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        to_agent: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::Signal>> {
        self.signal_inbox_inner(_ctx, namespace, to_agent, limit)
            .await
    }

    async fn signal_thread(
        &self,
        _ctx: &CallerContext,
        correlation_id: &str,
    ) -> StoreResult<Vec<ai_memory_core::models::Signal>> {
        self.signal_thread_inner(_ctx, correlation_id).await
    }

    async fn signal_ack(&self, _ctx: &CallerContext, id: &str, now: i64) -> StoreResult<bool> {
        self.signal_ack_inner(_ctx, id, now).await
    }

    async fn checkpoint_create(
        &self,
        _ctx: &CallerContext,
        cp: &ai_memory_core::models::Checkpoint,
    ) -> StoreResult<String> {
        self.checkpoint_create_inner(_ctx, cp).await
    }

    async fn checkpoint_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::Checkpoint>> {
        self.checkpoint_get_inner(_ctx, id).await
    }

    async fn checkpoint_list(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        state: Option<ai_memory_core::models::CheckpointState>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::Checkpoint>> {
        self.checkpoint_list_inner(_ctx, namespace, state, limit)
            .await
    }

    async fn checkpoint_resolve(
        &self,
        _ctx: &CallerContext,
        id: &str,
        state: ai_memory_core::models::CheckpointState,
        resolved_by: &str,
        resolution: Option<&str>,
        resolution_note: Option<&str>,
        resolved_at: i64,
        keypair: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> StoreResult<ai_memory_sal::sal_workflows::ResolveOutcome> {
        self.checkpoint_resolve_inner(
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
        condition_type: Option<ai_memory_core::models::ConditionType>,
        state: Option<ai_memory_core::models::CheckpointState>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::Checkpoint>> {
        self.checkpoint_query_inner(_ctx, namespace, condition_type, state, limit)
            .await
    }

    async fn compaction_anchor_create(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        title: &str,
        input: &ai_memory_core::models::compaction_anchor::CompactionSnapshotInput,
        keypair: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> StoreResult<ai_memory_core::models::compaction_anchor::CompactionAnchorCreated> {
        self.compaction_anchor_create_inner(ctx, namespace, title, input, keypair)
            .await
    }

    async fn compaction_anchor_verify(
        &self,
        ctx: &CallerContext,
        anchor_id: &str,
        caller: Option<&str>,
        expected_pubkey: Option<&[u8; 32]>,
        require_offbox_witness: bool,
    ) -> StoreResult<ai_memory_core::models::compaction_anchor::ContinuityVerificationReport> {
        self.compaction_anchor_verify_inner(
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
        self.read_witness_db_snapshot_inner(anchored_seq, audit_pubkey)
            .await
    }

    async fn routine_create(
        &self,
        _ctx: &CallerContext,
        r: &ai_memory_core::models::Routine,
    ) -> StoreResult<String> {
        self.routine_create_inner(_ctx, r).await
    }

    async fn routine_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::Routine>> {
        self.routine_get_inner(_ctx, id).await
    }

    async fn routine_list(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
        state: Option<ai_memory_core::models::RoutineState>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::Routine>> {
        self.routine_list_inner(_ctx, namespace, state, limit).await
    }

    async fn routine_freeze(
        &self,
        _ctx: &CallerContext,
        id: &str,
        frozen_at: i64,
        keypair: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> StoreResult<Option<ai_memory_core::models::Routine>> {
        self.routine_freeze_inner(_ctx, id, frozen_at, keypair)
            .await
    }

    async fn routine_materialize(
        &self,
        ctx: &CallerContext,
        routine_id: &str,
        arguments: &serde_json::Value,
    ) -> StoreResult<Vec<String>> {
        self.gate_record_stop().await?;
        self.materialize_routine(ctx, routine_id, arguments).await
    }

    async fn routine_run_create(
        &self,
        _ctx: &CallerContext,
        run: &ai_memory_core::models::RoutineRun,
    ) -> StoreResult<String> {
        self.routine_run_create_inner(_ctx, run).await
    }

    async fn routine_run_get(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::RoutineRun>> {
        self.routine_run_get_inner(_ctx, id).await
    }

    async fn routine_runs_for(
        &self,
        _ctx: &CallerContext,
        routine_id: &str,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::RoutineRun>> {
        self.routine_runs_for_inner(_ctx, routine_id, limit).await
    }

    async fn routine_run_set_state(
        &self,
        _ctx: &CallerContext,
        run_id: &str,
        state: ai_memory_core::models::RoutineRunState,
        finished_at: Option<i64>,
        created_action_ids: Option<&serde_json::Value>,
        error: Option<&str>,
    ) -> StoreResult<Option<ai_memory_core::models::RoutineRun>> {
        self.routine_run_set_state_inner(
            _ctx,
            run_id,
            state,
            finished_at,
            created_action_ids,
            error,
        )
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
        self.gate_record_stop().await?;
        const DLQ_CAP: i64 = 1_000;
        let payload_val: serde_json::Value = serde_json::from_str(payload_json)
            .unwrap_or_else(|_| serde_json::Value::String(payload_json.to_string()));
        let first_dt = chrono::DateTime::parse_from_rfc3339(first_failed_at)
            .map(|dt| dt.with_timezone(&chrono::Utc))
            .unwrap_or_else(|_| chrono::Utc::now());
        let last_dt = chrono::DateTime::parse_from_rfc3339(last_failed_at)
            .map(|dt| dt.with_timezone(&chrono::Utc))
            .unwrap_or_else(|_| chrono::Utc::now());
        if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("record_subscription_dlq begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let inserted_id: Option<i64> = sqlx::query_scalar(
                "INSERT INTO subscription_dlq \
                    (subscription_id, correlation_id, event_type, payload, \
                     retry_count, last_error, first_failed_at, last_failed_at) \
                 SELECT $1, $2, $3, $4, $5, $6, $7, $8 \
                  WHERE (SELECT COUNT(*) FROM subscription_dlq WHERE subscription_id = $1) < $9 \
                 RETURNING id",
            )
            .bind(subscription_id)
            .bind(correlation_id)
            .bind(event_type)
            .bind(&payload_val)
            .bind(retry_count)
            .bind(last_error)
            .bind(first_dt)
            .bind(last_dt)
            .bind(DLQ_CAP)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| to_store_err("record_subscription_dlq", e))?;
            if let Some(id) = inserted_id
                && let Some(new_row) = row_attest_pg_helpers::read_pg_row_by_int_pk_in_tx(
                    &mut tx,
                    row_attest_pg_helpers::TABLE_SUBSCRIPTION_DLQ,
                    id,
                )
                .await?
            {
                Self::attest_pg_row_upsert_in_tx(
                    &rt,
                    &mut tx,
                    row_attest_pg_helpers::TABLE_SUBSCRIPTION_DLQ,
                    None,
                    &new_row,
                )
                .await?;
            }
            tx.commit()
                .await
                .map_err(|e| to_store_err("record_subscription_dlq commit", e))?;
            return Ok(inserted_id.is_some());
        }
        let inserted = sqlx::query(
            "INSERT INTO subscription_dlq \
                (subscription_id, correlation_id, event_type, payload, \
                 retry_count, last_error, first_failed_at, last_failed_at) \
             SELECT $1, $2, $3, $4, $5, $6, $7, $8 \
              WHERE (SELECT COUNT(*) FROM subscription_dlq WHERE subscription_id = $1) < $9",
        )
        .bind(subscription_id)
        .bind(correlation_id)
        .bind(event_type)
        .bind(&payload_val)
        .bind(retry_count)
        .bind(last_error)
        .bind(first_dt)
        .bind(last_dt)
        .bind(DLQ_CAP)
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err("record_subscription_dlq", e))?
        .rows_affected();
        Ok(inserted > 0)
    }

    async fn list_subscription_dlq_json(
        &self,
        _ctx: &CallerContext,
        subscription_id: Option<&str>,
    ) -> StoreResult<Vec<serde_json::Value>> {
        type DlqPgRow = (
            i64,
            String,
            String,
            String,
            serde_json::Value,
            i32,
            String,
            chrono::DateTime<chrono::Utc>,
            chrono::DateTime<chrono::Utc>,
        );
        let limit = ai_memory_sal::traits::SUBSCRIPTION_DLQ_LIST_LIMIT;
        let rows: Vec<DlqPgRow> = if let Some(sid) = subscription_id {
            sqlx::query_as(
                "SELECT id, subscription_id, correlation_id, event_type, payload, \
                        retry_count, last_error, first_failed_at, last_failed_at \
                 FROM subscription_dlq WHERE subscription_id = $1 \
                 ORDER BY id ASC LIMIT $2",
            )
            .bind(sid)
            .bind(limit)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("list_subscription_dlq (filtered)", e))?
        } else {
            sqlx::query_as(
                "SELECT id, subscription_id, correlation_id, event_type, payload, \
                        retry_count, last_error, first_failed_at, last_failed_at \
                 FROM subscription_dlq ORDER BY id ASC LIMIT $1",
            )
            .bind(limit)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("list_subscription_dlq", e))?
        };
        rows.into_iter()
            .map(|(id, sid, cid, ev, payload, retry, err, first, last)| {
                let entry = ai_memory_sal::traits::SubscriptionDlqJsonRow {
                    id,
                    subscription_id: sid,
                    correlation_id: cid,
                    event_type: ev,
                    payload: payload.to_string(),
                    retry_count: retry,
                    last_error: err,
                    first_failed_at: first.to_rfc3339(),
                    last_failed_at: last.to_rfc3339(),
                };
                serde_json::to_value(entry).map_err(|e| StoreError::BackendUnavailable {
                    backend: "postgres".to_string(),
                    detail: format!("list_subscription_dlq serialize: {e}"),
                    sqlstate: None,
                })
            })
            .collect()
    }
}

#[async_trait]
impl ai_memory_sal::MemoryStoreGovernance for PostgresStore {
    async fn pending_decide(
        &self,
        _ctx: &CallerContext,
        id: &str,
        approve: bool,
        decided_by: &str,
    ) -> StoreResult<bool> {
        self.pending_decide_inner(_ctx, id, approve, decided_by)
            .await
    }

    async fn get_pending(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::PendingAction>> {
        self.get_pending_inner(_ctx, id).await
    }

    async fn queue_pending_action(
        &self,
        _ctx: &CallerContext,
        action: ai_memory_sal::GovernedAction,
        namespace: &str,
        memory_id: Option<&str>,
        requested_by: &str,
        payload: &serde_json::Value,
    ) -> StoreResult<String> {
        self.queue_pending_action_inner(_ctx, action, namespace, memory_id, requested_by, payload)
            .await
    }

    async fn set_namespace_standard(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        standard_id: &str,
        parent: Option<&str>,
    ) -> StoreResult<()> {
        self.set_namespace_standard_inner(ctx, namespace, standard_id, parent)
            .await
    }

    async fn namespace_governing_ancestor(
        &self,
        namespace: &str,
    ) -> StoreResult<ai_memory_security::ns_standard_ancestor::GoverningAncestor> {
        ns_standard_ancestor_4356::governing_ancestor_pool(&self.pool, namespace).await
    }

    async fn clear_namespace_standard(
        &self,
        ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<bool> {
        self.clear_namespace_standard_inner(ctx, namespace).await
    }

    async fn get_namespace_standard(
        &self,
        _ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<Option<(String, Option<String>)>> {
        self.get_namespace_standard_inner(_ctx, namespace).await
    }

    async fn get_namespace_standard_state(
        &self,
        ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<ai_memory_sal::traits::NamespaceStandardState> {
        self.get_namespace_standard_state_inner(ctx, namespace)
            .await
    }

    async fn build_namespace_chain(&self, namespace: &str) -> StoreResult<Vec<String>> {
        self.build_namespace_chain_inner(namespace).await
    }

    async fn resolve_governance_policy(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<ai_memory_core::models::GovernancePolicy>> {
        self.resolve_governance_policy_inner(namespace).await
    }

    async fn resolve_require_approval_above_depth(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<u32>> {
        self.resolve_require_approval_above_depth_inner(namespace)
            .await
    }

    async fn reject_with_approver_type(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<ai_memory_sal::RejectOutcome> {
        self.reject_with_approver_type_inner(ctx, pending_id, approver_agent_id)
            .await
    }

    async fn governance_approve_with_consensus(
        &self,
        ctx: &CallerContext,
        pending_id: &str,
        approver_agent_id: &str,
    ) -> StoreResult<ai_memory_sal::ApproveOutcome> {
        self.governance_approve_with_consensus_inner(ctx, pending_id, approver_agent_id)
            .await
    }

    async fn is_registered_agent(&self, agent_id: &str) -> StoreResult<bool> {
        self.is_registered_agent_inner(agent_id).await
    }

    async fn enforce_governance_action(
        &self,
        action: ai_memory_sal::GovernedAction,
        namespace: &str,
        agent_id: &str,
        memory_id: Option<&str>,
        memory_owner: Option<&str>,
        payload: &serde_json::Value,
        capability: Option<&ai_memory_security::governance::capability::CapabilityToken>,
    ) -> StoreResult<ai_memory_core::models::GovernanceDecision> {
        self.enforce_governance_action_pool(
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

    async fn quota_status(&self, agent_id: &str) -> StoreResult<QuotaStatus> {
        self.quota_status_inner(agent_id).await
    }

    async fn quota_status_ns(&self, agent_id: &str, namespace: &str) -> StoreResult<QuotaStatus> {
        self.quota_status_ns_inner(agent_id, namespace).await
    }

    async fn check_memory_quota(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        additional_count: i64,
        additional_bytes: i64,
    ) -> StoreResult<()> {
        self.check_memory_quota_inner(ctx, namespace, additional_count, additional_bytes)
            .await
    }

    async fn charge_update_growth(
        &self,
        _ctx: &CallerContext,
        owner: &str,
        ns: &str,
        old_bytes: i64,
        new_bytes: i64,
    ) -> StoreResult<i64> {
        self.charge_update_growth_inner(_ctx, owner, ns, old_bytes, new_bytes)
            .await
    }

    async fn quota_status_list(&self) -> StoreResult<Vec<QuotaStatus>> {
        self.quota_status_list_inner().await
    }

    async fn quota_status_list_ns(&self, namespace: &str) -> StoreResult<Vec<QuotaStatus>> {
        self.quota_status_list_ns_inner(namespace).await
    }

    async fn list_pending_actions_filtered(
        &self,
        status: Option<&str>,
        namespace: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<serde_json::Value>> {
        self.list_pending_actions(status, namespace, limit).await
    }

    async fn get_namespace_meta_entry(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<ai_memory_core::models::NamespaceMetaEntry>> {
        self.get_namespace_meta_entry(namespace).await
    }

    async fn set_namespace_standard_federated(
        &self,
        actor_for: &(dyn for<'a> Fn(Option<&'a str>) -> Option<String> + Send + Sync),
        namespace: &str,
        standard_id: &str,
        parent: Option<&str>,
    ) -> StoreResult<()> {
        self.set_namespace_standard_federated(actor_for, namespace, standard_id, parent)
            .await
    }

    async fn list_governance_rules(
        &self,
        kind: Option<&str>,
        enabled_only: bool,
    ) -> StoreResult<Vec<ai_memory_security::governance::rules_store::Rule>> {
        self.list_governance_rules_inner(kind, enabled_only).await
    }

    async fn list_pinned_governance_rules(
        &self,
        namespaces: &[String],
    ) -> StoreResult<Vec<ai_memory_security::governance::rules_store::Rule>> {
        self.list_pinned_governance_rules_inner(namespaces).await
    }

    async fn check_agent_action(
        &self,
        agent_id: &str,
        action: &ai_memory_security::governance::agent_action::AgentAction,
    ) -> StoreResult<ai_memory_security::governance::agent_action::Decision> {
        self.check_agent_action_inner(agent_id, action).await
    }

    async fn list_subscription_dlq(
        &self,
        sub_id: Option<&str>,
        limit: usize,
        caller: &str,
        is_admin: bool,
    ) -> StoreResult<Vec<ai_memory_sal::SalSubscriptionDlqEntry>> {
        self.list_subscription_dlq_inner(sub_id, limit, caller, is_admin)
            .await
    }

    async fn list_subscription_events_for_replay(
        &self,
        sub_id: &str,
        since_rfc3339: &str,
        limit: usize,
        caller: &str,
    ) -> StoreResult<ai_memory_sal::SalSubscriptionReplayResult> {
        self.list_subscription_events_for_replay_inner(sub_id, since_rfc3339, limit, caller)
            .await
    }

    async fn prune_confidence_shadow(&self, retention_days: i64) -> StoreResult<usize> {
        self.prune_confidence_shadow_inner(retention_days).await
    }

    async fn reset_daily_agent_quotas(&self) -> StoreResult<usize> {
        self.reset_daily_agent_quotas_inner().await
    }

    async fn sweep_transcript_lifecycle(
        &self,
        cfg: &ai_memory_security::config::TranscriptsConfig,
    ) -> StoreResult<ai_memory_sal::SalTranscriptSweepReport> {
        self.sweep_transcript_lifecycle_inner(cfg).await
    }
}

#[async_trait]
impl ai_memory_sal::MemoryStoreArchivePortability for PostgresStore {
    async fn run_gc(&self, archive: bool) -> StoreResult<usize> {
        self.run_gc_inner(archive).await
    }

    async fn size_gc(
        &self,
        namespace: &str,
        max_corpus_bytes: i64,
        archive: bool,
    ) -> StoreResult<usize> {
        self.size_gc_inner(namespace, max_corpus_bytes, archive)
            .await
    }

    async fn archive_restore(&self, ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        // The body lives in `postgres/federation_by_id_4447.rs` (#4447).
        self.archive_restore_inner(ctx, id, None, false).await
    }

    async fn archive_purge(
        &self,
        ctx: &CallerContext,
        older_than: ai_memory_core::validate::RetentionDays,
    ) -> StoreResult<usize> {
        self.archive_purge_inner(ctx, older_than).await
    }

    async fn archive_purge_all(&self, ctx: &CallerContext) -> StoreResult<usize> {
        self.archive_purge_bounded(ctx, ai_memory_core::validate::ArchivePurgeBound::AllRows)
            .await
    }

    /// # Errors
    ///
    /// * `StoreError::PermissionDenied` — when `ctx` does not own one of the
    ///   `ids` (#3193; same gate as [`MemoryStoreCore::update`] /
    ///   [`MemoryStoreCore::delete`]). The refusal aborts the batch transaction,
    ///   so NOTHING is archived — every row stays live (fail-closed with no
    ///   data loss).
    /// * `StoreError::BackendUnavailable` — on SQL failure.
    async fn archive_by_ids(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        reason: Option<&str>,
    ) -> StoreResult<usize> {
        // The body lives in `postgres/federation_by_id_4447.rs` (#4447).
        self.archive_by_ids_inner(ctx, ids, reason, None).await
    }

    async fn export_memories(&self) -> StoreResult<Vec<Memory>> {
        self.export_memories_inner().await
    }

    async fn export_links(&self) -> StoreResult<Vec<MemoryLink>> {
        self.export_links_inner().await
    }

    async fn read_atom_columns(
        &self,
        ctx: &CallerContext,
        ids: &[String],
    ) -> StoreResult<Vec<ai_memory_sal::sal_portability_dto::AtomColumnsDto>> {
        ai_memory_sal::require_atom_columns_admin(ctx, ai_memory_sal::OP_READ_ATOM_COLUMNS)?;
        crate::postgres_atom_columns::read(&self.pool, ids).await
    }

    async fn apply_atom_columns(
        &self,
        ctx: &CallerContext,
        entries: &[ai_memory_sal::sal_portability_dto::AtomColumnsDto],
    ) -> StoreResult<ai_memory_sal::sal_portability_dto::AtomColumnsApplied> {
        ai_memory_sal::require_atom_columns_admin(ctx, "apply_atom_columns")?;
        let ra_rt = self.row_attest_runtime();
        crate::postgres_atom_columns::apply(&self.pool, entries, ra_rt.as_ref()).await
    }

    async fn import_rows(
        &self,
        ctx: &CallerContext,
        req: ai_memory_sal::AdminImportRequest,
    ) -> StoreResult<ai_memory_sal::AdminImportOutcome> {
        self.import_rows_pg(ctx, req).await
    }

    async fn import_lineage(
        &self,
        ctx: &CallerContext,
        req: ai_memory_sal::LineageImportRequest,
    ) -> StoreResult<ai_memory_sal::LineageImportOutcome> {
        self.import_lineage_pg(ctx, req).await
    }

    async fn export_memories_page(
        &self,
        cursor: Option<&ai_memory_security::export_paging::ExportCursor>,
        limit: usize,
        as_of: DateTime<Utc>,
        namespace: Option<&str>,
    ) -> StoreResult<ai_memory_security::export_paging::ExportMemoriesPage> {
        self.export_memories_page_inner(cursor, limit, as_of, namespace)
            .await
    }

    async fn export_links_page(
        &self,
        scope: &ai_memory_security::export_paging::ExportPageScope,
        survivors: &std::collections::HashSet<String>,
    ) -> StoreResult<ai_memory_security::export_paging::ExportLinksPage> {
        self.export_links_page_inner(scope, survivors).await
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
        self.notify_outcome(
            ctx,
            target_agent,
            title,
            payload,
            priority,
            tier,
            why_trace,
            None,
        )
        .await
        .map(|o| o.id)
    }

    async fn a2a_task_insert(&self, task: &ai_memory_sal::sal_a2a::A2aTaskRow) -> StoreResult<()> {
        // B7' parity: the sqlite twin gates; the submodule owning the INSERT
        // gates too (B7), and so does this arm.
        self.gate_record_stop().await?;
        self.a2a_task_insert_pg(task).await
    }

    async fn a2a_task_get(
        &self,
        agent_id: &str,
        id: &str,
    ) -> StoreResult<Option<ai_memory_sal::sal_a2a::A2aTaskRow>> {
        self.a2a_task_get_pg(agent_id, id).await
    }

    async fn a2a_task_list(
        &self,
        agent_id: &str,
        filter: &ai_memory_sal::sal_a2a::A2aTaskFilter,
    ) -> StoreResult<ai_memory_sal::sal_a2a::A2aTaskPage> {
        self.a2a_task_list_pg(agent_id, filter).await
    }

    async fn a2a_task_transition(
        &self,
        agent_id: &str,
        id: &str,
        from_states: &[&str],
        to_state: &str,
        update: &ai_memory_sal::sal_a2a::A2aTaskUpdate,
    ) -> StoreResult<bool> {
        self.a2a_task_transition_inner(agent_id, id, from_states, to_state, update)
            .await
    }

    async fn a2a_task_export(&self) -> StoreResult<Vec<ai_memory_sal::sal_a2a::A2aTaskRow>> {
        self.a2a_task_export_pg().await
    }

    async fn a2a_delivery_append(
        &self,
        event: &ai_memory_sal::sal_a2a::NewA2aDeliveryEvent,
    ) -> StoreResult<ai_memory_sal::sal_a2a::A2aDeliveryEvent> {
        self.gate_record_stop().await?;
        self.a2a_delivery_append_pg(event).await
    }

    async fn a2a_delivery_query_since(
        &self,
        recipient_agent_id: &str,
        since_seq: i64,
        namespace: Option<&str>,
        limit: usize,
    ) -> StoreResult<ai_memory_sal::sal_a2a::A2aDeliveryPage> {
        self.a2a_delivery_query_since_pg(recipient_agent_id, since_seq, namespace, limit)
            .await
    }

    async fn a2a_delivery_min_retained_seq(&self) -> StoreResult<i64> {
        self.a2a_delivery_min_retained_seq_pg().await
    }

    async fn a2a_delivery_prune_before(&self, cutoff_seq: i64) -> StoreResult<usize> {
        self.gate_record_stop().await?;
        self.a2a_delivery_prune_before_pg(cutoff_seq).await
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
        self.notify_stamped_inner(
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
    ) -> StoreResult<ai_memory_sal::NotifyOutcome> {
        self.notify_outcome_inner(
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
        self.list_archived_inner(namespace, limit, offset).await
    }

    async fn export_archived_page(
        &self,
        namespace: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> StoreResult<Vec<ai_memory_sal::sal_portability::dto_pure::ArchivedMemoryRow>> {
        archive_migrate_9946::export_archived_page_pg(self, namespace, limit, offset).await
    }

    async fn import_archived(
        &self,
        rows: &[ai_memory_sal::sal_portability::dto_pure::ArchivedMemoryRow],
    ) -> StoreResult<ArchiveImportOutcome> {
        self.gate_record_stop().await?;
        archive_migrate_9946::import_archived_pg(self, rows).await
    }

    async fn export_archived_links_page(
        &self,
        namespace: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> StoreResult<Vec<ai_memory_sal::ArchivedMemoryLinkRow>> {
        archive_migrate_9946::export_archived_links_page_pg(self, namespace, limit, offset).await
    }

    async fn import_archived_links(
        &self,
        rows: &[ai_memory_sal::ArchivedMemoryLinkRow],
    ) -> StoreResult<ArchiveImportOutcome> {
        self.gate_record_stop().await?;
        archive_migrate_9946::import_archived_links_pg(self, rows).await
    }

    async fn archive_stats(&self) -> StoreResult<serde_json::Value> {
        self.archive_stats_pg().await
    }
}

#[async_trait]
impl ai_memory_sal::MemoryStoreIntrospectionKg for PostgresStore {
    async fn lineage_ancestors(
        &self,
        id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::LineageNode>> {
        // v0.9.0 G13-mem (#1859) — route through the AGE/CTE dispatcher
        // (Deferred-mode AGE routes to the CTE per COND 5).
        self.lineage_traverse(id, max_depth, true).await
    }

    async fn lineage_descendants(
        &self,
        id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::LineageNode>> {
        self.lineage_traverse(id, max_depth, false).await
    }

    async fn list_namespaces(&self) -> StoreResult<Vec<ai_memory_core::models::NamespaceCount>> {
        self.list_namespaces_inner().await
    }

    async fn get_taxonomy(
        &self,
        namespace_prefix: Option<&str>,
        max_depth: usize,
        limit: usize,
    ) -> StoreResult<ai_memory_core::models::Taxonomy> {
        self.get_taxonomy_inner(namespace_prefix, max_depth, limit)
            .await
    }

    async fn list_agents(&self) -> StoreResult<Vec<AgentRegistration>> {
        self.list_agents_inner().await
    }

    async fn list_pending_actions(
        &self,
        status: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_core::models::PendingAction>> {
        self.list_pending_actions_inner(status, limit).await
    }

    async fn entity_get_by_alias(
        &self,
        alias: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Option<ai_memory_core::models::EntityRecord>> {
        self.entity_get_by_alias_inner(alias, namespace).await
    }

    async fn health_check(&self) -> StoreResult<bool> {
        self.health_check_inner().await
    }

    async fn stats(&self) -> StoreResult<ai_memory_core::models::Stats> {
        self.stats_inner().await
    }

    async fn find_by_title_namespace(
        &self,
        title: &str,
        namespace: &str,
        viewer: Option<&str>,
    ) -> StoreResult<Option<String>> {
        self.find_by_title_namespace_inner(title, namespace, viewer)
            .await
    }

    async fn next_versioned_title(&self, base_title: &str, namespace: &str) -> StoreResult<String> {
        self.next_versioned_title_inner(base_title, namespace).await
    }

    async fn find_contradictions(&self, title: &str, namespace: &str) -> StoreResult<Vec<Memory>> {
        self.find_contradictions_perf(title, namespace).await
    }

    async fn invalidate_link(
        &self,
        source_id: &str,
        target_id: &str,
        relation: &str,
        valid_until: Option<&str>,
        actor: Option<&str>,
    ) -> StoreResult<KgInvalidateRow> {
        self.invalidate_link_inner(source_id, target_id, relation, valid_until, actor)
            .await
    }

    async fn check_duplicate_with_text(
        &self,
        query_embedding: &[f32],
        query_text: &str,
        namespace: Option<&str>,
        threshold: f32,
    ) -> StoreResult<ai_memory_core::models::DuplicateCheck> {
        self.check_duplicate_with_text_inner(query_embedding, query_text, namespace, threshold)
            .await
    }

    async fn kg_query(
        &self,
        source_id: &str,
        max_depth: usize,
        include_invalidated: bool,
    ) -> StoreResult<Vec<ai_memory_sal::KgQueryRow>> {
        self.kg_query_inner(source_id, max_depth, include_invalidated)
            .await
    }

    async fn kg_timeline(
        &self,
        source_id: &str,
        since: Option<&str>,
        until: Option<&str>,
        limit: Option<usize>,
    ) -> StoreResult<Vec<ai_memory_sal::KgTimelineRow>> {
        self.kg_timeline_inner(source_id, since, until, limit).await
    }

    async fn entity_register(
        &self,
        ctx: &CallerContext,
        canonical_name: &str,
        namespace: &str,
        aliases: &[String],
        extra_metadata: &serde_json::Value,
        agent_id: Option<&str>,
    ) -> StoreResult<ai_memory_core::models::EntityRegistration> {
        self.entity_register_inner(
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
        self.taxonomy_namespaces(prefix).await
    }

    async fn conserve_contradiction(
        &self,
        loser_id: &str,
        winner_id: &str,
        confidence: Option<f64>,
    ) -> StoreResult<bool> {
        self.conserve_contradiction_pg(loser_id, winner_id, confidence)
            .await
    }

    async fn cost_execute_query(
        &self,
        query: &ai_memory_security::cost::CostQuery,
    ) -> StoreResult<ai_memory_security::cost::CostReport> {
        ai_memory_security::cost::postgres::execute_query_pg(&self.pool, query)
            .await
            .map_err(|e| to_store_err("cost_execute_query", e))
    }

    async fn cost_lineage_rollup(
        &self,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<ai_memory_security::cost::CostRollup> {
        ai_memory_security::cost::postgres::lineage_rollup_pg(&self.pool, root_id, max_depth)
            .await
            .map_err(|e| to_store_err("cost_lineage_rollup", e))
    }

    async fn cost_lineage_descendant_ids(
        &self,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<String>> {
        ai_memory_security::cost::postgres::lineage_descendant_ids_pg(
            &self.pool, root_id, max_depth,
        )
        .await
        .map_err(|e| to_store_err("cost_lineage_descendant_ids", e))
    }

    async fn cost_lineage_nodes_rollup(
        &self,
        root_id: &str,
        node_ids: &[&str],
    ) -> StoreResult<ai_memory_security::cost::CostRollup> {
        ai_memory_security::cost::postgres::lineage_nodes_rollup_pg(&self.pool, root_id, node_ids)
            .await
            .map_err(|e| to_store_err("cost_lineage_nodes_rollup", e))
    }

    async fn refresh_cost_metrics(
        &self,
        metrics: &ai_memory_security::metrics::Metrics,
        now_unix: i64,
    ) -> StoreResult<()> {
        let _ = ai_memory_security::cost::postgres::refresh_metrics_pg_into(
            metrics, &self.pool, now_unix,
        )
        .await;
        Ok(())
    }

    async fn batch_recall_correction_annotations(
        &self,
        ctx: &CallerContext,
        ids: &[&str],
        namespace: Option<&str>,
        as_agent: Option<&str>,
    ) -> StoreResult<std::collections::HashMap<String, ai_memory_core::models::RecallAnnotations>>
    {
        self.gate_read_freeze().await?;
        self.batch_recall_correction_annotations_pg(ctx, ids, namespace, as_agent)
            .await
    }

    async fn close_superseded_memory(
        &self,
        ctx: &CallerContext,
        target_id: &str,
        closed_at: &str,
    ) -> StoreResult<bool> {
        self.close_superseded_memory_pg(ctx, target_id, closed_at)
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
        self.gate_read_freeze().await?;
        self.recall_retracted_or_superseded_pg(ctx, context, namespace, limit, as_agent)
            .await
    }
}

#[async_trait]
impl ai_memory_sal::MemoryStoreCognition for PostgresStore {
    async fn recall_hybrid(
        &self,
        ctx: &CallerContext,
        query: &str,
        query_embedding: Option<&[f32]>,
        filter: &Filter,
    ) -> StoreResult<Vec<(Memory, f64)>> {
        self.gate_read_freeze().await?;
        self.recall_hybrid_inner(ctx, query, query_embedding, filter)
            .await
    }

    async fn touch_after_recall(&self, ids: &[String]) -> StoreResult<()> {
        self.touch_after_recall_inner(ids).await
    }

    async fn forget(
        &self,
        ctx: &CallerContext,
        namespace: Option<&str>,
        pattern: Option<&str>,
        tier: Option<&Tier>,
        archive: bool,
    ) -> StoreResult<usize> {
        self.forget_inner(ctx, namespace, pattern, tier, archive)
            .await
    }

    async fn forget_distinct_namespaces(
        &self,
        pattern: Option<&str>,
        tier: Option<&Tier>,
    ) -> StoreResult<Vec<String>> {
        self.forget_distinct_namespaces_inner(pattern, tier).await
    }

    async fn list_dependents_of_invalidated(
        &self,
        memory_id: &str,
    ) -> StoreResult<Vec<ai_memory_sal::InvalidationDependent>> {
        self.list_dependents_of_invalidated_inner(memory_id).await
    }

    async fn list_outbound_reflects_on(
        &self,
        memory_id: &str,
    ) -> StoreResult<Vec<ai_memory_sal::OutboundReflectsOn>> {
        self.list_outbound_reflects_on_inner(memory_id).await
    }

    async fn load_reflection_for_export(
        &self,
        ctx: &CallerContext,
        memory_id: &str,
    ) -> StoreResult<ai_memory_sal::ReflectionExportBundle> {
        self.load_reflection_for_export_inner(ctx, memory_id).await
    }

    async fn replay_transcript_union(
        &self,
        memory_id: &str,
        depth: Option<u32>,
    ) -> StoreResult<Vec<ReplayTranscriptEntry>> {
        crate::postgres_parity::replay_transcript_union(&self.pool, memory_id, depth).await
    }

    async fn fetch_transcript_content(&self, transcript_id: &str) -> StoreResult<Option<String>> {
        crate::postgres_parity::fetch_transcript_content(&self.pool, transcript_id).await
    }

    async fn store_transcript(
        &self,
        namespace: &str,
        content: &str,
    ) -> StoreResult<ai_memory_sal::sal_transcript::Transcript> {
        let ra_rt = self.row_attest_runtime();
        crate::postgres_parity::store_transcript(&self.pool, namespace, content, ra_rt.as_ref())
            .await
    }

    async fn link_memory_transcript(
        &self,
        memory_id: &str,
        transcript_id: &str,
        span_start: Option<i64>,
        span_end: Option<i64>,
    ) -> StoreResult<()> {
        self.link_memory_transcript_inner(memory_id, transcript_id, span_start, span_end)
            .await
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
        self.consolidate_inner(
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
        self.consolidate_with_expected_versions_inner(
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
        self.set_row_metadata_inner(_ctx, id, metadata_json).await
    }

    async fn raise_link_attestation(
        &self,
        _ctx: &CallerContext,
        req: &ai_memory_sal::sal_attest::RaiseLinkAttestRequest,
    ) -> StoreResult<ai_memory_sal::sal_attest::RaiseLinkAttestOutcome> {
        self.raise_link_attestation_with_fault(
            req,
            ai_memory_sal::sal_attest::RaiseLinkTestFault::None,
        )
        .await
    }

    async fn reflect(
        &self,
        ctx: &CallerContext,
        input: &ai_memory_sal::sal_reflect::ReflectInput,
        signing_key: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> Result<ai_memory_sal::sal_reflect::ReflectOutcome, ai_memory_sal::sal_reflect::ReflectError>
    {
        self.reflect_inner(ctx, input, signing_key).await
    }

    async fn get_reflection_origin(
        &self,
        id: &str,
    ) -> StoreResult<Option<ai_memory_sal::ReflectionOrigin>> {
        self.get_reflection_origin_inner(id).await
    }

    async fn list_recall_observations(
        &self,
        scope: ai_memory_sal::sal_signals::ObservationScope<'_>,
        recall_id: Option<&str>,
        consumed: Option<bool>,
        since: Option<&str>,
        until: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_sal::sal_signals::Observation>> {
        self.list_recall_observations_inner(scope, recall_id, consumed, since, until, limit)
            .await
    }

    async fn record_recall_observation(
        &self,
        recall_id: &str,
        candidates: &[(String, String, i64, f64)],
        agent_id: Option<&str>,
        namespace: Option<&str>,
    ) -> StoreResult<usize> {
        self.record_recall_observation_inner(recall_id, candidates, agent_id, namespace)
            .await
    }

    async fn mark_recall_consumed(
        &self,
        recall_id: &str,
        cited_memory_ids: &[String],
        consumed_by: &str,
        consuming_agent: Option<&str>,
    ) -> StoreResult<usize> {
        self.mark_recall_consumed_inner(recall_id, cited_memory_ids, consumed_by, consuming_agent)
            .await
    }

    async fn recall_observation_gc(&self, ttl_days: i64) -> StoreResult<usize> {
        // #1705 (inherent same-name collision) / #1869 — both twins
        // route through the folded-guarded prune + unfolded-row safety
        // valve.
        let cutoff = chrono::Utc::now() - chrono::Duration::days(ttl_days.max(1));
        self.recall_observation_prune_guarded(cutoff, Self::RECALL_OBSERVATION_PRUNE_CHUNK_LIMIT)
            .await
    }

    async fn fold_recall_accesses(&self) -> StoreResult<usize> {
        self.fold_recall_accesses_inner().await
    }

    async fn calibrate_confidence_report(
        &self,
        ctx: &CallerContext,
        days: i64,
        now: chrono::DateTime<chrono::Utc>,
    ) -> StoreResult<ai_memory_sal::sal_signals::CalibrationReport> {
        self.calibrate_confidence_report_inner(ctx, days, now).await
    }

    async fn verify_link(&self, filter: VerifyFilter) -> StoreResult<VerifyLinkReport> {
        self.verify_link_inner(filter).await
    }

    async fn find_paths(
        &self,
        ctx: &CallerContext,
        source_id: &str,
        target_id: &str,
        max_depth: Option<usize>,
        max_results: Option<usize>,
    ) -> StoreResult<Vec<Vec<String>>> {
        self.find_paths_inner(ctx, source_id, target_id, max_depth, max_results)
            .await
    }

    async fn get_latest_persona_memory(
        &self,
        ctx: &CallerContext,
        entity_id: &str,
        namespace: &str,
    ) -> StoreResult<Option<Memory>> {
        self.get_latest_persona_memory_inner(ctx, entity_id, namespace)
            .await
    }

    async fn next_persona_version(
        &self,
        _ctx: &CallerContext,
        entity_id: &str,
        namespace: &str,
    ) -> StoreResult<i32> {
        self.next_persona_version_inner(entity_id, namespace).await
    }

    async fn load_reflections_for_entity(
        &self,
        _ctx: &CallerContext,
        entity_id: &str,
        namespace: Option<&str>,
        limit: usize,
        reader: Option<&str>,
    ) -> StoreResult<Vec<Memory>> {
        self.load_reflections_for_entity_inner(entity_id, namespace, limit, reader)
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
        signer: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> StoreResult<String> {
        self.persist_persona_atomic_inner(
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

#[async_trait]
impl ai_memory_sal::MemoryStoreFederation for PostgresStore {
    async fn list_memories_updated_since(
        &self,
        since: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<Memory>> {
        self.list_memories_updated_since_inner(since, limit).await
    }

    async fn list_memories_updated_since_counted(
        &self,
        since: Option<&str>,
        limit: usize,
    ) -> StoreResult<(Vec<Memory>, usize)> {
        self.list_memories_updated_since_counted_inner(since, limit)
            .await
    }

    async fn list_memories_after_seq(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> StoreResult<ai_memory_sal::sal_sync_seq::SeqPage> {
        self.list_memories_after_seq_inner(after_seq, limit).await
    }

    async fn apply_remote_memory(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<String> {
        self.apply_remote_memory_outcome(ctx, memory)
            .await
            .map(ai_memory_sal::sal_types::InboundMergeOutcome::into_id)
    }

    async fn apply_remote_memory_outcome(
        &self,
        _ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<ai_memory_sal::sal_types::InboundMergeOutcome> {
        self.apply_remote_memory_outcome_inner(_ctx, memory).await
    }

    async fn merge_inbound(
        &self,
        ctx: &CallerContext,
        inbound: &Memory,
        receiver_verified: bool,
    ) -> StoreResult<String> {
        self.merge_inbound_inner(ctx, inbound, receiver_verified)
            .await
    }

    async fn merge_inbound_authorized(
        &self,
        ctx: &CallerContext,
        inbound: &Memory,
        receiver_verified: bool,
        authorize_stored: ai_memory_sal::sal_types::StoredNamespaceAuthorizer<'_>,
    ) -> StoreResult<ai_memory_sal::sal_types::InboundMergeOutcome> {
        self.merge_inbound_authorized_inner(ctx, inbound, receiver_verified, authorize_stored)
            .await
    }

    async fn apply_remote_link(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        attest_level: &str,
    ) -> StoreResult<()> {
        // The body lives in `postgres/federation_by_id_4447.rs` (#4447).
        self.apply_remote_link_inner(ctx, link, attest_level, None)
            .await
    }

    async fn apply_remote_link_authorized(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        attest_level: &str,
        authorize_stored: ai_memory_sal::sal_types::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<()> {
        self.apply_remote_link_authorized_inner(ctx, link, attest_level, authorize_stored)
            .await
    }

    async fn namespace_by_id(&self, _ctx: &CallerContext, id: &str) -> StoreResult<Option<String>> {
        self.namespace_by_id_inner(_ctx, id).await
    }

    async fn apply_remote_pending_action(
        &self,
        _ctx: &CallerContext,
        pa: &ai_memory_core::models::PendingAction,
    ) -> StoreResult<()> {
        self.apply_remote_pending_action_inner(_ctx, pa).await
    }

    async fn apply_remote_checkpoint_resolution(
        &self,
        ctx: &CallerContext,
        incoming: &ai_memory_core::models::Checkpoint,
    ) -> StoreResult<ai_memory_sal::sal_workflows::InboundResolutionOutcome> {
        self.apply_remote_checkpoint_resolution_inner(ctx, incoming)
            .await
    }

    /// #3075 — delegated to `postgres/federation_3075.rs` (this file is at its
    /// qual_10 budget). Fail-closed scalar probe; see the trait doc.
    async fn archived_namespace_by_id(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<String>> {
        self.archived_namespace_by_id_pg(id).await
    }

    /// #3075 — federated `archives[]` apply. Owner-BLIND by trait contract; the
    /// peer-scope gate is the authorization on this lane.
    async fn apply_remote_archive(&self, ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        // #3175 parity double-gate — see `apply_remote_pending_action` above.
        self.gate_record_stop().await?;
        self.apply_remote_archive_pg(ctx, id).await
    }

    /// #3075 — federated `restores[]` apply, with the #1848/G30 forget-tombstone
    /// gate the OPERATOR un-forget path (`archive_restore`) deliberately omits.
    async fn apply_remote_restore(&self, ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        // #3175 parity double-gate — see `apply_remote_pending_action` above.
        self.gate_record_stop().await?;
        self.apply_remote_restore_pg(ctx, id).await
    }

    async fn apply_remote_deletion(&self, _ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        // The body lives in `postgres/federation_by_id_4447.rs` (#4447).
        self.apply_remote_deletion_inner(id, None).await
    }

    async fn apply_remote_deletion_authorized(
        &self,
        _ctx: &CallerContext,
        id: &str,
        authorize_stored: ai_memory_sal::sal_types::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        self.apply_remote_deletion_authorized_inner(_ctx, id, authorize_stored)
            .await
    }

    async fn apply_remote_archive_authorized(
        &self,
        ctx: &CallerContext,
        id: &str,
        authorize_stored: ai_memory_sal::sal_types::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        self.apply_remote_archive_authorized_inner(ctx, id, authorize_stored)
            .await
    }

    async fn apply_remote_restore_authorized(
        &self,
        ctx: &CallerContext,
        id: &str,
        authorize_stored: ai_memory_sal::sal_types::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        self.apply_remote_restore_authorized_inner(ctx, id, authorize_stored)
            .await
    }

    /// #4370 — a primary-key race loser is `AlreadyPresent`; see
    /// `postgres/signal_apply_4370.rs`.
    async fn apply_remote_signal(
        &self,
        ctx: &CallerContext,
        signal: &ai_memory_core::models::Signal,
    ) -> StoreResult<ai_memory_sal::RemoteSignalApply> {
        self.apply_remote_signal_pg(ctx, signal).await
    }

    async fn fleet_control_acquire_lock(
        &self,
        entry_kind: &str,
        entry_id: &str,
    ) -> StoreResult<Option<Box<dyn ai_memory_sal::FleetControlLock>>> {
        self.fleet_control_acquire_lock_inner(entry_kind, entry_id)
            .await
    }

    async fn fleet_control_is_applied(
        &self,
        entry_kind: &str,
        entry_id: &str,
    ) -> StoreResult<bool> {
        self.fleet_control_is_applied_inner(entry_kind, entry_id)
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
        self.fleet_control_record_applied_inner(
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
        self.fleet_control_record_outbound_inner(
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
        self.fleet_control_recent_outbound_inner(entry_kind, since, cutoff_rfc3339, max_entries)
            .await
    }
}

#[async_trait]
impl ai_memory_sal::MemoryStoreOffload for PostgresStore {
    async fn offload_put(
        &self,
        req: &ai_memory_sal::OffloadPutRequest,
    ) -> StoreResult<ai_memory_sal::OffloadPutResult> {
        self.offload_put_inner(req).await
    }

    async fn offload_deref(
        &self,
        ref_id: &str,
        namespace: &str,
        agent_id: &str,
        verify_keys: &[ed25519_dalek::VerifyingKey],
    ) -> StoreResult<ai_memory_sal::OffloadDerefResult> {
        self.offload_deref_inner(ref_id, namespace, agent_id, verify_keys)
            .await
    }

    async fn offload_sweep_expired(
        &self,
        now: i64,
        orphan_max_age_secs: i64,
    ) -> StoreResult<usize> {
        self.offload_sweep_expired_inner(now, orphan_max_age_secs)
            .await
    }
}

impl MemoryStore for PostgresStore {}
