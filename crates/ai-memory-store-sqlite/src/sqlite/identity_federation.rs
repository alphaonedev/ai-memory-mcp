// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `SqliteStore` identity federation domain implementation.

use crate::db;
use crate::models::{AgentRegistration, Memory, MemoryLink};
use crate::store::{CallerContext, MemoryStoreFederation, StoreError, StoreResult};

use super::SqliteStore;
use super::errors::{box_err, by_id_refusal, pubkey_bind_err, write_funnel_err};

impl SqliteStore {
    pub(super) async fn register_agent_impl(
        &self,
        _ctx: &CallerContext,
        agent: &AgentRegistration,
    ) -> StoreResult<()> {
        let agent_id = agent.agent_id.clone();
        let agent_type = agent.agent_type.clone();
        let capabilities = agent.capabilities.clone();
        self.with_write(move |conn| {
            db::register_agent(conn, &agent_id, &agent_type, &capabilities)
                .map_err(box_err)
                .map(|_id| ())
        })
        .await
    }

    pub(super) async fn bind_agent_pubkey_impl(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        pubkey_b64: &str,
        // v1.0.0 #3464 — the possession witness. Threaded straight through to
        // the storage funnel, which is where the append-only history is kept.
        proof: crate::identity::pubkey_bind::PossessionProof,
    ) -> StoreResult<()> {
        let agent_id = agent_id.to_string();
        let pubkey_b64 = pubkey_b64.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let pubkey_b64 = pubkey_b64.as_str();
            db::bind_agent_pubkey(conn, agent_id, pubkey_b64, proof)
                .map_err(|error| pubkey_bind_err(error, agent_id))
        })
        .await
    }

    pub(super) async fn issue_pubkey_bind_challenge_impl(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        pubkey_b64: &str,
        issuer_daemon_id: &str,
    ) -> StoreResult<crate::identity::pubkey_bind::BindChallenge> {
        let agent_id = agent_id.to_string();
        let pubkey_b64 = pubkey_b64.to_string();
        let issuer_daemon_id = issuer_daemon_id.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let pubkey_b64 = pubkey_b64.as_str();
            let issuer_daemon_id = issuer_daemon_id.as_str();
            db::issue_pubkey_bind_challenge(conn, agent_id, pubkey_b64, issuer_daemon_id)
                .map_err(box_err)
        })
        .await
    }

    pub(super) async fn consume_pubkey_bind_challenge_impl(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        nonce_b64: &str,
    ) -> StoreResult<Option<crate::identity::pubkey_bind::ConsumedBindChallenge>> {
        let agent_id = agent_id.to_string();
        let nonce_b64 = nonce_b64.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let nonce_b64 = nonce_b64.as_str();
            db::consume_pubkey_bind_challenge(conn, agent_id, nonce_b64).map_err(box_err)
        })
        .await
    }

    pub(super) async fn agent_pubkey_versions_impl(
        &self,
        agent_id: &str,
    ) -> StoreResult<Vec<crate::storage::AgentPubkeyVersion>> {
        let agent_id = agent_id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            db::agent_pubkey_versions(conn, agent_id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn agent_pubkey_for_attestation_at_impl(
        &self,
        agent_id: &str,
        at_rfc3339: &str,
    ) -> StoreResult<crate::storage::AttestationPubkeyAt> {
        // One mutex hold spans BOTH the history probe and the legacy-flat
        // fallback decision, so a concurrent first bind cannot appear as
        // "no history" in one read and as a flat key in a later read.
        let agent_id = agent_id.to_string();
        let at_rfc3339 = at_rfc3339.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            let at_rfc3339 = at_rfc3339.as_str();
            db::agent_pubkey_for_attestation_at(conn, agent_id, at_rfc3339).map_err(box_err)
        })
        .await
    }

    pub(super) async fn agent_pubkey_impl(&self, agent_id: &str) -> StoreResult<Option<String>> {
        let agent_id = agent_id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            db::agent_pubkey(conn, agent_id).map_err(box_err)
        })
        .await
    }

    /// #3419 — sqlite twin of the durable admit-once attested-write ledger.
    pub(super) async fn admit_attested_write_impl(
        &self,
        fingerprint: &[u8],
        agent_id: &str,
        created_at: &str,
    ) -> StoreResult<bool> {
        let fp: [u8; 32] = fingerprint
            .try_into()
            .map_err(|_| StoreError::IntegrityFailed {
                detail: format!(
                    "attested-write fingerprint must be 32 bytes, got {}",
                    fingerprint.len()
                ),
            })?;
        let agent_id = agent_id.to_string();
        let created_at = created_at.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let created_at = created_at.as_str();
            db::admit_attested_write(conn, &fp, agent_id, created_at).map_err(box_err)
        })
        .await
    }

    /// #9192 — sqlite twin of the durable nonce claim: the same
    /// `federation_nonce_claims` primitive the handler path runs through
    /// `app.db`, so every handle on this file agrees.
    pub(super) async fn federation_nonce_claim_impl(
        &self,
        key: &crate::identity::replay::NonceClaimKey,
    ) -> StoreResult<crate::identity::replay::NonceClaim> {
        let key = key.clone();
        self.with_write(move |conn| {
            let key = &key;
            crate::identity::replay::claim_nonce_sqlite(conn, key).map_err(box_err)
        })
        .await
    }

    pub(super) async fn revoke_agent_pubkey_impl(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
    ) -> StoreResult<()> {
        let agent_id = agent_id.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            db::revoke_agent_pubkey(conn, agent_id).map_err(box_err)
        })
        .await
    }

    // ----- #2044 (v1.0.0, #2032-A) — per-agent api-key principal binding ----
    /// #3535 — delegates to the `crate::storage` SSOT, which reads the
    /// incumbent owner of the digest and writes inside one `BEGIN IMMEDIATE`,
    /// so a digest already bound to ANOTHER agent is refused rather than
    /// silently re-pointed. The guard is dropped before this returns, so no
    /// blocking guard crosses an unrelated `.await` (CONCURRENCY-20).
    pub(super) async fn bind_agent_api_key_impl(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        token_sha256: &str,
    ) -> StoreResult<crate::storage::BindApiKeyOutcome> {
        let agent_id = agent_id.to_string();
        let token_sha256 = token_sha256.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let token_sha256 = token_sha256.as_str();
            db::bind_agent_api_key(conn, agent_id, token_sha256).map_err(box_err)
        })
        .await
    }

    pub(super) async fn agent_id_for_api_key_impl(
        &self,
        token_sha256: &str,
    ) -> StoreResult<Option<String>> {
        let token_sha256 = token_sha256.to_string();
        self.with_read(move |conn| {
            let token_sha256 = token_sha256.as_str();
            db::agent_id_for_api_key(conn, token_sha256).map_err(box_err)
        })
        .await
    }

    pub(super) async fn revoke_agent_api_key_impl(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
    ) -> StoreResult<usize> {
        let agent_id = agent_id.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            db::revoke_agent_api_key(conn, agent_id).map_err(box_err)
        })
        .await
    }

    /// #3529 — the sqlite guard delegates to the `crate::storage` SSOT, which
    /// does the count and the DELETE inside one `BEGIN IMMEDIATE`. The guard
    /// is dropped before this returns, so no blocking guard crosses an
    /// unrelated `.await` (CONCURRENCY-20).
    pub(super) async fn revoke_agent_api_key_unless_last_impl(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
    ) -> StoreResult<crate::storage::RevokeUnlessLastOutcome> {
        let agent_id = agent_id.to_string();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            db::revoke_agent_api_key_unless_last(conn, agent_id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn list_agent_api_keys_impl(&self) -> StoreResult<Vec<(String, String)>> {
        self.with_read(move |conn| db::list_agent_api_keys(conn).map_err(box_err))
            .await
    }

    // ----- v0.9.0 G13 (#1828) — identity lineage ----------------------
    // Thin delegations to the sqlite SSOT in `crate::storage`, so the
    // C4 single-transaction append and the C1/C3-anchored walk live in
    // exactly one place (the CLI + verify surfaces share them).

    pub(super) async fn append_lineage_record_impl(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        record: &crate::identity::lineage::LineageRecord,
        signature: &[u8],
    ) -> StoreResult<()> {
        let agent_id = agent_id.to_string();
        let record = record.clone();
        let signature = signature.to_vec();
        self.with_write(move |conn| {
            let agent_id = agent_id.as_str();
            let record = &record;
            let signature = signature.as_slice();
            db::append_lineage_record(conn, agent_id, record, signature)
                .map_err(|error| pubkey_bind_err(error, agent_id))
        })
        .await
    }

    pub(super) async fn read_lineage_impl(
        &self,
        agent_id: &str,
    ) -> StoreResult<Vec<(crate::identity::lineage::LineageRecord, Vec<u8>)>> {
        let agent_id = agent_id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            db::read_lineage(conn, agent_id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn lineage_witness_hashes_impl(
        &self,
        agent_id: &str,
    ) -> StoreResult<Vec<Vec<u8>>> {
        let agent_id = agent_id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            db::lineage_witness_hashes(conn, agent_id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn current_authoritative_key_impl(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<String>> {
        let agent_id = agent_id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            Ok(db::current_authoritative_key(conn, agent_id)
                .map_err(box_err)?
                .map(|key| crate::identity::lineage::pubkey_b64(&key)))
        })
        .await
    }

    pub(super) async fn list_lineage_records_since_impl(
        &self,
        since: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<crate::identity::lineage::WireLineageRecord>> {
        let since = since.map(str::to_string);
        self.with_read(move |conn| {
            db::read_lineage_since(conn, since.as_deref(), limit).map_err(box_err)
        })
        .await
    }

    pub(super) async fn apply_inbound_lineage_record_impl(
        &self,
        record: &crate::identity::lineage::WireLineageRecord,
    ) -> StoreResult<crate::identity::lineage::InboundLineageOutcome> {
        let record = record.clone();
        self.with_write(move |conn| {
            db::apply_inbound_lineage_record(conn, &record).map_err(box_err)
        })
        .await
    }

    pub(super) async fn recover_rebind_impl(
        &self,
        _ctx: &CallerContext,
        anchor_dir: &std::path::Path,
        req: &crate::storage::recovery_rebind::RecoveryRequest<'_>,
        arm: crate::storage::recovery_rebind::RecoveryArm<'_>,
    ) -> StoreResult<crate::storage::recovery_rebind::RecoveryOutcome> {
        let anchor_dir = anchor_dir.to_path_buf();
        let agent_id = req.agent_id.to_string();
        let successor_pubkey_b64 = req.successor_pubkey_b64.to_string();
        let quorum = req.quorum.to_vec();
        let suspected_compromise_from_seq = req.suspected_compromise_from_seq;
        let recovery_pubkey_b64 = req.recovery_pubkey_b64.map(str::to_string);
        let not_before = req.not_before.to_string();
        let staged_key_label = req.staged_key_label.map(str::to_string);
        enum OwnedRecoveryArm {
            Signing(ed25519_dalek::SigningKey),
            VerifyOnly,
            MissingPrivateKey,
        }
        let owned_arm = match arm {
            crate::storage::recovery_rebind::RecoveryArm::Signing(k) => {
                OwnedRecoveryArm::Signing(k.clone())
            }
            crate::storage::recovery_rebind::RecoveryArm::VerifyOnly => {
                OwnedRecoveryArm::VerifyOnly
            }
            crate::storage::recovery_rebind::RecoveryArm::MissingPrivateKey => {
                OwnedRecoveryArm::MissingPrivateKey
            }
        };
        self.with_write(move |conn| {
            let owned_req = crate::storage::recovery_rebind::RecoveryRequest {
                agent_id: &agent_id,
                successor_pubkey_b64: &successor_pubkey_b64,
                quorum: &quorum,
                suspected_compromise_from_seq,
                recovery_pubkey_b64: recovery_pubkey_b64.as_deref(),
                not_before: &not_before,
                staged_key_label: staged_key_label.as_deref(),
            };
            let borrowed_arm = match &owned_arm {
                OwnedRecoveryArm::Signing(k) => {
                    crate::storage::recovery_rebind::RecoveryArm::Signing(k)
                }
                OwnedRecoveryArm::VerifyOnly => {
                    crate::storage::recovery_rebind::RecoveryArm::VerifyOnly
                }
                OwnedRecoveryArm::MissingPrivateKey => {
                    crate::storage::recovery_rebind::RecoveryArm::MissingPrivateKey
                }
            };
            let checked = crate::storage::recovery_rebind::recovery_preconditions(
                conn,
                &anchor_dir,
                &owned_req,
                borrowed_arm,
            )
            .map_err(box_err)?;
            crate::storage::recovery_rebind::execute_recovery_rebind(conn, checked).map_err(box_err)
        })
        .await
    }

    // ----- v0.7.0 Wave-3 Continuation 2 — federation surface ---------

    pub(super) async fn list_memories_after_seq_impl(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> StoreResult<crate::storage::sync_seq::SeqPage> {
        if after_seq < 0 {
            return Err(StoreError::InvalidInput {
                detail: crate::storage::sync_seq::negative_after_seq_detail(after_seq),
            });
        }
        self.with_read(move |conn| {
            let capped = limit.clamp(1, 10_000);
            crate::storage::sync_seq::memories_after_seq(conn, after_seq, capped).map_err(box_err)
        })
        .await
    }

    pub(super) async fn apply_remote_memory_impl(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<String> {
        self.apply_remote_memory_outcome(ctx, memory)
            .await
            .map(crate::storage::InboundMergeOutcome::into_id)
    }

    pub(super) async fn apply_remote_memory_outcome_impl(
        &self,
        _ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<crate::storage::InboundMergeOutcome> {
        let memory = memory.clone();
        self.with_write(move |conn| {
            let memory = &memory;
            db::insert_if_newer_outcome(conn, memory).map_err(write_funnel_err)
        })
        .await
    }

    pub(super) async fn merge_inbound_authorized_impl(
        &self,
        _ctx: &CallerContext,
        inbound: &Memory,
        receiver_verified: bool,
        authorize_stored: crate::storage::StoredNamespaceAuthorizer<'_>,
    ) -> StoreResult<crate::storage::InboundMergeOutcome> {
        // #4023 — the re-check runs inside the free-fn's BEGIN IMMEDIATE.
        let inbound = inbound.clone();
        self.with_write_ns_auth(authorize_stored, move |conn, auth| {
            db::merge_inbound_authorized(conn, &inbound, receiver_verified, Some(auth)).map_err(
                |e| {
                    // Error parity with postgres (5-agent vote (4d3ea1c5), memory
                    // 179cf088): the in-transaction refusal is ONE typed variant.
                    match e.downcast::<crate::storage::InboundStoredNamespaceRefused>() {
                        Ok(refused) => StoreError::PermissionDenied {
                            action: crate::store::FEDERATION_MERGE_INBOUND.to_string(),
                            target: refused.id.clone(),
                            reason: refused.to_string(),
                        },
                        Err(other) => write_funnel_err(other),
                    }
                },
            )
        })
        .await
    }

    pub(super) async fn apply_remote_link_impl(
        &self,
        _ctx: &CallerContext,
        link: &MemoryLink,
        attest_level: &str,
    ) -> StoreResult<()> {
        let link = link.clone();
        let attest_level = attest_level.to_string();
        self.with_write(move |conn| {
            let link = &link;
            let attest_level = attest_level.as_str();
            db::create_link_inbound(conn, link, attest_level).map_err(write_funnel_err)
        })
        .await
    }

    /// #2488 — scalar namespace projection (`SELECT namespace FROM memories
    /// WHERE id = ?1`). Overrides the `get`-composing trait default so the
    /// federation namespace gates never route through `row_to_memory`'s
    /// fail-closed at-rest decrypt; see the trait doc for why that matters.
    pub(super) async fn namespace_by_id_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<String>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            db::namespace_by_id(conn, id).map_err(box_err)
        })
        .await
    }

    /// `_ctx` is deliberately discarded — see the trait doc on
    /// [`MemoryStore::apply_remote_deletion`] (#2488).
    pub(super) async fn apply_remote_deletion_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<bool> {
        let id = id.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            // #8744 + #9147 — erase the archived copy too and tombstone the id
            // (recording an unheld-id tombstone when neither live nor archived exists).
            db::federated_delete(conn, id).map_err(box_err)
        })
        .await
    }

    /// #4447 — in-transaction peer-scope re-check on the `deletions[]` lane.
    pub(super) async fn apply_remote_deletion_authorized_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
        authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        let id = id.to_string();
        self.with_write_by_id_auth(authorize_stored, move |conn, auth| {
            db::delete_authorized(conn, &id, auth)
                .map_err(|e| by_id_refusal(e, crate::store::FEDERATION_APPLY_DELETION))
        })
        .await
    }

    /// #4447 — in-transaction peer-scope re-check on the `archives[]` lane.
    pub(super) async fn apply_remote_archive_authorized_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
        authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        let id = id.to_string();
        self.with_write_by_id_auth(authorize_stored, move |conn, auth| {
            db::archive_memory_authorized(
                conn,
                &id,
                Some(crate::models::field_names::ARCHIVE_REASON_SYNC_PUSH),
                auth,
            )
            .map_err(|e| by_id_refusal(e, crate::store::FEDERATION_APPLY_ARCHIVE))
        })
        .await
    }

    /// #4447 — in-transaction peer-scope re-check on the `restores[]` lane. The
    /// G30 forget-tombstone gate runs first, exactly as `apply_remote_restore`.
    pub(super) async fn apply_remote_restore_authorized_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
        authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        let id = id.to_string();
        self.with_write_by_id_auth(authorize_stored, move |conn, auth| {
            if db::memory_is_tombstoned(conn, &id).map_err(box_err)? {
                return Ok(false);
            }
            db::restore_archived_authorized(conn, &id, auth)
                .map_err(|e| by_id_refusal(e, crate::store::FEDERATION_APPLY_RESTORE))
        })
        .await
    }

    /// #4447 — in-transaction peer-scope re-check on the `links[]` lane.
    pub(super) async fn apply_remote_link_authorized_impl(
        &self,
        _ctx: &CallerContext,
        link: &MemoryLink,
        attest_level: &str,
        authorize_stored: crate::storage::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<()> {
        let link = link.clone();
        let attest_level = attest_level.to_string();
        self.with_write_by_id_auth(authorize_stored, move |conn, auth| {
            db::create_link_inbound_authorized(conn, &link, &attest_level, auth)
                .map_err(|e| by_id_refusal(e, crate::store::FEDERATION_APPLY_LINK))
        })
        .await
    }

    /// #3075 — delegates VERBATIM to `db::upsert_pending_action`, the free
    /// function the sqlite `/sync/push` `pendings[]` loop has always called.
    /// Owner-BLIND by trait contract: the peer-scope gate (#2478) plus the
    /// #1920 authorship gate are the authorization on this lane.
    pub(super) async fn apply_remote_pending_action_impl(
        &self,
        _ctx: &CallerContext,
        pa: &crate::models::PendingAction,
    ) -> StoreResult<()> {
        let pa = pa.clone();
        self.with_write(move |conn| {
            let pa = &pa;
            db::upsert_pending_action(conn, pa).map_err(box_err)
        })
        .await
    }

    /// #3075 / FED-RQ-01 — delegates VERBATIM to
    /// [`crate::checkpoints::apply_inbound_resolution`], the free function the
    /// sqlite `/sync/push` `checkpoints[]` loop has always called. The reserved-
    /// anchor refusal, the pending->resolved CAS and the first-resolution-wins
    /// classification therefore have exactly ONE sqlite implementation, and the
    /// receiver never re-signs (the sender's attestation is persisted verbatim).
    pub(super) async fn apply_remote_checkpoint_resolution_impl(
        &self,
        _ctx: &CallerContext,
        incoming: &crate::models::Checkpoint,
    ) -> StoreResult<crate::checkpoints::InboundResolutionOutcome> {
        let incoming = incoming.clone();
        self.with_write(move |conn| {
            let incoming = &incoming;
            crate::checkpoints::apply_inbound_resolution(conn, incoming)
                .map_err(|e| box_err(anyhow::Error::from(e)))
        })
        .await
    }

    /// #3075 — the #2447 `restores[]` scope probe, read through the SAME
    /// unscoped scalar accessor the sqlite receive loop already calls, so the
    /// trait route and the inline route cannot disagree about what "provably no
    /// archived row" means. `_ctx` is discarded for the reason the trait doc
    /// gives on the live twin: this value renders a REFUSAL and is never
    /// returned to the peer.
    pub(super) async fn archived_namespace_by_id_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<String>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            db::archived_namespace_by_id(conn, id).map_err(box_err)
        })
        .await
    }

    /// #3075 — federated archive, delegating VERBATIM to the free function the
    /// sqlite `/sync/push` `archives[]` loop has always called, with the shared
    /// `sync_push` reason marker. Owner-BLIND by contract (see the trait doc):
    /// the peer-scope gate is the authorization on this lane, and adding a
    /// tenant predicate here would make the trait route refuse rows the inline
    /// receive loop applies.
    pub(super) async fn apply_remote_archive_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<bool> {
        let id = id.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            db::archive_memory(
                conn,
                id,
                Some(crate::models::field_names::ARCHIVE_REASON_SYNC_PUSH),
            )
            .map_err(box_err)
        })
        .await
    }

    /// #3075 — federated restore. The #1848 / G30 forget-tombstone gate runs
    /// FIRST and reports a tombstoned id as the lane's no-op (`Ok(false)`), so a
    /// peer cannot undo a local forget by pushing a restore; then the owner-BLIND
    /// `db::restore_archived` (the operator un-forget funnel, #1771) does the
    /// move. Byte-for-byte the order the inline receive loop uses.
    pub(super) async fn apply_remote_restore_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<bool> {
        let id = id.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            // #4029 — the tombstone gate and the restore share ONE write
            // transaction (a separate probe raced a forget on another connection).
            db::restore_archived_unless_tombstoned(conn, id).map_err(box_err)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AgentRegistration, ConfidenceSource, LifecycleState, MemoryKind, Tier};
    use crate::store::{MemoryStoreCore, MemoryStoreIdentity};
    use serde_json::json;

    fn temp_store() -> (tempfile::TempDir, SqliteStore) {
        let base = std::env::var_os("TMPDIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let dir = tempfile::tempdir_in(base).expect("disk-backed tempdir");
        let path = dir.path().join("id_fed_sal.db");
        let store = SqliteStore::open(&path).expect("open sqlite store");
        (dir, store)
    }

    #[tokio::test]
    async fn identity_and_federation_sal_methods_cover_keys_api_keys_lineage_and_archive() {
        let (_dir, store) = temp_store();
        let admin = CallerContext::for_admin("ai:admin");
        let agent = "ai:id-fed-agent";
        let kp = crate::identity::keypair::generate(agent).expect("kp");
        let pub_b64 = kp.public_base64();
        let now = chrono::Utc::now().to_rfc3339();

        // Register agent + pubkey bind challenge/consume + bind + queries
        store
            .register_agent(
                &admin,
                &AgentRegistration {
                    agent_id: agent.to_string(),
                    agent_type: "worker".to_string(),
                    capabilities: vec!["read".to_string()],
                    registered_at: now.clone(),
                    last_seen_at: now.clone(),
                },
            )
            .await
            .expect("register_agent");

        let chal = store
            .issue_pubkey_bind_challenge(&admin, agent, &pub_b64, "daemon-1")
            .await
            .expect("issue challenge");
        let sig_b64 = crate::identity::pubkey_bind::sign_bind_challenge(
            kp.private.as_ref().expect("priv"),
            &chal,
        );
        let consumed = store
            .consume_pubkey_bind_challenge(&admin, agent, &chal.nonce_b64)
            .await
            .expect("consume challenge")
            .expect("consumed challenge");

        let proof = crate::identity::pubkey_bind::PossessionProof::verify_challenge_response(
            consumed, agent, &pub_b64, &sig_b64,
        )
        .expect("proof");
        store
            .bind_agent_pubkey(&admin, agent, &pub_b64, proof)
            .await
            .expect("bind pubkey");
        assert!(
            store
                .agent_pubkey(agent)
                .await
                .expect("agent_pubkey")
                .is_some()
        );
        assert!(
            !store
                .agent_pubkey_versions(agent)
                .await
                .expect("versions")
                .is_empty()
        );
        let _ = store
            .agent_pubkey_for_attestation_at(agent, &now)
            .await
            .expect("pubkey at");

        // admit_attested_write: bad len error, then fresh & replay
        assert!(matches!(
            store
                .admit_attested_write(&[1u8; 4], agent, &now)
                .await
                .expect_err("short fp"),
            StoreError::IntegrityFailed { .. }
        ));
        let first_half = *uuid::Uuid::new_v4().as_bytes();
        let mut write_digest = [0u8; 32];
        write_digest[..16].copy_from_slice(&first_half);
        write_digest[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        assert!(
            store
                .admit_attested_write(&write_digest, agent, &now)
                .await
                .expect("admit fresh")
        );
        assert!(
            !store
                .admit_attested_write(&write_digest, agent, &now)
                .await
                .expect("admit replay")
        );

        // federation_nonce_claim
        let fresh_nonce = uuid::Uuid::new_v4().to_string();
        let nonce_key = crate::identity::replay::NonceClaimKey::for_verifying_key(
            &kp.public.to_bytes(),
            "peer-1",
            &fresh_nonce,
        )
        .expect("nonce key");
        let _ = store
            .federation_nonce_claim(&nonce_key)
            .await
            .expect("nonce claim");

        // API key lifecycle
        let tok_hash = "a".repeat(64);
        let _ = store
            .bind_agent_api_key(&admin, agent, &tok_hash)
            .await
            .expect("bind api key");
        assert_eq!(
            store
                .agent_id_for_api_key(&tok_hash)
                .await
                .expect("lookup api key")
                .as_deref(),
            Some(agent)
        );
        assert!(
            !store
                .list_agent_api_keys()
                .await
                .expect("list api keys")
                .is_empty()
        );
        let _ = store
            .revoke_agent_api_key_unless_last(&admin, agent)
            .await
            .expect("revoke unless last");
        let _ = store
            .revoke_agent_api_key(&admin, agent)
            .await
            .expect("revoke api key");

        // Lineage append, read, witness hashes, authoritative key, revoke pubkey
        let genesis = crate::identity::lineage::LineageRecord::genesis(agent, &pub_b64, None, &now);
        let sig = crate::identity::sign::sign_succession(&kp, &genesis.to_signable())
            .expect("sign genesis");
        store
            .append_lineage_record(&admin, agent, &genesis, &sig)
            .await
            .expect("append lineage");
        assert_eq!(
            store.read_lineage(agent).await.expect("read lineage").len(),
            1
        );
        assert_eq!(
            store
                .lineage_witness_hashes(agent)
                .await
                .expect("witness hashes")
                .len(),
            1
        );
        assert!(
            store
                .current_authoritative_key(agent)
                .await
                .expect("authoritative key")
                .is_some()
        );
        store
            .revoke_agent_pubkey(&admin, agent)
            .await
            .expect("revoke pubkey");

        // apply_remote_archive + apply_remote_restore
        let mem_id = uuid::Uuid::new_v4().to_string();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: mem_id.clone(),
            tier: Tier::Long,
            namespace: "fed-arch-ns".to_string(),
            title: "remote-arch".to_string(),
            content: "body".to_string(),
            tags: vec![],
            priority: 5,
            confidence: 0.9,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({"agent_id": agent}),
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
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        store.store(&admin, &mem).await.expect("store");
        assert!(
            store
                .apply_remote_archive(&admin, &mem_id)
                .await
                .expect("remote archive")
        );
        assert!(
            store
                .apply_remote_restore(&admin, &mem_id)
                .await
                .expect("remote restore")
        );
    }
}
