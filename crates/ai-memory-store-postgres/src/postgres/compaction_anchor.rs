// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL 19 backing store for `#10842` lossless chat-compaction snapshot
//! anchors and `#10841` off-box witness DB snapshots (full parity with SQLite).

use std::collections::BTreeMap;

use ai_memory_core::models::compaction_anchor::{
    AuthorizedTransitionDetail, AuthorizedTransitionKind, COMPACTION_SNAPSHOT_KIND,
    COMPACTION_SNAPSHOT_SCHEMA_VERSION, CompactionAnchorCreated, CompactionSnapshotInput,
    CompactionSnapshotRecord, ContinuityEvidence, ContinuityVerificationReport,
    META_KEY_COMPACTION_KIND, META_KEY_COMPACTION_SCHEMA_VERSION, META_KEY_COMPACTION_SESSION_ID,
    META_KEY_COMPACTION_THREAD_ID, MemoryContinuityProbe, MemorySnapshotDigest,
    canonical_snapshot_sha256, compaction_anchor_ref, content_sha256_hex,
    evaluate_continuity_verdict, is_compaction_snapshot_metadata,
};
use ai_memory_core::models::{AttestLevel, Checkpoint, CheckpointState, ConditionType};
use ai_memory_security::coordination_audit::coordination_payload_hash;
use ai_memory_security::identity::checkpoint_attest::{sign_resolution_into, verify};
use ai_memory_security::identity::keypair::AgentKeypair;
use ai_memory_security::signed_events::witness_push::WitnessDbSnapshot;
use ai_memory_security::signed_events::{
    SignedEvent, ZERO_HASH, canonical_chain_bytes, canonical_chain_bytes_v2, chain_hash_v2_enabled,
    db_id_from_genesis_parts, hex_lower,
};
use ed25519_dalek::VerifyingKey;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::*;

type PgSignedRowTuple = (
    String,
    String,
    String,
    Vec<u8>,
    Option<Vec<u8>>,
    String,
    chrono::DateTime<chrono::Utc>,
    Vec<u8>,
    i64,
    Option<Vec<u8>>,
    Option<String>,
    i32,
);

fn pg_tuple_to_signed_event(row: PgSignedRowTuple) -> SignedEvent {
    let (
        id,
        agent_id,
        event_type,
        payload_hash,
        signature,
        attest_level,
        timestamp,
        prev_hash,
        sequence,
        cause_hash,
        key_id,
        suite_id,
    ) = row;
    SignedEvent {
        id,
        agent_id,
        event_type,
        payload_hash,
        signature,
        attest_level,
        timestamp: timestamp.to_rfc3339(),
        prev_hash,
        sequence,
        cause_hash,
        key_id,
        suite_id,
    }
}

fn signed_event_row_hashes(ev: &SignedEvent) -> (String, String) {
    let mut h2 = Sha256::new();
    h2.update(canonical_chain_bytes_v2(ev));
    let v2 = hex_lower(&h2.finalize());

    let mut h1 = Sha256::new();
    h1.update(canonical_chain_bytes(ev));
    let v1 = hex_lower(&h1.finalize());
    (v2, v1)
}

async fn pg_read_chain_head_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> StoreResult<(i64, String)> {
    let null_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM signed_events WHERE sequence IS NULL")
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| to_store_err("pg_read_chain_head.null_check", e))?;
    if null_count > 0 {
        return Err(StoreError::IntegrityFailed {
            detail: format!("signed_events has {null_count} row(s) with sequence IS NULL"),
        });
    }
    let head_row: Option<PgSignedRowTuple> = sqlx::query_as(
        "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                timestamp, prev_hash, sequence, cause_hash, key_id, suite_id \
         FROM signed_events WHERE sequence IS NOT NULL \
         ORDER BY sequence DESC LIMIT 1",
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| to_store_err("pg_read_chain_head.select", e))?;
    let Some(row) = head_row else {
        return Ok((0, hex_lower(&ZERO_HASH)));
    };
    let ev = pg_tuple_to_signed_event(row);
    let seq = ev.sequence;
    let (v2, v1) = signed_event_row_hashes(&ev);
    let hash = if chain_hash_v2_enabled() { v2 } else { v1 };
    Ok((seq, hash))
}

async fn pg_recompute_row_hashes_at_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    sequence: i64,
) -> StoreResult<Option<(String, String)>> {
    let row: Option<PgSignedRowTuple> = sqlx::query_as(
        "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                timestamp, prev_hash, sequence, cause_hash, key_id, suite_id \
         FROM signed_events WHERE sequence = $1 LIMIT 1",
    )
    .bind(sequence)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| to_store_err("pg_recompute_row_hashes_at", e))?;
    Ok(row.map(|r| signed_event_row_hashes(&pg_tuple_to_signed_event(r))))
}

async fn pg_genesis_db_id_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> StoreResult<Option<String>> {
    let genesis: Option<(String, String, Vec<u8>)> =
        sqlx::query_as(ai_memory_security::signed_events::GENESIS_ROW_SQL)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| to_store_err("pg_genesis_db_id", e))?;
    Ok(genesis.map(|(id, agent, ph)| db_id_from_genesis_parts(&id, &agent, &ph)))
}

impl PostgresStore {
    pub(super) async fn compaction_anchor_create_inner(
        &self,
        ctx: &CallerContext,
        namespace: &str,
        title: &str,
        input: &CompactionSnapshotInput,
        keypair: Option<&AgentKeypair>,
    ) -> StoreResult<CompactionAnchorCreated> {
        self.gate_record_stop().await?;
        let created_by = ctx.effective_principal().to_string();
        let caller = if ctx.bypass_visibility {
            None
        } else {
            Some(created_by.as_str())
        };

        let mut read_tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("compaction_anchor_create.begin_read", e))?;
        sqlx::query(super::SQL_SET_TX_REPEATABLE_READ_ONLY)
            .execute(&mut *read_tx)
            .await
            .map_err(|e| to_store_err("compaction_anchor_create.snapshot", e))?;
        let (chain_head_seq, chain_head_hash) = pg_read_chain_head_in_tx(&mut read_tx).await?;
        let mut memory_digests = BTreeMap::new();
        for mem_id in input.candidate_memory_ids() {
            if let Some(row) = pg_select_memory_for_compaction(&mut read_tx, &mem_id).await?
                && pg_memory_row_readable(&row, caller)
            {
                memory_digests.insert(
                    mem_id,
                    MemorySnapshotDigest {
                        id: row.id,
                        namespace: row.namespace,
                        content_sha256: content_sha256_hex(&row.content),
                        version: row.version,
                        lifecycle_state: row.lifecycle_state,
                        updated_at: row.updated_at,
                    },
                );
            }
        }
        read_tx
            .rollback()
            .await
            .map_err(|e| to_store_err("compaction_anchor_create.end_read", e))?;

        let record = CompactionSnapshotRecord {
            schema_version: COMPACTION_SNAPSHOT_SCHEMA_VERSION,
            session_id: input.session_id.clone(),
            thread_id: input.thread_id.clone(),
            exact_ids: input.exact_ids.clone(),
            paths: input.paths.clone(),
            decisions: input.decisions.clone(),
            approvals: input.approvals.clone(),
            active_limits: input.active_limits.clone(),
            open_obligations: input.open_obligations.clone(),
            summary_hint: input.summary_hint.clone(),
            scope_partial: input.scope_partial,
            chain_head_seq,
            chain_head_hash,
            memory_digests,
        };
        let snapshot_sha256 = canonical_snapshot_sha256(&record);
        let now = chrono::Utc::now().timestamp();
        let anchor_id = uuid::Uuid::new_v4().to_string();

        let mut meta = serde_json::Map::new();
        meta.insert(
            META_KEY_COMPACTION_KIND.to_string(),
            json!(COMPACTION_SNAPSHOT_KIND),
        );
        meta.insert(
            META_KEY_COMPACTION_SCHEMA_VERSION.to_string(),
            json!(COMPACTION_SNAPSHOT_SCHEMA_VERSION),
        );
        meta.insert(
            META_KEY_COMPACTION_SESSION_ID.to_string(),
            json!(record.session_id),
        );
        if let Some(ref tid) = record.thread_id {
            meta.insert(META_KEY_COMPACTION_THREAD_ID.to_string(), json!(tid));
        }
        if !created_by.is_empty() {
            meta.insert(
                ai_memory_core::models::vocab::META_KEY_AGENT_ID.to_string(),
                json!(created_by),
            );
        }

        let mut cp = Checkpoint {
            id: anchor_id.clone(),
            namespace: namespace.to_string(),
            title: title.to_string(),
            condition_type: ConditionType::ConditionPredicate,
            condition: serde_json::to_value(&record).map_err(|e| StoreError::IntegrityFailed {
                detail: format!("serialize compaction snapshot: {e}"),
            })?,
            state: CheckpointState::Resolved,
            created_by: created_by.clone(),
            resolved_by: Some(created_by),
            resolution: Some(snapshot_sha256.clone()),
            resolution_note: record.summary_hint.clone(),
            signature: Vec::new(),
            resolver_pubkey: Vec::new(),
            created_at: now,
            deadline_at: None,
            resolved_at: Some(now),
            metadata: serde_json::Value::Object(meta),
        };

        let daemon_fallback = if keypair.is_some_and(AgentKeypair::can_sign) {
            None
        } else {
            let label = ai_memory_security::identity::keypair::DAEMON_KEYPAIR_LABEL;
            ai_memory_security::governance::audit::load_daemon_signing_key(label)
                .ok()
                .flatten()
                .map(|sk| AgentKeypair {
                    agent_id: label.to_string(),
                    public: sk.verifying_key(),
                    private: Some(sk),
                })
        };
        let effective_signer = keypair
            .filter(|kp| kp.can_sign())
            .or(daemon_fallback.as_ref());

        if let Some(kp) = effective_signer {
            sign_resolution_into(&mut cp, kp).map_err(|e| StoreError::IntegrityFailed {
                detail: format!("compaction_anchor sign: {e:#}"),
            })?;
        }

        let attest_level = if cp.signature.is_empty() {
            AttestLevel::Unsigned.as_str().to_string()
        } else {
            AttestLevel::SelfSigned.as_str().to_string()
        };
        let fingerprinted_memories = record.memory_digests.len();
        self.checkpoint_create_inner(ctx, &cp).await?;

        Ok(CompactionAnchorCreated {
            compaction_anchor_ref: compaction_anchor_ref(&anchor_id, &snapshot_sha256),
            anchor_id,
            snapshot_sha256,
            attest_level,
            chain_head_seq,
            fingerprinted_memories,
            checkpoint: cp,
        })
    }

    pub(super) async fn compaction_anchor_verify_inner(
        &self,
        ctx: &CallerContext,
        anchor_id: &str,
        caller: Option<&str>,
        expected_pubkey: Option<&[u8; 32]>,
        require_offbox_witness: bool,
    ) -> StoreResult<ContinuityVerificationReport> {
        let Some(cp) = self.checkpoint_get_inner(ctx, anchor_id).await? else {
            return Ok(evaluate_continuity_verdict(ContinuityEvidence {
                anchor_id: anchor_id.to_string(),
                anchor_found: false,
                is_compaction_snapshot: false,
                record: None,
                stored_snapshot_sha256: None,
                anchor_signed: false,
                anchor_signature_valid: false,
                pubkey_pin_matches: true,
                verifying_key_unavailable: false,
                offbox_witness_missing: false,
                visibility_scope_partial: false,
                chain_intact: true,
                chain_error: None,
                db_head_seq: 0,
                anchored_seq_hash_matches: true,
                memory_probes: BTreeMap::new(),
            }));
        };

        if !is_compaction_snapshot_metadata(&cp.metadata) {
            return Ok(evaluate_continuity_verdict(ContinuityEvidence {
                anchor_id: anchor_id.to_string(),
                anchor_found: true,
                is_compaction_snapshot: false,
                record: None,
                stored_snapshot_sha256: cp.resolution,
                anchor_signed: !cp.signature.is_empty(),
                anchor_signature_valid: false,
                pubkey_pin_matches: true,
                verifying_key_unavailable: false,
                offbox_witness_missing: false,
                visibility_scope_partial: false,
                chain_intact: true,
                chain_error: None,
                db_head_seq: 0,
                anchored_seq_hash_matches: true,
                memory_probes: BTreeMap::new(),
            }));
        }

        let anchor_scope = cp
            .metadata
            .get(ai_memory_core::META_KEY_SCOPE)
            .and_then(serde_json::Value::as_str);
        let anchor_owner = cp
            .metadata
            .get(ai_memory_core::models::vocab::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str)
            .unwrap_or(cp.created_by.as_str());
        if anchor_scope == Some("private")
            && let Some(c) = caller
            && !anchor_owner.is_empty()
            && anchor_owner != c
        {
            return Ok(evaluate_continuity_verdict(ContinuityEvidence {
                anchor_id: anchor_id.to_string(),
                anchor_found: true,
                is_compaction_snapshot: true,
                record: None,
                stored_snapshot_sha256: None,
                anchor_signed: true,
                anchor_signature_valid: true,
                pubkey_pin_matches: true,
                verifying_key_unavailable: false,
                offbox_witness_missing: false,
                visibility_scope_partial: true,
                chain_intact: true,
                chain_error: None,
                db_head_seq: 0,
                anchored_seq_hash_matches: true,
                memory_probes: BTreeMap::new(),
            }));
        }

        let record: Option<CompactionSnapshotRecord> =
            serde_json::from_value(cp.condition.clone()).ok();

        let anchor_signed = !cp.signature.is_empty() && !cp.resolver_pubkey.is_empty();
        let anchor_signature_valid = anchor_signed && verify(&cp);
        let pubkey_pin_matches = match expected_pubkey {
            Some(pin) => cp.resolver_pubkey.as_slice() == pin.as_slice(),
            None => true,
        };

        let audit_report = self.verify_audit_trail(None, None).await?;
        let chain_intact = audit_report.chain_intact && audit_report.signature_failures.is_empty();
        let chain_error = if chain_intact {
            None
        } else {
            Some(format!(
                "chain_intact={}, sig_failures={:?}, break={:?}",
                audit_report.chain_intact,
                audit_report.signature_failures,
                audit_report.first_break_sequence
            ))
        };

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("compaction_anchor_verify.begin", e))?;
        sqlx::query(super::SQL_SET_TX_REPEATABLE_READ_ONLY)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("compaction_anchor_verify.snapshot", e))?;

        let (db_head_seq, _) = pg_read_chain_head_in_tx(&mut tx).await?;
        let db_id = pg_genesis_db_id_in_tx(&mut tx).await?;
        let offbox_witness_missing = require_offbox_witness
            && ai_memory_security::governance::audit::read_head_anchor_high_water(db_id.as_deref())
                .is_none();

        let (anchored_seq_hash_matches, memory_probes) = if let Some(ref rec) = record {
            let seq_ok = if rec.chain_head_seq <= 0 {
                true
            } else {
                pg_recompute_row_hashes_at_in_tx(&mut tx, rec.chain_head_seq)
                    .await?
                    .is_some_and(|(v2, v1)| v2 == rec.chain_head_hash || v1 == rec.chain_head_hash)
            };
            let mut probes = BTreeMap::new();
            for (mem_id, digest) in &rec.memory_digests {
                let probe = self
                    .probe_memory_pg(&mut tx, mem_id, digest, rec.chain_head_seq, caller)
                    .await?;
                probes.insert(mem_id.clone(), probe);
            }
            (seq_ok, probes)
        } else {
            (true, BTreeMap::new())
        };

        tx.rollback()
            .await
            .map_err(|e| to_store_err("compaction_anchor_verify.end", e))?;

        Ok(evaluate_continuity_verdict(ContinuityEvidence {
            anchor_id: anchor_id.to_string(),
            anchor_found: true,
            is_compaction_snapshot: true,
            record,
            stored_snapshot_sha256: cp.resolution,
            anchor_signed,
            anchor_signature_valid,
            pubkey_pin_matches,
            verifying_key_unavailable: false,
            offbox_witness_missing,
            visibility_scope_partial: false,
            chain_intact,
            chain_error,
            db_head_seq,
            anchored_seq_hash_matches,
            memory_probes,
        }))
    }

    async fn probe_memory_pg(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        mem_id: &str,
        digest: &MemorySnapshotDigest,
        since_seq: i64,
        caller: Option<&str>,
    ) -> StoreResult<MemoryContinuityProbe> {
        match pg_select_memory_for_compaction(tx, mem_id).await? {
            Some(row) => {
                if !pg_memory_row_readable(&row, caller) {
                    return Ok(MemoryContinuityProbe::VisibilityWithheld);
                }
                let cur_sha = content_sha256_hex(&row.content);
                let cur_state = row.lifecycle_state.as_str();
                let unchanged = cur_sha == digest.content_sha256
                    && row.version == digest.version
                    && cur_state == digest.lifecycle_state;

                let mut transitions = find_link_transitions_pg(tx, mem_id, since_seq).await?;
                if !unchanged {
                    if let Some((seq, signer)) = find_signed_event_by_payload_pg(
                        tx,
                        ai_memory_security::signed_events::event_types::MEMORY_UPDATED,
                        &coordination_payload_hash(&[mem_id, &row.namespace, &row.title]),
                        since_seq,
                    )
                    .await?
                    {
                        transitions.push(AuthorizedTransitionDetail::new(
                            mem_id.to_string(),
                            AuthorizedTransitionKind::MemoryUpdated,
                            seq,
                            signer,
                            None,
                        ));
                    }
                    let detail = if cur_sha != digest.content_sha256 {
                        "content_sha256_mismatch"
                    } else if row.version != digest.version {
                        "version_mismatch"
                    } else {
                        "lifecycle_state_mismatch"
                    };
                    Ok(MemoryContinuityProbe::Changed {
                        detail: detail.to_string(),
                        transitions,
                    })
                } else {
                    Ok(MemoryContinuityProbe::Intact { transitions })
                }
            }
            None => {
                let mut transitions = Vec::new();
                let has_tombstone: bool = sqlx::query_scalar::<_, i32>(
                    "SELECT 1 FROM forget_tombstones WHERE memory_id = $1 LIMIT 1",
                )
                .bind(mem_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| to_store_err("probe_memory_pg.tombstone", e))?
                .is_some();

                let del_hash = coordination_payload_hash(&[mem_id, &digest.namespace]);
                let del_ev = find_signed_event_by_payload_pg(
                    tx,
                    ai_memory_security::signed_events::event_types::MEMORY_DELETED,
                    &del_hash,
                    since_seq,
                )
                .await?;

                if has_tombstone {
                    let ev = match del_ev {
                        Some(pair) => Some(pair),
                        None => find_latest_signed_event_type_pg(
                            tx,
                            ai_memory_security::signed_events::event_types::SUBSTRATE_CRYPTO_ERASE,
                            since_seq,
                        )
                        .await?,
                    };
                    if let Some((seq, signer)) = ev {
                        transitions.push(AuthorizedTransitionDetail::new(
                            mem_id.to_string(),
                            AuthorizedTransitionKind::D12ErasureReceipt,
                            seq,
                            signer,
                            None,
                        ));
                    }
                } else if let Some((seq, signer)) = del_ev {
                    transitions.push(AuthorizedTransitionDetail::new(
                        mem_id.to_string(),
                        AuthorizedTransitionKind::MemoryDeleted,
                        seq,
                        signer,
                        None,
                    ));
                }
                Ok(MemoryContinuityProbe::Missing { transitions })
            }
        }
    }

    pub(super) async fn read_witness_db_snapshot_inner(
        &self,
        anchored_seq: Option<i64>,
        audit_pubkey: Option<&VerifyingKey>,
    ) -> StoreResult<WitnessDbSnapshot> {
        let audit_report = self.verify_audit_trail(None, audit_pubkey).await?;
        let chain_intact = audit_report.chain_intact && audit_report.signature_failures.is_empty();
        let chain_error = if chain_intact {
            None
        } else {
            Some(format!(
                "chain_intact={}, sig_failures={:?}, break={:?}",
                audit_report.chain_intact,
                audit_report.signature_failures,
                audit_report.first_break_sequence
            ))
        };

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("read_witness_db_snapshot.begin", e))?;
        sqlx::query(super::SQL_SET_TX_REPEATABLE_READ_ONLY)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("read_witness_db_snapshot.snapshot", e))?;

        let (chain_head_seq, head_hash) = pg_read_chain_head_in_tx(&mut tx).await?;
        let db_id = pg_genesis_db_id_in_tx(&mut tx).await?;
        let anchored_seq_hashes = match anchored_seq {
            Some(seq) if seq > 0 => pg_recompute_row_hashes_at_in_tx(&mut tx, seq).await?,
            _ => None,
        };
        tx.rollback()
            .await
            .map_err(|e| to_store_err("read_witness_db_snapshot.end", e))?;

        Ok(WitnessDbSnapshot {
            chain_head_seq,
            head_hash,
            db_id,
            chain_intact,
            chain_error,
            anchored_seq_hashes,
        })
    }
}

async fn find_link_transitions_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    mem_id: &str,
    since_seq: i64,
) -> StoreResult<Vec<AuthorizedTransitionDetail>> {
    let mut out = Vec::new();
    let sup_source: Option<String> = sqlx::query_scalar(
        "SELECT source_id FROM memory_links \
         WHERE target_id = $1 AND relation = 'supersedes' AND valid_until IS NULL \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(mem_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| to_store_err("find_link_transitions_pg.supersedes", e))?;
    if let Some(successor_id) = sup_source
        && let Some((seq, signer)) = find_latest_signed_event_type_pg(
            tx,
            ai_memory_security::signed_events::event_types::MEMORY_LINK_CREATED,
            since_seq,
        )
        .await?
    {
        out.push(AuthorizedTransitionDetail::new(
            mem_id.to_string(),
            AuthorizedTransitionKind::Supersedes,
            seq,
            signer,
            Some(successor_id),
        ));
    }

    let has_invalidated: bool = sqlx::query_scalar::<_, i32>(
        "SELECT 1 FROM memory_links \
         WHERE (source_id = $1 OR target_id = $1) AND valid_until IS NOT NULL \
         LIMIT 1",
    )
    .bind(mem_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| to_store_err("find_link_transitions_pg.invalidated", e))?
    .is_some();
    if has_invalidated
        && let Some((seq, signer)) = find_latest_signed_event_type_pg(
            tx,
            ai_memory_security::signed_events::event_types::MEMORY_LINK_INVALIDATED,
            since_seq,
        )
        .await?
    {
        out.push(AuthorizedTransitionDetail::new(
            mem_id.to_string(),
            AuthorizedTransitionKind::KgInvalidate,
            seq,
            signer,
            None,
        ));
    }
    Ok(out)
}

async fn find_signed_event_by_payload_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    event_type: &str,
    payload_hash: &[u8],
    since_seq: i64,
) -> StoreResult<Option<(i64, String)>> {
    sqlx::query_as(
        "SELECT sequence, agent_id FROM signed_events \
         WHERE event_type = $1 AND payload_hash = $2 \
           AND sequence > $3 AND octet_length(signature) > 0 \
         ORDER BY sequence DESC LIMIT 1",
    )
    .bind(event_type)
    .bind(payload_hash)
    .bind(since_seq)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| to_store_err("find_signed_event_by_payload_pg", e))
}

async fn find_latest_signed_event_type_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    event_type: &str,
    since_seq: i64,
) -> StoreResult<Option<(i64, String)>> {
    sqlx::query_as(
        "SELECT sequence, agent_id FROM signed_events \
         WHERE event_type = $1 AND sequence > $2 AND octet_length(signature) > 0 \
         ORDER BY sequence DESC LIMIT 1",
    )
    .bind(event_type)
    .bind(since_seq)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| to_store_err("find_latest_signed_event_type_pg", e))
}

struct PgCompactionMemoryRow {
    id: String,
    namespace: String,
    title: String,
    content: String,
    version: i64,
    lifecycle_state: String,
    updated_at: String,
    metadata: serde_json::Value,
}

async fn pg_select_memory_for_compaction(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    mem_id: &str,
) -> StoreResult<Option<PgCompactionMemoryRow>> {
    let row: Option<(
        String,
        String,
        String,
        String,
        i64,
        String,
        chrono::DateTime<chrono::Utc>,
        serde_json::Value,
    )> = sqlx::query_as(
        "SELECT id, namespace, title, content, version, lifecycle_state, updated_at, metadata \
         FROM memories WHERE id = $1 LIMIT 1",
    )
    .bind(mem_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| to_store_err("pg_select_memory_for_compaction", e))?;
    Ok(row.map(
        |(id, namespace, title, content, version, lifecycle_state, updated_at, metadata)| {
            PgCompactionMemoryRow {
                id,
                namespace,
                title,
                content,
                version,
                lifecycle_state,
                updated_at: updated_at.to_rfc3339(),
                metadata,
            }
        },
    ))
}

fn pg_memory_row_readable(row: &PgCompactionMemoryRow, caller: Option<&str>) -> bool {
    let mut mem = ai_memory_core::models::Memory {
        id: row.id.clone(),
        namespace: row.namespace.clone(),
        title: row.title.clone(),
        content: row.content.clone(),
        version: row.version,
        updated_at: row.updated_at.clone(),
        metadata: row.metadata.clone(),
        ..Default::default()
    };
    if let Some(ls) = ai_memory_core::models::LifecycleState::from_str(&row.lifecycle_state) {
        mem.lifecycle_state = ls;
    }
    ai_memory_core::visibility::is_readable_on_query(&mem, caller, Some(mem.namespace.as_str()))
}
