// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite backing store for `#10842` lossless chat-compaction snapshot anchors
//! and `#10841` off-box witness DB snapshots.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use ed25519_dalek::VerifyingKey;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;

use crate::coordination_audit::coordination_payload_hash;
use crate::identity::keypair::AgentKeypair;
use crate::models::compaction_anchor::{
    AuthorizedTransitionDetail, AuthorizedTransitionKind, COMPACTION_SNAPSHOT_KIND,
    COMPACTION_SNAPSHOT_SCHEMA_VERSION, CompactionAnchorCreated, CompactionSnapshotInput,
    CompactionSnapshotRecord, ContinuityEvidence, ContinuityVerificationReport,
    META_KEY_COMPACTION_KIND, META_KEY_COMPACTION_SCHEMA_VERSION, META_KEY_COMPACTION_SESSION_ID,
    META_KEY_COMPACTION_THREAD_ID, MemoryContinuityProbe, MemorySnapshotDigest,
    canonical_snapshot_sha256, compaction_anchor_ref, content_sha256_hex,
    evaluate_continuity_verdict, is_compaction_snapshot_metadata,
};
use crate::models::{AttestLevel, Checkpoint, CheckpointState, ConditionType};
use crate::signed_events::witness_push::WitnessDbSnapshot;

/// Create and persist an Ed25519-signed compaction snapshot anchor in SQLite
/// (`#10842`, zero schema migration).
///
/// # Errors
/// Propagates SQLite read/insert errors or signing errors.
pub fn create_compaction_anchor(
    conn: &Connection,
    namespace: &str,
    title: &str,
    created_by: &str,
    caller_for_visibility: Option<&str>,
    input: &CompactionSnapshotInput,
    keypair: Option<&AgentKeypair>,
) -> Result<CompactionAnchorCreated> {
    let (chain_head_seq, head_hash_bytes) = crate::signed_events::read_chain_head(conn)
        .context("compaction_anchor: read chain head")?;
    let chain_head_hash = crate::signed_events::hex_lower(&head_hash_bytes);

    let mut memory_digests = BTreeMap::new();
    for mem_id in input.candidate_memory_ids() {
        if let Some(mem) = crate::storage::get_any(conn, &mem_id)
            .with_context(|| format!("compaction_anchor: read memory {mem_id}"))?
            && crate::visibility::is_readable_on_query(
                &mem,
                caller_for_visibility,
                Some(mem.namespace.as_str()),
            )
        {
            memory_digests.insert(mem_id, MemorySnapshotDigest::from_memory(&mem));
        }
    }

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
            crate::models::vocab::META_KEY_AGENT_ID.to_string(),
            json!(created_by),
        );
    }

    let mut cp = Checkpoint {
        id: anchor_id.clone(),
        namespace: namespace.to_string(),
        title: title.to_string(),
        condition_type: ConditionType::ConditionPredicate,
        condition: serde_json::to_value(&record).context("serialize compaction snapshot")?,
        state: CheckpointState::Resolved,
        created_by: created_by.to_string(),
        resolved_by: Some(created_by.to_string()),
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
        let label = crate::identity::keypair::DAEMON_KEYPAIR_LABEL;
        crate::governance::audit::load_daemon_signing_key(label)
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
        super::sign_resolution_into(&mut cp, kp)
            .context("compaction_anchor: sign checkpoint resolution")?;
    }

    let attest_level = if cp.signature.is_empty() {
        AttestLevel::Unsigned.as_str().to_string()
    } else {
        AttestLevel::SelfSigned.as_str().to_string()
    };
    let fingerprinted_memories = record.memory_digests.len();

    super::insert(conn, &cp).context("compaction_anchor: insert checkpoint")?;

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

/// Deterministically verify a compaction snapshot anchor against live SQLite
/// substrate state and return the formal 4-way continuity verdict (`#10842`).
///
/// # Errors
/// Propagates SQLite read errors.
pub fn verify_compaction_anchor(
    conn: &Connection,
    anchor_id: &str,
    caller: Option<&str>,
    expected_pubkey: Option<&[u8; 32]>,
    require_offbox_witness: bool,
) -> Result<ContinuityVerificationReport> {
    let found = super::get(conn, anchor_id).context("compaction_anchor: get checkpoint")?;
    let Some(cp) = found else {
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

    // Visibility check on the anchor itself: if marked private by another owner,
    // fail closed as unknown_partial without revealing content.
    let anchor_scope = cp
        .metadata
        .get(crate::META_KEY_SCOPE)
        .and_then(serde_json::Value::as_str);
    let anchor_owner = cp
        .metadata
        .get(crate::models::vocab::META_KEY_AGENT_ID)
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
    let anchor_signature_valid = anchor_signed && super::verify(&cp);
    let pubkey_pin_matches = match expected_pubkey {
        Some(pin) => cp.resolver_pubkey.as_slice() == pin.as_slice(),
        None => true,
    };

    let (chain_intact, chain_error) = match crate::signed_events::verify_chain(conn, None, None) {
        Ok(report) => {
            if report.chain_holds() && report.signature_failures.is_empty() {
                (true, None)
            } else {
                (
                    false,
                    Some(format!(
                        "chain_holds={}, sig_failures={:?}, break={:?}",
                        report.chain_holds(),
                        report.signature_failures,
                        report.chain_break
                    )),
                )
            }
        }
        Err(e) => (false, Some(e.to_string())),
    };

    let (db_head_seq, _) = crate::signed_events::read_chain_head(conn).unwrap_or((0, [0u8; 32]));
    let db_id = crate::signed_events::genesis_db_id(conn).ok().flatten();
    let offbox_witness_missing = require_offbox_witness
        && crate::governance::audit::read_head_anchor_high_water(db_id.as_deref()).is_none();

    let (anchored_seq_hash_matches, memory_probes) = if let Some(ref rec) = record {
        let seq_ok = if rec.chain_head_seq <= 0 {
            true
        } else {
            crate::signed_events::recompute_signed_row_hashes_at(conn, rec.chain_head_seq)
                .ok()
                .flatten()
                .is_some_and(|(v2, v1)| v2 == rec.chain_head_hash || v1 == rec.chain_head_hash)
        };
        let mut probes = BTreeMap::new();
        for (mem_id, digest) in &rec.memory_digests {
            let probe = probe_memory_sqlite(conn, mem_id, digest, rec.chain_head_seq, caller)?;
            probes.insert(mem_id.clone(), probe);
        }
        (seq_ok, probes)
    } else {
        (true, BTreeMap::new())
    };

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

fn probe_memory_sqlite(
    conn: &Connection,
    mem_id: &str,
    digest: &MemorySnapshotDigest,
    since_seq: i64,
    caller: Option<&str>,
) -> Result<MemoryContinuityProbe> {
    let current = crate::storage::get_any(conn, mem_id)?;
    match current {
        Some(mem) => {
            if !crate::visibility::is_readable_on_query(&mem, caller, Some(mem.namespace.as_str()))
            {
                return Ok(MemoryContinuityProbe::VisibilityWithheld);
            }
            let cur_sha = content_sha256_hex(&mem.content);
            let cur_state = mem.lifecycle_state.as_str();
            let unchanged = cur_sha == digest.content_sha256
                && mem.version == digest.version
                && cur_state == digest.lifecycle_state;

            let mut transitions = find_link_transitions_sqlite(conn, mem_id, since_seq)?;
            if !unchanged {
                if let Some(upd) = find_signed_event_by_payload_sqlite(
                    conn,
                    crate::signed_events::event_types::MEMORY_UPDATED,
                    &coordination_payload_hash(&[mem_id, &mem.namespace, &mem.title]),
                    since_seq,
                )? {
                    transitions.push(AuthorizedTransitionDetail::new(
                        mem_id.to_string(),
                        AuthorizedTransitionKind::MemoryUpdated,
                        upd.0,
                        upd.1,
                        None,
                    ));
                }
                let detail = if cur_sha != digest.content_sha256 {
                    "content_sha256_mismatch"
                } else if mem.version != digest.version {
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
            let has_tombstone: bool = conn
                .query_row(
                    "SELECT 1 FROM forget_tombstones WHERE memory_id = ?1 LIMIT 1",
                    params![mem_id],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);

            let del_hash = coordination_payload_hash(&[mem_id, &digest.namespace]);
            let del_ev = find_signed_event_by_payload_sqlite(
                conn,
                crate::signed_events::event_types::MEMORY_DELETED,
                &del_hash,
                since_seq,
            )?;

            if has_tombstone {
                if let Some((seq, signer)) = del_ev.or_else(|| {
                    find_latest_signed_event_type_sqlite(
                        conn,
                        crate::signed_events::event_types::SUBSTRATE_CRYPTO_ERASE,
                        since_seq,
                    )
                    .ok()
                    .flatten()
                }) {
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

fn find_link_transitions_sqlite(
    conn: &Connection,
    mem_id: &str,
    since_seq: i64,
) -> Result<Vec<AuthorizedTransitionDetail>> {
    let mut out = Vec::new();
    let sup_source: Option<String> = conn
        .query_row(
            "SELECT source_id FROM memory_links \
             WHERE target_id = ?1 AND relation = 'supersedes' AND valid_until IS NULL \
             ORDER BY created_at DESC LIMIT 1",
            params![mem_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(successor_id) = sup_source
        && let Some((seq, signer)) = find_latest_signed_event_type_sqlite(
            conn,
            crate::signed_events::event_types::MEMORY_LINK_CREATED,
            since_seq,
        )?
    {
        out.push(AuthorizedTransitionDetail::new(
            mem_id.to_string(),
            AuthorizedTransitionKind::Supersedes,
            seq,
            signer,
            Some(successor_id),
        ));
    }

    let has_invalidated_link: bool = conn
        .query_row(
            "SELECT 1 FROM memory_links \
             WHERE (source_id = ?1 OR target_id = ?1) AND valid_until IS NOT NULL \
             LIMIT 1",
            params![mem_id],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if has_invalidated_link
        && let Some((seq, signer)) = find_latest_signed_event_type_sqlite(
            conn,
            crate::signed_events::event_types::MEMORY_LINK_INVALIDATED,
            since_seq,
        )?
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

fn find_signed_event_by_payload_sqlite(
    conn: &Connection,
    event_type: &str,
    payload_hash: &[u8],
    since_seq: i64,
) -> Result<Option<(i64, String)>> {
    let row = conn
        .query_row(
            "SELECT sequence, agent_id FROM signed_events \
             WHERE event_type = ?1 AND payload_hash = ?2 \
               AND sequence > ?3 AND length(signature) > 0 \
             ORDER BY sequence DESC LIMIT 1",
            params![event_type, payload_hash, since_seq],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    Ok(row)
}

fn find_latest_signed_event_type_sqlite(
    conn: &Connection,
    event_type: &str,
    since_seq: i64,
) -> Result<Option<(i64, String)>> {
    let row = conn
        .query_row(
            "SELECT sequence, agent_id FROM signed_events \
             WHERE event_type = ?1 AND sequence > ?2 AND length(signature) > 0 \
             ORDER BY sequence DESC LIMIT 1",
            params![event_type, since_seq],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    Ok(row)
}

/// Read live SQLite `signed_events` state for `#10841` off-box witness push &
/// verification.
///
/// # Errors
/// Propagates SQLite query errors.
pub fn read_sqlite_witness_db_snapshot(
    conn: &Connection,
    anchored_seq: Option<i64>,
    audit_pubkey: Option<&VerifyingKey>,
) -> Result<WitnessDbSnapshot> {
    let in_process = crate::governance::audit::resolve_daemon_verifying_key();
    let daemon_vk = audit_pubkey.or(in_process.as_ref());
    let recorder_vk = crate::governance::audit::load_enrolled_recorder_pubkey()
        .ok()
        .flatten();
    let operator_vk = crate::governance::rules_store::resolve_operator_pubkey();
    let mut keyring = crate::signed_events::AuditKeyRing::from_env(
        daemon_vk,
        recorder_vk.as_ref(),
        operator_vk.as_ref(),
    )?;
    if let Some((anchor, host_ids)) =
        crate::signed_events::resolve_local_audit_anchor(audit_pubkey, in_process.as_ref())
    {
        keyring = keyring.with_local_anchor(anchor, host_ids);
    }

    let (chain_intact, chain_error) =
        match crate::signed_events::verify_chain_with_keyring(conn, None, &keyring) {
            Ok(report) => {
                if report.chain_holds() && report.signature_failures.is_empty() {
                    (true, None)
                } else {
                    (
                        false,
                        Some(format!(
                            "chain_holds={}, sig_failures={:?}, break={:?}",
                            report.chain_holds(),
                            report.signature_failures,
                            report.chain_break
                        )),
                    )
                }
            }
            Err(e) => (false, Some(e.to_string())),
        };

    let (chain_head_seq, head_hash_bytes) =
        crate::signed_events::read_chain_head(conn).context("witness: read_chain_head")?;
    let head_hash = crate::signed_events::hex_lower(&head_hash_bytes);
    let db_id = crate::signed_events::genesis_db_id(conn).context("witness: genesis_db_id")?;
    let anchored_seq_hashes = match anchored_seq {
        Some(seq) if seq > 0 => crate::signed_events::recompute_signed_row_hashes_at(conn, seq)
            .context("witness: recompute_signed_row_hashes_at")?,
        _ => None,
    };

    Ok(WitnessDbSnapshot {
        chain_head_seq,
        head_hash,
        db_id,
        chain_intact,
        chain_error,
        anchored_seq_hashes,
    })
}
