// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Recovery rebind execution, atomic anchor swap, and anchor/lineage verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use ed25519_dalek::SigningKey;
use rusqlite::Connection;

use super::{RecoveryChecked, RecoveryMode, RecoveryOutcome, insert_agent_lineage_row};
use crate::identity::keypair::{
    agent_priv_path, agent_pub_path, archive_public_key_idempotent_at, decode_public_base64,
    enforce_key_path_chain_secure,
};
use crate::identity::lineage::{LineageRecord, VerifiedLineage};
use crate::identity::pubkey_bind::PossessionProof;
use crate::storage::connection::WriteTxn;
use crate::storage::pubkey_history::bind_agent_pubkey_no_tx_at;
use crate::storage::row_attest::anchor::TrustAnchor;
use crate::storage::row_attest::key_id_of;
use crate::storage::row_attest::sqlite::{
    REFUSE_ANCHOR_UNATTESTED_KEY_SWAP, REFUSE_RECOVERY_REPLAY, TxnArmed, TxnCommitOutcome,
    advance_seal_after_recovery, restore_post_recovery_funnel,
};
use crate::storage::{
    agent_pubkey, escalation_deferral, lineage_head, lineage_witness_event_type, read_lineage,
    verify_agent_lineage,
};

fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let handle = File::open(dir)
            .with_context(|| format!("opening directory {} for fsync", dir.display()))?;
        handle
            .sync_all()
            .with_context(|| format!("fsyncing directory {}", dir.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Write `bytes` to a dot-prefixed staging sibling inside `anchor_dir` with
/// explicit `mode`, `sync_all()`, atomic `fs::rename`, and parent dir fsync
/// (R-6, R-14). Never writes outside `anchor_dir`.
fn atomic_write_in_anchor(anchor_dir: &Path, dest: &Path, bytes: &[u8], _mode: u32) -> Result<()> {
    let parent = dest
        .parent()
        .ok_or_else(|| anyhow::anyhow!("destination {} has no parent", dest.display()))?;
    fs::create_dir_all(parent)
        .with_context(|| format!("creating parent directory {}", parent.display()))?;
    enforce_key_path_chain_secure(anchor_dir, dest)?;

    // Route through the shared #8950 no-follow staging+fsync+rename primitive
    // (0600 owner-only, O_NOFOLLOW | O_CLOEXEC, private staging dir).
    let durability =
        crate::storage::snapshot_file::write_replacing(dest, "recovery anchor key", bytes)?;
    crate::storage::snapshot_file::require_durable(durability)?;
    sync_dir(parent)?;
    Ok(())
}

fn cleanup_staged_and_temps(
    anchor_dir: &Path,
    agent_id: &str,
    staged_label: Option<&str>,
) -> Result<()> {
    if let Some(staged) = staged_label
        && staged != agent_id
    {
        for p in [
            agent_pub_path(anchor_dir, staged),
            agent_priv_path(anchor_dir, staged),
        ] {
            if p.exists() {
                enforce_key_path_chain_secure(anchor_dir, &p)?;
                fs::remove_file(&p)
                    .with_context(|| format!("removing staged key file {}", p.display()))?;
            }
        }
    }
    let target_pub = agent_pub_path(anchor_dir, agent_id);
    let parent = target_pub
        .parent()
        .map_or_else(|| anchor_dir.to_path_buf(), Path::to_path_buf);
    enforce_key_path_chain_secure(anchor_dir, &target_pub)?;
    for entry in fs::read_dir(&parent).with_context(|| {
        format!(
            "reading anchor directory {} for temp cleanup",
            parent.display()
        )
    })? {
        let entry = entry.with_context(|| {
            format!(
                "iterating anchor directory {} for temp cleanup",
                parent.display()
            )
        })?;
        let name = entry.file_name();
        if let Some(s) = name.to_str()
            && s.starts_with(".recover-")
            && s.ends_with(".tmp")
        {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .with_context(|| format!("stat temp file {}", path.display()))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                bail!(
                    "refusing to delete non-regular temp entry {}",
                    path.display()
                );
            }
            enforce_key_path_chain_secure(anchor_dir, &path)?;
            fs::remove_file(&path)
                .with_context(|| format!("removing leftover temp file {}", path.display()))?;
        }
    }
    sync_dir(&parent)?;
    Ok(())
}

/// Combine the DB transaction result and the post-recovery funnel-restore
/// result so neither error is ever swallowed (C-F4 / S-F4, #10162).
pub(super) fn merge_commit_and_restore(
    commit_res: Result<()>,
    restore_res: Result<()>,
) -> Result<()> {
    match (commit_res, restore_res) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(restore_err)) => Err(restore_err),
        (Err(commit_err), Ok(())) => Err(commit_err),
        (Err(commit_err), Err(restore_err)) => Err(commit_err.context(format!(
            "also failed to restore post-recovery attestation funnel: {restore_err:#}"
        ))),
    }
}

/// Execute the guardian recovery rebind by consuming `checked` by value
/// (#10112 Option B, R-5, R-6, R-9, R-10, R-14).
///
/// # Errors
///
/// Rolls back all four DB writes on any Step-1 failure; on any Step-2/Step-3
/// failure an idempotent re-run converges cleanly.
pub fn execute_recovery_rebind(
    conn: &Connection,
    checked: RecoveryChecked<'_>,
) -> Result<RecoveryOutcome> {
    #[cfg(test)]
    {
        execute_recovery_rebind_with_fault(conn, checked, RecoveryFaultPoint::None)
    }
    #[cfg(not(test))]
    {
        execute_recovery_rebind_impl(conn, checked)
    }
}

struct RecoveryTxParams<'a> {
    agent_id: &'a str,
    anchor_dir: &'a Path,
    k_new_signing: &'a SigningKey,
    successor_pubkey_canonical: &'a str,
    ts_rfc: &'a str,
    record: &'a LineageRecord,
    quorum_blob: &'a [u8],
}

#[cfg(not(test))]
fn execute_recovery_rebind_impl(
    conn: &Connection,
    checked: RecoveryChecked<'_>,
) -> Result<RecoveryOutcome> {
    let RecoveryChecked {
        agent_id,
        anchor_dir,
        k_old_pub_bytes,
        k_new_signing,
        successor_pubkey_canonical,
        staged_key_label,
        ts_secs,
        ts_rfc,
        mode,
    } = checked;

    let mut post_commit_err: Option<anyhow::Error> = None;
    let (record, resumed_from_committed_db) = match mode {
        RecoveryMode::ResumeAnchor { record } => (record, true),
        RecoveryMode::Full {
            record,
            quorum_blob,
        } => {
            let tx_params = RecoveryTxParams {
                agent_id,
                anchor_dir,
                k_new_signing,
                successor_pubkey_canonical: &successor_pubkey_canonical,
                ts_rfc: &ts_rfc,
                record: &record,
                quorum_blob: &quorum_blob,
            };
            match commit_recovery_tx_with_restore(
                conn,
                &tx_params,
                || Ok(()),
                restore_post_recovery_funnel,
            )? {
                TxnCommitOutcome::Clean => {}
                TxnCommitOutcome::CommittedPostCommitFailed { error } => {
                    // #10141 / PR #10207 F2: DB commit is ALREADY DURABLE;
                    // complete the disk anchor swap so DB & anchor do not
                    // diverge, then surface `error` to the operator.
                    post_commit_err = Some(error);
                }
            }
            (record, false)
        }
    };

    let archived_pub =
        archive_public_key_idempotent_at(anchor_dir, agent_id, &k_old_pub_bytes, ts_secs)?;
    if let Some(parent) = archived_pub.parent() {
        sync_dir(parent)?;
    }
    let priv_path = agent_priv_path(anchor_dir, agent_id);
    atomic_write_in_anchor(anchor_dir, &priv_path, &k_new_signing.to_bytes(), 0o600)?;
    let new_pub = agent_pub_path(anchor_dir, agent_id);
    atomic_write_in_anchor(
        anchor_dir,
        &new_pub,
        &k_new_signing.verifying_key().to_bytes(),
        0o644,
    )?;
    cleanup_staged_and_temps(anchor_dir, agent_id, staged_key_label)?;
    let seal_res = advance_seal_after_recovery(conn, anchor_dir);
    if let Some(err) = post_commit_err {
        return Err(match seal_res {
            Ok(()) => err,
            Err(seal_err) => err.context(format!(
                "additionally failed to advance post-recovery seal: {seal_err:#}"
            )),
        });
    }
    seal_res?;

    Ok(RecoveryOutcome {
        record,
        archived_pub,
        new_pub,
        ts_secs,
        ts_rfc,
        resumed_from_committed_db,
    })
}

fn commit_recovery_tx_with_restore(
    conn: &Connection,
    tx_params: &RecoveryTxParams<'_>,
    before_commit_hook: impl FnOnce() -> Result<()>,
    restore_fn: impl FnOnce(&Connection) -> Result<()>,
) -> Result<TxnCommitOutcome> {
    let RecoveryTxParams {
        agent_id,
        anchor_dir,
        k_new_signing,
        successor_pubkey_canonical,
        ts_rfc,
        record,
        quorum_blob,
    } = *tx_params;
    // Step 1 (R-5, R-9, #10141): single IMMEDIATE SQLite transaction covering:
    //   (a) in-tx lineage_head consistency re-check (closes TOCTOU race),
    //   (b) TxnArmed::arm_for_recovery (verifies anchor vs lineage + signs unsigned cutovers + registers FixedAt K_new @ ts_rfc; disarms/rolls back on drop),
    //   (c) insert_agent_lineage_row (agent_lineage),
    //   (d) bind_agent_pubkey_no_tx_at (agent_pubkey_history append + _agents UPDATE -> fires row_attestations trigger under K_new @ ts_rfc),
    //   (e) signed_events witness append.
    let record_bytes = record.canonical_bytes()?;
    let witness_hash = record.witness_payload_hash()?;
    let write_txn = WriteTxn::begin(conn).context("execute_recovery_rebind: begin single tx")?;
    // #10141: verify under the open IMMEDIATE write lock that lineage_head
    // has not moved between `recovery_preconditions` and this transaction.
    match lineage_head(write_txn.conn(), agent_id)? {
        Some((head_rec, _))
            if record.epoch == head_rec.epoch + 1
                && record.predecessor_pubkey_b64 == head_rec.successor_pubkey_b64
                && record.prev_record_hash == head_rec.record_hash()? => {}
        Some((head_rec, _)) => {
            bail!(
                "{REFUSE_RECOVERY_REPLAY}: lineage head advanced to epoch {} before recovery commit",
                head_rec.epoch
            );
        }
        None => {
            bail!("no lineage enrolled for '{agent_id}' — nothing to recover");
        }
    }
    let armed = TxnArmed::arm_for_recovery(write_txn, agent_id, k_new_signing, anchor_dir, ts_rfc)?;
    let tx_res = (|| -> Result<()> {
        let tx_conn = armed.conn();
        insert_agent_lineage_row(tx_conn, record, quorum_blob, &record_bytes, ts_rfc)
            .context("execute_recovery_rebind: insert agent_lineage")?;

        let proof = PossessionProof::from_verified_guardian_recovery(
            agent_id,
            &record.predecessor_pubkey_b64,
            &record.successor_pubkey_b64,
        )?;
        let _ = bind_agent_pubkey_no_tx_at(
            tx_conn,
            agent_id,
            successor_pubkey_canonical,
            &proof,
            ts_rfc,
        )?;

        let witness = crate::signed_events::SignedEvent {
            id: uuid::Uuid::new_v4().to_string(),
            agent_id: agent_id.to_string(),
            event_type: lineage_witness_event_type(record.reason).to_string(),
            payload_hash: witness_hash,
            signature: Some(quorum_blob.to_vec()),
            attest_level: crate::models::AttestLevel::LineageSigned
                .as_str()
                .to_string(),
            timestamp: ts_rfc.to_string(),
            ..crate::signed_events::SignedEvent::default()
        };
        let anchor = crate::signed_events::append_signed_event_no_tx(tx_conn, &witness)
            .context("execute_recovery_rebind: witness append")?;
        escalation_deferral::defer_audit_anchor(tx_conn, anchor);
        before_commit_hook()?;
        Ok(())
    })();

    match tx_res {
        Ok(()) => armed.commit_with_restore(restore_fn),
        Err(e) => {
            let restore_res = armed.rollback_with_restore(restore_fn);
            merge_commit_and_restore(Err(e), restore_res).map(|()| TxnCommitOutcome::Clean)
        }
    }
}

/// R-7 / #10159: verify that `anchor`'s current and retired keys for `agent_id`
/// are backed exclusively by `verified: &VerifiedLineage` (built only by the
/// chain verifier).
///
/// # Errors
///
/// Returns [`REFUSE_ANCHOR_UNATTESTED_KEY_SWAP`] if `anchor`'s current key
/// disagrees with `verified.head_key` or if any retired key in `anchor` for
/// `agent_id` does not appear in `verified`.
pub fn verify_anchor_against_verified_lineage(
    anchor: &TrustAnchor,
    agent_id: &str,
    verified: &VerifiedLineage,
) -> Result<()> {
    let expected_key_id = key_id_of(&verified.head_key);
    let mut current_anchor_keys = Vec::new();
    let mut retired_anchor_keys = Vec::new();
    for (aid, kid, retired) in anchor.fingerprints() {
        if aid != agent_id {
            continue;
        }
        if retired {
            retired_anchor_keys.push(kid);
        } else {
            current_anchor_keys.push(kid);
        }
    }
    if current_anchor_keys.as_slice() != [expected_key_id.clone()] {
        bail!(
            "{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: anchor current key {current_anchor_keys:?} \
             does not match verified lineage head {expected_key_id} for '{agent_id}'"
        );
    }
    for retired_kid in retired_anchor_keys {
        if !verified.contains_key_id(&retired_kid) {
            bail!(
                "{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: anchor retired key {retired_kid} \
                 is not in verified lineage for '{agent_id}'"
            );
        }
    }
    Ok(())
}

/// R-7: verify that the current (unretired) key for `agent_id` in `anchor` is
/// backed by the agent's quorum-verified lineage head. Swapping `<agent>.pub`
/// in the anchor directory without a quorum-verified recovery (or rotation)
/// lineage record is refused with [`REFUSE_ANCHOR_UNATTESTED_KEY_SWAP`].
///
/// # Errors
///
/// Returns an error if the lineage chain is missing/invalid (including an
/// unverified recovery quorum) or if the anchor's current key disagrees with
/// the verified lineage head.
pub fn verify_anchor_against_lineage(
    conn: &Connection,
    anchor: &TrustAnchor,
    agent_id: &str,
) -> Result<()> {
    if read_lineage(conn, agent_id)?.is_empty() {
        bail!("{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: no lineage enrolled for '{agent_id}'");
    }
    let verified = verify_agent_lineage(conn, agent_id)?.map_err(|e| {
        anyhow::anyhow!("{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: lineage verification failed: {e}")
    })?;
    verify_anchor_against_verified_lineage(anchor, agent_id, &verified)
}

/// R-7 / #10160: production store-wide anchor-vs-lineage check returning every
/// defect (used by `row_attest::sqlite::verify_inner` so `verify_sqlite`,
/// `verify_sqlite_with`, `audit verify-rows`, and doctor fail closed on any
/// bare anchor swap, whether or not `agent_lineage` was enrolled).
pub fn verify_anchor_against_lineage_for_store_defects(
    conn: &Connection,
    anchor: &TrustAnchor,
) -> Result<Vec<String>> {
    let mut by_agent: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();
    for (aid, kid, retired) in anchor.fingerprints() {
        let entry = by_agent.entry(aid).or_default();
        if retired {
            entry.1.push(kid);
        } else {
            entry.0.push(kid);
        }
    }
    let mut defects = Vec::new();
    for (agent_id, (current_keys, retired_keys)) in by_agent {
        if !read_lineage(conn, &agent_id)?.is_empty() {
            match verify_agent_lineage(conn, &agent_id)? {
                Ok(verified) => {
                    if let Err(err) =
                        verify_anchor_against_verified_lineage(anchor, &agent_id, &verified)
                    {
                        defects.push(format!("{err:#}"));
                    }
                }
                Err(err) => {
                    defects.push(format!(
                        "{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: lineage verification failed for '{agent_id}': {err}"
                    ));
                }
            }
            continue;
        }
        // Agent has zero enrolled `agent_lineage` rows.
        // Any retired archive `<agent>.pub.<ts>` in the anchor without a
        // lineage record is a bare key swap (refused fail-closed).
        if !retired_keys.is_empty() {
            defects.push(format!(
                "{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: anchor holds retired key(s) {retired_keys:?} \
                 for '{agent_id}' with no enrolled lineage"
            ));
            continue;
        }
        // If the agent is bound in `_agents`, the sole current anchor key must
        // match the bound key (catches in-place `<agent>.pub` overwrite).
        if let Some(bound_b64) = agent_pubkey(conn, &agent_id)? {
            match decode_public_base64(&bound_b64) {
                Ok(bound_vk) => {
                    let bound_kid = key_id_of(&bound_vk);
                    if current_keys.as_slice() != [bound_kid.clone()] {
                        defects.push(format!(
                            "{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: anchor current key {current_keys:?} \
                             disagrees with bound key {bound_kid} for '{agent_id}'"
                        ));
                    }
                }
                Err(err) => {
                    defects.push(format!(
                        "{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: bound key for '{agent_id}' is undecodable: {err:#}"
                    ));
                }
            }
        }
    }
    Ok(defects)
}

/// R-7 / #10160: fail-closed wrapper of [`verify_anchor_against_lineage_for_store_defects`]
/// for production arming entry points (`arm`, `arm_with_key`, `arm_for_recovery_in_tx`).
pub fn verify_anchor_against_lineage_for_store(
    conn: &Connection,
    anchor: &TrustAnchor,
) -> Result<()> {
    let defects = verify_anchor_against_lineage_for_store_defects(conn, anchor)?;
    if let Some(first) = defects.first() {
        bail!("{first}");
    }
    Ok(())
}

/// R-7 + R-12 snapshot verifier: checks that every key that ACTUALLY signed an
/// attestation in a backup snapshot is backed by the snapshot's verified
/// lineage (or bound key when no lineage is enrolled), so a pre-recovery backup
/// whose rows are all signed by archived `K_old` verifies cleanly under the
/// post-recovery anchor while any snapshot containing rows signed by an
/// unattested swapped key is refused.
pub fn verify_snapshot_signers_against_lineage(
    conn: &Connection,
    anchor: &TrustAnchor,
) -> Result<Vec<String>> {
    let mut signed_keys_by_agent: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut stmt = conn.prepare(
        "SELECT DISTINCT agent_id, key_id FROM row_attestations \
         WHERE signature IS NOT NULL AND agent_id != '' AND key_id != ''",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    for row in rows {
        let (aid, kid) = row?;
        signed_keys_by_agent.entry(aid).or_default().insert(kid);
    }
    let anchor_keys: BTreeSet<(String, String)> = anchor
        .fingerprints()
        .into_iter()
        .map(|(aid, kid, _)| (aid, kid))
        .collect();
    let mut defects = Vec::new();
    for (agent_id, key_ids) in &signed_keys_by_agent {
        if !read_lineage(conn, agent_id)?.is_empty() {
            match verify_agent_lineage(conn, agent_id)? {
                Ok(verified) => {
                    for kid in key_ids {
                        if !verified.contains_key_id(kid)
                            || !anchor_keys.contains(&(agent_id.clone(), kid.clone()))
                        {
                            defects.push(format!(
                                "{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: snapshot signer {kid} \
                                 for '{agent_id}' is not in verified lineage"
                            ));
                        }
                    }
                }
                Err(err) => {
                    defects.push(format!(
                        "{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: snapshot lineage verification failed for '{agent_id}': {err}"
                    ));
                }
            }
        } else if memories_has_agent_registry(conn)
            && let Some(bound_b64) = agent_pubkey(conn, agent_id)?
        {
            match decode_public_base64(&bound_b64) {
                Ok(bound_vk) => {
                    let bound_kid = key_id_of(&bound_vk);
                    for kid in key_ids {
                        if kid.as_str() != bound_kid {
                            defects.push(format!(
                                "{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: snapshot signer {kid} \
                                 disagrees with bound key {bound_kid} for '{agent_id}'"
                            ));
                        }
                    }
                }
                Err(err) => {
                    defects.push(format!(
                        "{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: snapshot bound key for '{agent_id}' is undecodable: {err:#}"
                    ));
                }
            }
        }
    }
    Ok(defects)
}

/// True on any real `ai-memory` store whose `memories` table carries the
/// `namespace` column used by the `_agents` registry; false only on synthetic
/// unit-test fixtures that construct a minimal `memories` table without
/// `namespace` (e.g. `seal_cost_10116_tests`).
fn memories_has_agent_registry(conn: &Connection) -> bool {
    conn.prepare("SELECT 1 FROM pragma_table_info('memories') WHERE name = 'namespace'")
        .and_then(|mut s| s.exists([]))
        .unwrap_or(false)
}

/// Fault-injection hook points proving crash order + idempotent convergence
/// (R-6). Private `#[cfg(test)]` only (C-F13 / S-F3, #10161).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RecoveryFaultPoint {
    None,
    BeforeDbCommit,
    AfterDbCommitBeforeArchive,
    AfterArchiveBeforePrivInstall,
    AfterPrivInstallBeforePubInstall,
    AfterPubInstallBeforeStagedCleanup,
    AfterPubInstallBeforeSealAdvance,
    RestoreFunnelFailure,
}

#[cfg(test)]
pub(super) fn execute_recovery_rebind_with_fault(
    conn: &Connection,
    checked: RecoveryChecked<'_>,
    fault: RecoveryFaultPoint,
) -> Result<RecoveryOutcome> {
    let RecoveryChecked {
        agent_id,
        anchor_dir,
        k_old_pub_bytes,
        k_new_signing,
        successor_pubkey_canonical,
        staged_key_label,
        ts_secs,
        ts_rfc,
        mode,
    } = checked;

    let mut post_commit_err: Option<anyhow::Error> = None;
    let (record, resumed_from_committed_db) = match mode {
        RecoveryMode::ResumeAnchor { record } => (record, true),
        RecoveryMode::Full {
            record,
            quorum_blob,
        } => {
            let tx_params = RecoveryTxParams {
                agent_id,
                anchor_dir,
                k_new_signing,
                successor_pubkey_canonical: &successor_pubkey_canonical,
                ts_rfc: &ts_rfc,
                record: &record,
                quorum_blob: &quorum_blob,
            };
            let before_commit = || -> Result<()> {
                if fault == RecoveryFaultPoint::BeforeDbCommit {
                    bail!("injected fault: BeforeDbCommit");
                }
                Ok(())
            };
            let restore = |c: &Connection| -> Result<()> {
                if fault == RecoveryFaultPoint::RestoreFunnelFailure {
                    bail!("injected fault: RestoreFunnelFailure");
                }
                restore_post_recovery_funnel(c)
            };
            match commit_recovery_tx_with_restore(conn, &tx_params, before_commit, restore)? {
                TxnCommitOutcome::Clean => {}
                TxnCommitOutcome::CommittedPostCommitFailed { error } => {
                    post_commit_err = Some(error);
                }
            }
            (record, false)
        }
    };

    if fault == RecoveryFaultPoint::AfterDbCommitBeforeArchive {
        bail!("injected fault: AfterDbCommitBeforeArchive");
    }

    let archived_pub =
        archive_public_key_idempotent_at(anchor_dir, agent_id, &k_old_pub_bytes, ts_secs)?;
    if let Some(parent) = archived_pub.parent() {
        sync_dir(parent)?;
    }
    if fault == RecoveryFaultPoint::AfterArchiveBeforePrivInstall {
        bail!("injected fault: AfterArchiveBeforePrivInstall");
    }

    let priv_path = agent_priv_path(anchor_dir, agent_id);
    atomic_write_in_anchor(anchor_dir, &priv_path, &k_new_signing.to_bytes(), 0o600)?;
    if fault == RecoveryFaultPoint::AfterPrivInstallBeforePubInstall {
        bail!("injected fault: AfterPrivInstallBeforePubInstall");
    }

    let new_pub = agent_pub_path(anchor_dir, agent_id);
    atomic_write_in_anchor(
        anchor_dir,
        &new_pub,
        &k_new_signing.verifying_key().to_bytes(),
        0o644,
    )?;
    if fault == RecoveryFaultPoint::AfterPubInstallBeforeStagedCleanup {
        bail!("injected fault: AfterPubInstallBeforeStagedCleanup");
    }

    cleanup_staged_and_temps(anchor_dir, agent_id, staged_key_label)?;
    if fault == RecoveryFaultPoint::AfterPubInstallBeforeSealAdvance {
        bail!("injected fault: AfterPubInstallBeforeSealAdvance");
    }

    let seal_res = advance_seal_after_recovery(conn, anchor_dir);
    if let Some(err) = post_commit_err {
        return Err(match seal_res {
            Ok(()) => err,
            Err(seal_err) => err.context(format!(
                "additionally failed to advance post-recovery seal: {seal_err:#}"
            )),
        });
    }
    seal_res?;

    Ok(RecoveryOutcome {
        record,
        archived_pub,
        new_pub,
        ts_secs,
        ts_rfc,
        resumed_from_committed_db,
    })
}

#[cfg(test)]
mod execute_verify_tests {
    use super::*;
    use crate::db;
    use crate::identity::keypair;
    use crate::identity::lineage::LineageRecord;
    use std::os::unix::fs::PermissionsExt as _;

    fn scratch_dir() -> tempfile::TempDir {
        let base = std::env::var_os("TMPDIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        tempfile::tempdir_in(base).expect("disk-backed tempdir")
    }

    fn make_anchor_dir(root: &Path) -> std::path::PathBuf {
        let dir = root.join("anchor");
        fs::create_dir_all(&dir).expect("mkdir anchor");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        dir
    }

    fn load_anchor(dir: &Path) -> TrustAnchor {
        match crate::storage::row_attest::anchor::TrustAnchor::load_dir(dir) {
            crate::storage::row_attest::anchor::AnchorLoad::Anchored(a) => a,
            crate::storage::row_attest::anchor::AnchorLoad::Unanchored(why) => {
                panic!("expected anchored dir, got unanchored: {why}")
            }
        }
    }

    #[test]
    fn merge_commit_and_restore_covers_all_four_arms() {
        assert!(merge_commit_and_restore(Ok(()), Ok(())).is_ok());
        assert!(
            merge_commit_and_restore(Ok(()), Err(anyhow::anyhow!("restore fail")))
                .unwrap_err()
                .to_string()
                .contains("restore fail")
        );
        assert!(
            merge_commit_and_restore(Err(anyhow::anyhow!("commit fail")), Ok(()))
                .unwrap_err()
                .to_string()
                .contains("commit fail")
        );
        let both = merge_commit_and_restore(
            Err(anyhow::anyhow!("commit fail")),
            Err(anyhow::anyhow!("restore fail")),
        )
        .unwrap_err();
        assert!(format!("{both:#}").contains("restore fail"));
        assert!(format!("{both:#}").contains("commit fail"));
    }

    #[test]
    fn cleanup_staged_and_temps_removes_staged_and_tmp_and_refuses_symlink() {
        let tmp = scratch_dir();
        let anchor_dir = make_anchor_dir(tmp.path());
        let kp = keypair::generate("ai:rec-agent").expect("kp");
        keypair::save(&kp, &anchor_dir).expect("save kp");
        let staged = keypair::generate("ai:staged-agent").expect("staged");
        keypair::save(&staged, &anchor_dir).expect("save staged");

        // Regular .recover-*.tmp file should be removed alongside staged key files.
        let leftover = anchor_dir.join(".recover-12345.tmp");
        let _ = crate::storage::snapshot_file::write_replacing(
            &leftover,
            "test leftover temp",
            b"leftover",
        )
        .expect("write leftover");

        cleanup_staged_and_temps(&anchor_dir, "ai:rec-agent", Some("ai:staged-agent"))
            .expect("cleanup ok");
        assert!(!leftover.exists());
        assert!(!agent_pub_path(&anchor_dir, "ai:staged-agent").exists());
        assert!(!agent_priv_path(&anchor_dir, "ai:staged-agent").exists());

        // Symlink named .recover-link.tmp must be refused fail-closed.
        let target = anchor_dir.join("real-target");
        let _ =
            crate::storage::snapshot_file::write_replacing(&target, "test real target", b"keep")
                .expect("write target");
        let sym = anchor_dir.join(".recover-link.tmp");
        std::os::unix::fs::symlink(&target, &sym).expect("symlink");
        let err = cleanup_staged_and_temps(&anchor_dir, "ai:rec-agent", None)
            .expect_err("symlink temp must be refused");
        assert!(err.to_string().contains("non-regular temp entry"));
        assert!(target.exists());
    }

    #[test]
    fn verify_anchor_and_snapshot_signers_cover_enrolled_unenrolled_and_defects() {
        let tmp = scratch_dir();
        let db_path = tmp.path().join("verify.db");
        let anchor_dir = make_anchor_dir(tmp.path());
        let conn = db::open(&db_path).expect("open db");

        // 1. Agent with bound key, no lineage -> matching anchor passes; swapped anchor defects.
        let agent_a = "ai:bound-only";
        let kp_a = keypair::generate(agent_a).expect("kp_a");
        let kp_swap = keypair::generate(agent_a).expect("kp_swap");
        keypair::save(&kp_a, &anchor_dir).expect("save kp_a");
        db::register_agent(&conn, agent_a, "ai:admin", &[]).expect("reg a");
        db::bind_agent_pubkey_with_keypair(&conn, agent_a, &kp_a).expect("bind a");

        let anchor_ok = load_anchor(&anchor_dir);
        assert!(
            verify_anchor_against_lineage(&conn, &anchor_ok, agent_a)
                .unwrap_err()
                .to_string()
                .contains("no lineage enrolled")
        );
        verify_anchor_against_lineage_for_store(&conn, &anchor_ok).expect("bound match ok");

        // Snapshot signers with bound key: matching key_id -> no defects; mismatched -> defect.
        let kid_a = key_id_of(&kp_a.public);
        let kid_swap = key_id_of(&kp_swap.public);
        conn.execute(
            "INSERT INTO row_attestations (table_name, row_key, seq, op, row_digest, prior_digest, \
             agent_id, key_id, attested_at, format_version, covered_columns, store_id, table_seq, \
             table_acc, signature, attestation_digest) \
             VALUES ('memories', X'01', 1, 'insert', X'01', X'', ?1, ?2, '2026-06-01T00:00:00Z', 1, '', 's', 1, X'', X'01', X'')",
            rusqlite::params![agent_a, &kid_a],
        )
        .expect("insert attest ok");
        assert!(
            verify_snapshot_signers_against_lineage(&conn, &anchor_ok)
                .expect("snap ok")
                .is_empty()
        );
        conn.execute(
            "INSERT INTO row_attestations (table_name, row_key, seq, op, row_digest, prior_digest, \
             agent_id, key_id, attested_at, format_version, covered_columns, store_id, table_seq, \
             table_acc, signature, attestation_digest) \
             VALUES ('memories', X'02', 2, 'insert', X'02', X'', ?1, ?2, '2026-06-01T00:00:00Z', 1, '', 's', 2, X'', X'01', X'')",
            rusqlite::params![agent_a, &kid_swap],
        )
        .expect("insert attest bad");
        let snap_defects =
            verify_snapshot_signers_against_lineage(&conn, &anchor_ok).expect("snap defects");
        assert!(!snap_defects.is_empty());

        // Overwrite anchor pubkey with swapped key -> store defect.
        keypair::save(&kp_swap, &anchor_dir).expect("overwrite with swapped");
        let anchor_swapped = load_anchor(&anchor_dir);
        let store_err = verify_anchor_against_lineage_for_store(&conn, &anchor_swapped)
            .expect_err("swapped key must fail");
        assert!(store_err.to_string().contains("disagrees with bound key"));

        // Archive a retired key for an unenrolled agent -> bare retired-key swap defect.
        let _ = archive_public_key_idempotent_at(
            &anchor_dir,
            agent_a,
            &kp_a.public.to_bytes(),
            1_700_000_000,
        )
        .expect("archive retired");
        let anchor_retired = load_anchor(&anchor_dir);
        let retired_defects =
            verify_anchor_against_lineage_for_store_defects(&conn, &anchor_retired)
                .expect("retired defects");
        assert!(retired_defects.iter().any(|d| d.contains("retired key(s)")));

        // 2. Enrolled agent with valid genesis lineage -> verified ok, then retired-unknown defect,
        //    then snapshot signer checks with enrolled lineage.
        let anchor_dir2 = make_anchor_dir(&tmp.path().join("sub2"));
        let agent_b = "ai:lineage-agent";
        let kp_b = keypair::generate(agent_b).expect("kp_b");
        let kp_rogue = keypair::generate(agent_b).expect("kp_rogue");
        keypair::save(&kp_b, &anchor_dir2).expect("save kp_b");
        db::register_agent(&conn, agent_b, "ai:admin", &[]).expect("reg b");
        db::bind_agent_pubkey_with_keypair(&conn, agent_b, &kp_b).expect("bind b");
        let genesis = LineageRecord::genesis(
            agent_b,
            &kp_b.public_base64(),
            None,
            "2026-06-01T00:00:00+00:00",
        );
        let genesis_sig = crate::identity::sign::sign_succession(&kp_b, &genesis.to_signable())
            .expect("sign genesis");
        db::append_lineage_record(&conn, agent_b, &genesis, &genesis_sig)
            .expect("append genesis with witness");

        let anchor2_ok = load_anchor(&anchor_dir2);
        verify_anchor_against_lineage(&conn, &anchor2_ok, agent_b).expect("lineage matches anchor");
        verify_anchor_against_lineage_for_store(&conn, &anchor2_ok).expect("store lineage ok");

        // Snapshot signer check with enrolled lineage: valid key ok, rogue key defect.
        let kid_b = key_id_of(&kp_b.public);
        let kid_rogue = key_id_of(&kp_rogue.public);
        conn.execute("DELETE FROM row_attestations", [])
            .expect("clear row_attestations");
        conn.execute(
            "INSERT INTO row_attestations (table_name, row_key, seq, op, row_digest, prior_digest, \
             agent_id, key_id, attested_at, format_version, covered_columns, store_id, table_seq, \
             table_acc, signature, attestation_digest) \
             VALUES ('memories', X'03', 3, 'insert', X'03', X'', ?1, ?2, '2026-06-01T00:00:00Z', 1, '', 's', 3, X'', X'01', X'')",
            rusqlite::params![agent_b, &kid_b],
        )
        .expect("insert b1");
        assert!(
            verify_snapshot_signers_against_lineage(&conn, &anchor2_ok)
                .expect("b1 ok")
                .is_empty()
        );
        conn.execute(
            "INSERT INTO row_attestations (table_name, row_key, seq, op, row_digest, prior_digest, \
             agent_id, key_id, attested_at, format_version, covered_columns, store_id, table_seq, \
             table_acc, signature, attestation_digest) \
             VALUES ('memories', X'04', 4, 'insert', X'04', X'', ?1, ?2, '2026-06-01T00:00:00Z', 1, '', 's', 4, X'', X'01', X'')",
            rusqlite::params![agent_b, &kid_rogue],
        )
        .expect("insert b2");
        let b_defects =
            verify_snapshot_signers_against_lineage(&conn, &anchor2_ok).expect("b2 defect");
        assert!(
            b_defects
                .iter()
                .any(|d| d.contains("not in verified lineage"))
        );

        // Add an unattested retired key into anchor_dir2 -> fails verify_anchor_against_lineage
        let _ = archive_public_key_idempotent_at(
            &anchor_dir2,
            agent_b,
            &kp_rogue.public.to_bytes(),
            1_700_000_001,
        )
        .expect("archive rogue");
        let anchor2_rogue_retired = load_anchor(&anchor_dir2);
        let err_retired = verify_anchor_against_lineage(&conn, &anchor2_rogue_retired, agent_b)
            .expect_err("rogue retired key must fail");
        assert!(err_retired.to_string().contains("not in verified lineage"));
        let store_defects2 =
            verify_anchor_against_lineage_for_store_defects(&conn, &anchor2_rogue_retired)
                .expect("store defects 2");
        assert!(!store_defects2.is_empty());

        // Minimal synthetic DB without namespace column -> memories_has_agent_registry false.
        let minimal = db::open(Path::new(":memory:")).expect("mem");
        minimal
            .execute_batch("DROP TABLE memories; CREATE TABLE memories (id TEXT PRIMARY KEY);")
            .expect("create minimal memories");
        assert!(!memories_has_agent_registry(&minimal));
        assert!(memories_has_agent_registry(&conn));
    }
}
