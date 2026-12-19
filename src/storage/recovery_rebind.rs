// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10112 (Option B, 3-agent vote `V1-RECOVER-REBIND-ATTEST` R-1..R-15) —
//! armed guardian-recovery key rebind with single-transaction DB commit,
//! atomic staged+fsynced anchor swap, idempotent crash recovery, and
//! `#10040`-byte-identical row attestation signed by `K_new`.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{PUBLIC_KEY_LENGTH, SigningKey, VerifyingKey};
use rusqlite::{Connection, OptionalExtension as _, params};

use super::row_attest::anchor::{AnchorLoad, TrustAnchor};
use super::row_attest::sqlite::{
    REFUSE_ANCHOR_UNATTESTED_KEY_SWAP, REFUSE_RECOVERY_KEY_MISMATCH, REFUSE_RECOVERY_MISSING_PRIV,
    REFUSE_RECOVERY_QUORUM_DRIFT, REFUSE_RECOVERY_REPLAY, REFUSE_RECOVERY_VERIFY_ONLY,
    seal_is_current, was_armed_with,
};
use super::{agent_pubkey, lineage_witness_hashes, read_lineage, verify_agent_lineage_with_policy};
use crate::identity::keypair::{
    self, agent_priv_path, agent_pub_path, canonical_history_contains, canonical_public_base64,
    decode_public_base64, enforce_key_path_chain_secure, find_existing_archived_public_key_at,
};
use crate::identity::lineage::{
    LineageReason, LineageRecord, RecoveryAttestation, RecoveryPolicy, VerifiedLineage,
    encode_recovery_quorum, verify_recovery_record,
};
use crate::validate;

mod execute_and_verify;

pub use self::execute_and_verify::{
    execute_recovery_rebind, verify_anchor_against_lineage, verify_anchor_against_verified_lineage,
};
pub(crate) use self::execute_and_verify::{
    verify_anchor_against_lineage_for_store, verify_anchor_against_lineage_for_store_defects,
    verify_snapshot_signers_against_lineage,
};

/// Error prefix when the existing lineage chain fails verification before recovery.
const ERR_UNVERIFIED_LINEAGE_CHAIN: &str = "refusing recovery on unverified lineage chain";

/// Recovery-path lineage verification (#10159 S-F1 + #1831): verifies the
/// full lineage chain, witnesses, and guardian policy into a
/// [`VerifiedLineage`]. When `metadata.agent_pubkey` is `None` because the
/// compromised key was explicitly revoked via `revoke_agent_pubkey`, falls
/// back to the latest closed `agent_pubkey_history` row so guardian recovery
/// can proceed on a revoked identity while still failing closed on any
/// mismatched or missing key.
pub(crate) fn verify_agent_lineage_for_recovery(
    conn: &Connection,
    agent_id: &str,
    recovery_policy: &RecoveryPolicy,
) -> Result<std::result::Result<VerifiedLineage, crate::identity::lineage::LineageError>> {
    let records = read_lineage(conn, agent_id)?;
    let witnesses = lineage_witness_hashes(conn, agent_id)?;
    let bound = match agent_pubkey(conn, agent_id)? {
        Some(active) => Some(active),
        None => conn
            .query_row(
                "SELECT pubkey_b64 FROM agent_pubkey_history
                 WHERE agent_id = ?1 AND superseded_at IS NOT NULL
                 ORDER BY version DESC LIMIT 1",
                params![agent_id],
                |r| r.get::<_, String>(0),
            )
            .optional()?,
    };
    Ok(crate::identity::lineage::verify_lineage_with_recovery(
        &records,
        &witnesses,
        bound.as_deref(),
        Some(recovery_policy),
    ))
}
/// Error prefix when a freshly built recovery record fails verification before commit.
const ERR_UNVERIFIABLE_RECOVERY_RECORD: &str = "refusing to persist unverifiable recovery record";

/// Arm posture supplied to [`recovery_preconditions`] (#10112 Option B, R-4, R-8).
pub enum RecoveryArm<'a> {
    /// Signing arm holding the recovering agent's fresh `K_new` private key.
    Signing(&'a SigningKey),
    /// Verify-only arm (no private key signing authority) — always refused (R-8).
    VerifyOnly,
    /// No `K_new` private key is present in the key directory — refused (R-8).
    MissingPrivateKey,
}

/// Inputs for a guardian-quorum key recovery (#10112).
pub struct RecoveryRequest<'a> {
    /// Agent identifier whose lost head key is being recovered.
    pub agent_id: &'a str,
    /// `--successor-pubkey` (R-4: must equal both the guardian-signed key and
    /// the signing arm's `K_new` public key).
    pub successor_pubkey_b64: &'a str,
    /// Collected M-of-N guardian attestations over the recovery record.
    pub quorum: &'a [RecoveryAttestation],
    /// Optional witness sequence high-water mark for recovery-as-revocation.
    pub suspected_compromise_from_seq: Option<u64>,
    /// Optional updated cold recovery public key commitment.
    pub recovery_pubkey_b64: Option<&'a str>,
    /// Exact RFC3339 `not_before` echoed from `recover-prepare`.
    pub not_before: &'a str,
    /// Optional staged key label inside `anchor_dir` whose `.{pub,priv}` holds
    /// `K_new` prior to installation as `<agent_id>.{pub,priv}`.
    pub staged_key_label: Option<&'a str>,
}

/// Outcome of a completed recovery rebind (#10112).
#[derive(Debug, Clone)]
pub struct RecoveryOutcome {
    /// Persisted (or resumed) `LineageRecord`.
    pub record: LineageRecord,
    /// Path where retired `K_old` public key was archived (`<agent>.pub.<ts>`).
    pub archived_pub: PathBuf,
    /// Path where active `K_new` public key was installed (`<agent>.pub`).
    pub new_pub: PathBuf,
    /// Shared handoff timestamp in Unix seconds (R-9).
    pub ts_secs: i64,
    /// Shared handoff timestamp in canonical RFC3339 (R-9).
    pub ts_rfc: String,
    /// `true` when this run converged an interrupted post-commit anchor swap (R-6).
    pub resumed_from_committed_db: bool,
}

pub(super) enum RecoveryMode {
    Full {
        record: LineageRecord,
        quorum_blob: Vec<u8>,
    },
    ResumeAnchor {
        record: LineageRecord,
    },
}

/// Proof value returned by [`recovery_preconditions`] (#10112, CBC-03, CBC-05).
///
/// Private fields (and no `Clone`, `Copy`, or `Debug` — protecting `k_new_signing`
/// per R-14) guarantee that [`execute_recovery_rebind`] is reachable ONLY after:
/// 1. Full lineage chain verification produced a [`VerifiedLineage`] (#10159);
/// 2. Guardian M-of-N signatures verified against the committed quorum FIRST (R-1, R-2, R-3);
/// 3. `--successor-pubkey` equals both the guardian-signed key and the signing arm's `K_new` (R-4);
/// 4. The arm holds `K_new.priv` (verify-only and missing-priv refused preflight, R-8);
/// 5. Replay of an already-converged recovery or epoch/key reuse is refused (R-9).
#[must_use = "a RecoveryChecked proof must be consumed by execute_recovery_rebind"]
pub struct RecoveryChecked<'a> {
    pub(super) agent_id: &'a str,
    pub(super) anchor_dir: &'a Path,
    pub(super) k_old_pub_bytes: [u8; PUBLIC_KEY_LENGTH],
    pub(super) k_new_signing: &'a SigningKey,
    pub(super) successor_pubkey_canonical: String,
    pub(super) staged_key_label: Option<&'a str>,
    pub(super) ts_secs: i64,
    pub(super) ts_rfc: String,
    pub(super) mode: RecoveryMode,
}

/// Resolve the committed `(guardian_set_id, recovery_threshold)` for a new
/// recovery record per R-2 (#10112) and #10159: takes [`VerifiedLineage`] by
/// reference so raw unverified `agent_lineage` rows can never compile as a
/// quorum source.
pub(crate) fn resolve_committed_quorum(
    verified: &VerifiedLineage,
    policy: &RecoveryPolicy,
) -> Result<(Vec<u8>, u64)> {
    if let Some((prior_gid, prior_thr)) = verified.committed_quorum() {
        if policy.guardian_set_id().as_slice() != prior_gid {
            bail!("{REFUSE_RECOVERY_QUORUM_DRIFT}");
        }
        return Ok((prior_gid.to_vec(), prior_thr));
    }
    let threshold = policy.threshold.ok_or_else(|| {
        anyhow::anyhow!(
            "cannot mint a recovery record — AI_MEMORY_RECOVERY_THRESHOLD is unset; \
             set an explicit M-of-N threshold (a key-takeover primitive never defaults to 1)"
        )
    })?;
    let threshold_u64 = u64::try_from(threshold).context("recovery threshold exceeds u64 range")?;
    Ok((policy.guardian_set_id(), threshold_u64))
}

/// Single shared `INSERT INTO agent_lineage` helper (C-F7 / C-F4 / C-F8) with
/// checked integer conversions — called by both `storage::append_lineage_record`
/// and `execute_recovery_rebind`.
pub(crate) fn insert_agent_lineage_row(
    conn: &Connection,
    record: &LineageRecord,
    signature: &[u8],
    record_bytes: &[u8],
    created_at: &str,
) -> Result<()> {
    let epoch_i64 = i64::try_from(record.epoch).context("lineage epoch exceeds i64")?;
    let compromise_i64 = record
        .suspected_compromise_from_seq
        .map(|s| i64::try_from(s).context("suspected_compromise_from_seq exceeds i64"))
        .transpose()?;
    let threshold_i64 = record
        .recovery_threshold
        .map(|m| i64::try_from(m).context("recovery_threshold exceeds i64"))
        .transpose()?;
    conn.execute(
        "INSERT INTO agent_lineage \
            (agent_id, epoch, reason, predecessor_pubkey, successor_pubkey, \
             recovery_pubkey, not_before, prev_record_hash, signature, \
             record_bytes, created_at, custody_class, suspected_compromise_from_seq, \
             guardian_set_id, recovery_threshold) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            record.agent_id,
            epoch_i64,
            record.reason.as_str(),
            record.predecessor_pubkey_b64,
            record.successor_pubkey_b64,
            record.recovery_pubkey_b64,
            record.not_before,
            record.prev_record_hash,
            signature,
            record_bytes,
            created_at,
            record.custody_class.as_str(),
            compromise_i64,
            record.guardian_set_id.as_deref(),
            threshold_i64,
        ],
    )
    .context("insert agent_lineage row (duplicate epoch is refused by the C5 PK)")?;
    Ok(())
}

fn format_recovery_ts(dt: DateTime<Utc>) -> String {
    // Canonical `+00:00` form matching `WriteClock::canonical()` / `canonical_rfc3339`
    // so `_agents.updated_at` survives Portability v2 export -> import byte-identically (#9944).
    dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, false)
}

fn parse_floor_ts(raw: &str, column: &str) -> Result<DateTime<Utc>> {
    let parsed = DateTime::parse_from_rfc3339(raw)
        .with_context(|| format!("refusing recovery: malformed {column} timestamp {raw:?}"))?;
    Ok(parsed.with_timezone(&Utc))
}

fn pick_recovery_timestamp(conn: &Connection, agent_id: &str) -> Result<(i64, String)> {
    let latest_hist: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT bound_at, superseded_at FROM agent_pubkey_history
             WHERE agent_id = ?1 ORDER BY version DESC LIMIT 1",
            params![agent_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let latest_att: Option<String> = conn
        .query_row(
            "SELECT attested_at FROM row_attestations
             WHERE signature IS NOT NULL ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;

    let mut ts = Utc::now();
    if let Some((bound_s, sup_s)) = latest_hist {
        let bound_utc = parse_floor_ts(&bound_s, "agent_pubkey_history.bound_at")?;
        if ts <= bound_utc {
            ts = bound_utc + Duration::microseconds(1);
        }
        if let Some(sup_s) = sup_s {
            let sup_utc = parse_floor_ts(&sup_s, "agent_pubkey_history.superseded_at")?;
            if ts < sup_utc {
                ts = sup_utc;
            }
        }
    }
    if let Some(att_s) = latest_att {
        let att_utc = parse_floor_ts(&att_s, "row_attestations.attested_at")?;
        if ts < att_utc {
            ts = att_utc;
        }
    }
    Ok((ts.timestamp(), format_recovery_ts(ts)))
}

fn anchor_and_seal_converged(
    conn: &Connection,
    anchor_dir: &Path,
    agent_id: &str,
    k_old_bytes: &[u8; PUBLIC_KEY_LENGTH],
    k_new_verifying: &VerifyingKey,
    ts_secs: i64,
    staged_key_label: Option<&str>,
) -> Result<bool> {
    let pub_path = agent_pub_path(anchor_dir, agent_id);
    let pub_ok = match fs::read(&pub_path) {
        Ok(bytes) => bytes.as_slice() == k_new_verifying.as_bytes().as_slice(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "reading active public key {} during convergence check",
                    pub_path.display()
                )
            });
        }
    };
    if !pub_ok {
        return Ok(false);
    }
    let priv_path = agent_priv_path(anchor_dir, agent_id);
    if !priv_path.exists() {
        return Ok(false);
    }
    let loaded = keypair::load(agent_id, anchor_dir).with_context(|| {
        format!("loading keypair for '{agent_id}' during recovery convergence check")
    })?;
    let priv_ok = loaded
        .private
        .is_some_and(|sk| sk.verifying_key() == *k_new_verifying);
    if !priv_ok {
        return Ok(false);
    }
    if find_existing_archived_public_key_at(anchor_dir, agent_id, k_old_bytes, ts_secs)?.is_none() {
        return Ok(false);
    }
    if let Some(staged) = staged_key_label
        && staged != agent_id
        && (agent_pub_path(anchor_dir, staged).exists()
            || agent_priv_path(anchor_dir, staged).exists())
    {
        return Ok(false);
    }
    match TrustAnchor::load_dir(anchor_dir) {
        AnchorLoad::Anchored(_) => {}
        AnchorLoad::Unanchored(why) => {
            bail!(
                "refusing recovery convergence check on unusable anchor {}: {why}",
                anchor_dir.display()
            );
        }
    }
    seal_is_current(conn, anchor_dir)
}

fn check_arm<'a>(
    arm: RecoveryArm<'a>,
    expected_successor: &VerifyingKey,
) -> Result<&'a SigningKey> {
    match arm {
        RecoveryArm::VerifyOnly => bail!("{REFUSE_RECOVERY_VERIFY_ONLY}"),
        RecoveryArm::MissingPrivateKey => bail!("{REFUSE_RECOVERY_MISSING_PRIV}"),
        RecoveryArm::Signing(sk) => {
            if sk.verifying_key().to_bytes() != expected_successor.to_bytes() {
                bail!("{REFUSE_RECOVERY_KEY_MISMATCH}");
            }
            Ok(sk)
        }
    }
}

/// Validate EVERY recovery precondition before any DB write or anchor file
/// mutation (#10112 Option B, vote V1-RECOVER-REBIND-ATTEST R-1..R-9).
///
/// Exact order:
/// 1. Validate inputs + verify the ENTIRE existing lineage chain into a
///    [`VerifiedLineage`] (#10159: raw storage rows never decide anything);
/// 2. Resolve guardian quorum policy from `&VerifiedLineage` (R-2) or enrolled
///    operator policy (never CLI args/request);
/// 3. Verify M-of-N guardian signatures over `(agent_id, epoch, K_old, K_new)`
///    BEFORE evaluating any `K_new` signature or touching state (R-1, R-3);
/// 4. Evaluate `arm`: refuse verify-only (R-8), missing `K_new.priv` (R-8), or
///    `K_new.pub != --successor-pubkey` (R-4);
/// 5. Refuse replay of an already-converged recovery or epoch/key reuse (R-9),
///    or prepare an idempotent resume when DB committed before anchor swap (R-6);
/// 6. Verify `anchor_dir` existence, security chain, and pre-recovery anchor
///    agreement with `&VerifiedLineage` on armed stores (R-7 / #10160).
///
/// # Errors
///
/// Returns a named refusal leaving the database and anchor directory
/// byte-identical.
pub fn recovery_preconditions<'a>(
    conn: &Connection,
    anchor_dir: &'a Path,
    req: &RecoveryRequest<'a>,
    arm: RecoveryArm<'a>,
) -> Result<RecoveryChecked<'a>> {
    validate::validate_agent_id_shape(req.agent_id)?;
    if let Some(staged) = req.staged_key_label {
        validate::validate_agent_id_shape(staged)?;
    }
    let decoded_successor = decode_public_base64(req.successor_pubkey_b64)
        .context("decoding recovery successor pubkey")?;
    let successor_canonical = canonical_public_base64(req.successor_pubkey_b64)?;
    if let Some(rec) = req.recovery_pubkey_b64 {
        decode_public_base64(rec).context("decoding recovery pubkey")?;
    }
    if read_lineage(conn, req.agent_id)?.is_empty() {
        bail!(
            "no lineage enrolled for '{}' — nothing to recover",
            req.agent_id
        );
    }
    let policy = RecoveryPolicy::from_env().ok_or_else(|| {
        anyhow::anyhow!(
            "cannot mint a recovery record — no recovery guardians enrolled \
             (set AI_MEMORY_RECOVERY_GUARDIAN_PUBKEYS)"
        )
    })?;
    // #10159 (S-F1): verify the FULL existing chain into `VerifiedLineage`
    // BEFORE considering `ResumeAnchor` or resolving any committed quorum.
    let verified = verify_agent_lineage_with_policy(conn, req.agent_id, Some(&policy))?
        .map_err(|e| anyhow::anyhow!("{ERR_UNVERIFIED_LINEAGE_CHAIN}: {e}"))?;
    let head = verified.head_record();
    let quorum_blob = encode_recovery_quorum(req.quorum)?;

    // Idempotent post-commit resume vs replay check (R-6 / R-9).
    // `head` comes exclusively from `VerifiedLineage` (witness + chain + quorum
    // + flat-binding already cryptographically verified above).
    let head_succ_canon = canonical_public_base64(&head.successor_pubkey_b64)?;
    if head.reason == LineageReason::Recovery
        && head_succ_canon == successor_canonical
        && head.not_before == req.not_before
    {
        // R-1: ALWAYS verify the guardian quorum FIRST, before evaluating K_new.
        verify_recovery_record(head, &quorum_blob, &policy)
            .map_err(|e| anyhow::anyhow!("refusing unverifiable recovery record: {e}"))?;
        // R-4 & R-8: check signing arm & key equality.
        let k_new_signing = check_arm(arm, &decoded_successor)?;
        if !anchor_dir.exists() {
            bail!(
                "{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: anchor directory {} does not exist",
                anchor_dir.display()
            );
        }
        let k_old_key = decode_public_base64(&head.predecessor_pubkey_b64)
            .context("decoding predecessor pubkey on committed recovery head")?;
        let bound_at: String = conn.query_row(
            "SELECT bound_at FROM agent_pubkey_history
             WHERE agent_id = ?1 AND pubkey_b64 = ?2
             ORDER BY version DESC LIMIT 1",
            params![req.agent_id, &successor_canonical],
            |r| r.get(0),
        )?;
        let ts_secs = DateTime::parse_from_rfc3339(&bound_at)
            .context("parsing committed recovery bound_at")?
            .timestamp();
        if anchor_and_seal_converged(
            conn,
            anchor_dir,
            req.agent_id,
            &k_old_key.to_bytes(),
            &decoded_successor,
            ts_secs,
            req.staged_key_label,
        )? {
            bail!("{REFUSE_RECOVERY_REPLAY}");
        }
        enforce_key_path_chain_secure(anchor_dir, &agent_pub_path(anchor_dir, req.agent_id))?;
        return Ok(RecoveryChecked {
            agent_id: req.agent_id,
            anchor_dir,
            k_old_pub_bytes: k_old_key.to_bytes(),
            k_new_signing,
            successor_pubkey_canonical: successor_canonical,
            staged_key_label: req.staged_key_label,
            ts_secs,
            ts_rfc: bound_at,
            mode: RecoveryMode::ResumeAnchor {
                record: head.clone(),
            },
        });
    }

    // R-2: quorum set and threshold from `&VerifiedLineage` only.
    let (guardian_set_id, threshold_u64) = resolve_committed_quorum(&verified, &policy)?;

    // Build prospective recovery record at head.epoch + 1.
    let recovery_commit = req
        .recovery_pubkey_b64
        .map(str::to_string)
        .or_else(|| head.recovery_pubkey_b64.clone());
    let record = LineageRecord::recovery(
        head,
        req.successor_pubkey_b64,
        req.suspected_compromise_from_seq,
        recovery_commit,
        guardian_set_id,
        threshold_u64,
        req.not_before,
    )?;

    // R-1 & R-3: verify guardian M-of-N quorum FIRST, before any K_new check
    // and before any DB or anchor state change.
    verify_recovery_record(&record, &quorum_blob, &policy)
        .map_err(|e| anyhow::anyhow!("{ERR_UNVERIFIABLE_RECOVERY_RECORD}: {e}"))?;

    // R-9: refuse replaying/reactivating any previously used key (including K_old).
    let mut stmt =
        conn.prepare("SELECT pubkey_b64 FROM agent_pubkey_history WHERE agent_id = ?1")?;
    let hist_keys: Vec<String> = stmt
        .query_map(params![req.agent_id], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if canonical_history_contains(&successor_canonical, &hist_keys)? {
        bail!("{REFUSE_RECOVERY_REPLAY}: successor key was already bound in history");
    }

    // R-4 & R-8: check signing arm (refuses verify-only, missing priv, mismatch).
    let k_new_signing = check_arm(arm, &decoded_successor)?;

    // R-7 / #10160: verify anchor_dir existence, security chain, and agreement
    // with `&VerifiedLineage` on armed stores before touching disk or DB.
    let armed = was_armed_with(conn, Some(anchor_dir))?;
    if armed {
        if !anchor_dir.exists() {
            bail!(
                "{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: anchor directory {} does not exist on armed store",
                anchor_dir.display()
            );
        }
        match TrustAnchor::load_dir(anchor_dir) {
            AnchorLoad::Anchored(anchor) => {
                verify_anchor_against_verified_lineage(&anchor, req.agent_id, &verified)?;
            }
            AnchorLoad::Unanchored(why) => {
                bail!("{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: {why}");
            }
        }
    }
    let target_pub = agent_pub_path(anchor_dir, req.agent_id);
    if target_pub.exists() {
        enforce_key_path_chain_secure(anchor_dir, &target_pub)?;
    } else if anchor_dir.exists() {
        keypair::enforce_key_dir_secure(anchor_dir)?;
    }

    let k_old_key = decode_public_base64(&head.successor_pubkey_b64)
        .context("decoding current lineage head pubkey")?;
    let (ts_secs, ts_rfc) = pick_recovery_timestamp(conn, req.agent_id)?;

    Ok(RecoveryChecked {
        agent_id: req.agent_id,
        anchor_dir,
        k_old_pub_bytes: k_old_key.to_bytes(),
        k_new_signing,
        successor_pubkey_canonical: successor_canonical,
        staged_key_label: req.staged_key_label,
        ts_secs,
        ts_rfc,
        mode: RecoveryMode::Full {
            record,
            quorum_blob,
        },
    })
}

#[cfg(test)]
use self::execute_and_verify::{
    RecoveryFaultPoint, execute_recovery_rebind_with_fault, merge_commit_and_restore,
};

#[cfg(test)]
mod recovery_rebind_tests;
