// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic recovery-rebind (#10112) and link-raise-attest (#10410)
//! DTOs and pure candidate evaluators (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies; re-exported from
//! `crate::storage::recovery_rebind`, `crate::storage::link_raise_attest_10410`,
//! and `crate::storage::row_attest::sqlite::constants` so existing callers
//! compile unchanged.

use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::identity::attest::{
    DestinationKey, ImportedLinkClaim, LinkAttestDisposition, LinkLowerCause, destination_link_key,
    destination_link_key_in, reconcile_imported_link_claim_with,
};
use crate::identity::lineage::{
    LineageRecord, RecoveryAttestation, RecoveryPolicy, VerifiedLineage,
};
use crate::identity::sign::SignableLink;
use crate::models::AttestLevel;

/// Refusal (#10112 R-2): guardian set or threshold disagrees with a prior signed lineage record.
pub const REFUSE_RECOVERY_QUORUM_DRIFT: &str =
    "recovery guardian set does not match prior signed lineage record (#10112 R-2)";

/// Domain separator for the canonical `link.attest_raised` signed-event preimage (R-4).
pub const LINK_ATTEST_RAISED_DOMAIN: &[u8] = b"ai-memory:link.attest_raised:v1\0";

/// Arm posture supplied to recovery preconditions (#10112 Option B, R-4, R-8).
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
    pub agent_id: &'a str,
    pub successor_pubkey_b64: &'a str,
    pub quorum: &'a [RecoveryAttestation],
    pub suspected_compromise_from_seq: Option<u64>,
    pub recovery_pubkey_b64: Option<&'a str>,
    pub not_before: &'a str,
    pub staged_key_label: Option<&'a str>,
}

/// Outcome of a completed recovery rebind (#10112).
#[derive(Debug, Clone)]
pub struct RecoveryOutcome {
    pub record: LineageRecord,
    pub archived_pub: PathBuf,
    pub new_pub: PathBuf,
    pub ts_secs: i64,
    pub ts_rfc: String,
    pub resumed_from_committed_db: bool,
}

/// Validate or mint the committed guardian-quorum `(guardian_set_id, threshold)`.
///
/// # Errors
///
/// Fails closed if the policy drifts from a prior committed quorum or if
/// `AI_MEMORY_RECOVERY_THRESHOLD` is unset on first mint.
pub fn resolve_committed_quorum(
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

/// `#10830` (`NHI-P1-6`) — shared fail-closed chain-consistency & structural
/// pre-flight for BOTH SQLite and Postgres `append_lineage_record` /
/// `apply_inbound_lineage_record`.
///
/// Enforces:
/// * `record.not_before` is a valid RFC3339 timestamp;
/// * for `LineageReason::Genesis` (only allowed when `head.is_none()`):
///   `epoch == 0`, `prev_record_hash == ZERO_PREV_HASH`, decoded
///   `predecessor_vk.to_bytes() == successor_vk.to_bytes()` (and matching b64),
///   and `guardian_set_id`, `recovery_threshold`, and
///   `suspected_compromise_from_seq` are all `None`;
/// * for non-genesis (requires `head.is_some()`): contiguous `epoch`,
///   `predecessor == head.successor`, `prev_record_hash == head.record_hash()`,
///   and monotonic `parsed(record.not_before) >= parsed(head.not_before)`.
///
/// # Errors
/// Returns a descriptive refusal message on any invariant violation.
pub fn validate_lineage_record_against_head(
    agent_id: &str,
    record: &LineageRecord,
    head: Option<&LineageRecord>,
) -> std::result::Result<(), String> {
    use crate::identity::keypair::decode_public_base64;
    use crate::identity::lineage::{LineageReason, ZERO_PREV_HASH};

    let record_nb = chrono::DateTime::parse_from_rfc3339(&record.not_before).map_err(|e| {
        format!(
            "invalid lineage not_before '{}' for '{agent_id}': {e}",
            record.not_before
        )
    })?;
    match (head, record.reason) {
        (None, LineageReason::Genesis) => {
            if record.epoch != 0 {
                return Err(format!(
                    "genesis lineage record for '{agent_id}' must have epoch 0, got {}",
                    record.epoch
                ));
            }
            if record.prev_record_hash != ZERO_PREV_HASH {
                return Err(format!(
                    "genesis lineage record for '{agent_id}' must carry ZERO_PREV_HASH"
                ));
            }
            let pred_vk = decode_public_base64(&record.predecessor_pubkey_b64)
                .map_err(|e| format!("invalid genesis predecessor pubkey for '{agent_id}': {e}"))?;
            let succ_vk = decode_public_base64(&record.successor_pubkey_b64)
                .map_err(|e| format!("invalid genesis successor pubkey for '{agent_id}': {e}"))?;
            if pred_vk.to_bytes() != succ_vk.to_bytes()
                || record.predecessor_pubkey_b64 != record.successor_pubkey_b64
            {
                return Err(format!(
                    "genesis lineage record for '{agent_id}' must be self-anchored \
                     (predecessor pubkey must equal successor pubkey)"
                ));
            }
            if record.guardian_set_id.is_some()
                || record.recovery_threshold.is_some()
                || record.suspected_compromise_from_seq.is_some()
            {
                return Err(format!(
                    "genesis lineage record for '{agent_id}' must not carry guardian or \
                     compromise fields"
                ));
            }
            Ok(())
        }
        (None, _) => Err(format!(
            "no lineage enrolled for '{agent_id}' — enroll a genesis record first"
        )),
        (Some(_), LineageReason::Genesis) => Err(format!(
            "lineage for '{agent_id}' already has a genesis record — append a rotation instead"
        )),
        (Some(head_rec), _) => {
            if record.epoch != head_rec.epoch + 1 {
                return Err(format!(
                    "lineage record does not chain onto the current head for '{agent_id}': \
                     lineage epoch {} does not succeed the head epoch {} — {}",
                    record.epoch,
                    head_rec.epoch,
                    crate::models::vocab::SUCCESSION_ERR_NOT_HEAD
                ));
            }
            if record.predecessor_pubkey_b64 != head_rec.successor_pubkey_b64 {
                return Err(format!(
                    "lineage record does not chain onto the current head for '{agent_id}': \
                     lineage record predecessor is not the current head key — {}",
                    crate::models::vocab::SUCCESSION_ERR_NOT_HEAD
                ));
            }
            let head_hash = head_rec
                .record_hash()
                .map_err(|e| format!("hash lineage head for '{agent_id}': {e:#}"))?;
            if record.prev_record_hash != head_hash {
                return Err(format!(
                    "lineage record does not chain onto the current head for '{agent_id}': \
                     lineage record prev_record_hash does not link to the head record — {}",
                    crate::models::vocab::SUCCESSION_ERR_NOT_HEAD
                ));
            }
            let head_nb =
                chrono::DateTime::parse_from_rfc3339(&head_rec.not_before).map_err(|e| {
                    format!(
                        "invalid head lineage not_before '{}' for '{agent_id}': {e}",
                        head_rec.not_before
                    )
                })?;
            if record_nb < head_nb {
                return Err(format!(
                    "lineage record not_before '{}' precedes head not_before '{}' for '{agent_id}'",
                    record.not_before, head_rec.not_before
                ));
            }
            Ok(())
        }
    }
}

/// Operator/admin request to raise a stored link's `attest_level`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaiseLinkAttestRequest {
    pub source_id: String,
    pub target_id: String,
    pub relation: String,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub expected_signature: Option<Vec<u8>>,
    #[serde(default)]
    pub expected_observed_by: Option<String>,
    #[serde(default)]
    pub actor: String,
    #[serde(skip)]
    pub key_dir: Option<PathBuf>,
}

/// Successful link attestation raise receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaiseLinkAttestOutcome {
    pub source_id: String,
    pub target_id: String,
    pub relation: String,
    pub archived: bool,
    pub old_level: AttestLevel,
    pub new_level: AttestLevel,
    pub verifying_key_id: String,
    pub signature_sha256: String,
    pub event_id: String,
}

/// Typed failure of a link attestation raise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RaiseLinkAttestError {
    NotFound,
    Conflict(String),
    InvalidInput(String),
    Database(String),
}

impl RaiseLinkAttestError {
    /// Canonical user-facing message for a missing link.
    pub const NOT_FOUND_MESSAGE: &'static str = "link not found";
}

impl std::fmt::Display for RaiseLinkAttestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str(Self::NOT_FOUND_MESSAGE),
            Self::Conflict(msg) => write!(f, "link raise conflict: {msg}"),
            Self::InvalidInput(msg) => write!(f, "link raise refused: {msg}"),
            Self::Database(msg) => write!(f, "link raise database error: {msg}"),
        }
    }
}

impl std::error::Error for RaiseLinkAttestError {}

/// Deterministic fault injection for R-6 parity tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RaiseLinkTestFault {
    #[default]
    None,
    MutateBeforeCas,
    FailAuditAppend,
}

/// Snapshot of every column on a stored `memory_links` / `archived_memory_links` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredLinkSnapshot {
    pub source_id: String,
    pub target_id: String,
    pub relation: String,
    pub created_at: String,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub observed_by: Option<String>,
    pub signature: Option<Vec<u8>>,
    pub attest_level: String,
    pub source_cid: Option<String>,
    pub target_cid: Option<String>,
    pub archived_at: Option<String>,
}

/// Verified raise decision produced by [`evaluate_link_raise_candidate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedLinkRaise {
    pub old_level: AttestLevel,
    pub new_level: AttestLevel,
    pub verifying_key_id: String,
    pub signature_sha256: String,
    pub preimage: Vec<u8>,
}

/// Canonical preimage for `signed_events` (`event_type = "link.attest_raised"`).
#[must_use]
pub fn link_attest_raised_signable_bytes(
    source_id: &str,
    target_id: &str,
    relation: &str,
    old_level: AttestLevel,
    new_level: AttestLevel,
    verifying_key_id: &str,
    signature_sha256: &str,
) -> Vec<u8> {
    let fields = [
        source_id,
        target_id,
        relation,
        old_level.as_str(),
        new_level.as_str(),
        verifying_key_id,
        signature_sha256,
    ];
    let cap = LINK_ATTEST_RAISED_DOMAIN.len() + fields.iter().map(|f| 4 + f.len()).sum::<usize>();
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(LINK_ATTEST_RAISED_DOMAIN);
    for f in fields {
        let len = u32::try_from(f.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(f.as_bytes());
    }
    out
}

/// Shared pure evaluation of a stored link row against the destination's
/// enrolled key for `observed_by`.
///
/// # Errors
///
/// Returns [`RaiseLinkAttestError::Conflict`] on pin mismatch or
/// [`RaiseLinkAttestError::InvalidInput`] on unverifiable/non-raising links.
pub fn evaluate_link_raise_candidate(
    row: &StoredLinkSnapshot,
    req: &RaiseLinkAttestRequest,
) -> Result<EvaluatedLinkRaise, RaiseLinkAttestError> {
    if let Some(ref exp_sig) = req.expected_signature
        && row.signature.as_deref() != Some(exp_sig.as_slice())
    {
        return Err(RaiseLinkAttestError::Conflict(
            "stored link signature differs from expected_signature".to_string(),
        ));
    }
    if let Some(ref exp_obs) = req.expected_observed_by
        && row.observed_by.as_deref() != Some(exp_obs.as_str())
    {
        return Err(RaiseLinkAttestError::Conflict(
            "stored link observed_by differs from expected_observed_by".to_string(),
        ));
    }

    let old_level = AttestLevel::from_str(&row.attest_level).ok_or_else(|| {
        RaiseLinkAttestError::InvalidInput(format!(
            "unrecognised stored attest_level '{}' (fail-closed)",
            row.attest_level
        ))
    })?;

    let sig_bytes = row
        .signature
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RaiseLinkAttestError::InvalidInput("link has no signature to verify".to_string())
        })?;

    let claim = ImportedLinkClaim {
        signable: SignableLink {
            src_id: &row.source_id,
            dst_id: &row.target_id,
            relation: &row.relation,
            created_at: Some(&row.created_at),
            valid_from: row.valid_from.as_deref(),
            valid_until: row.valid_until.as_deref(),
            observed_by: row.observed_by.as_deref(),
        },
        signature: Some(sig_bytes),
        attest_level: Some(AttestLevel::SelfSigned.as_str()),
        source_cid: row.source_cid.as_deref(),
        target_cid: row.target_cid.as_deref(),
    };

    let mut resolved_key: Option<DestinationKey> = None;
    let disposition = reconcile_imported_link_claim_with(&claim, |observer| {
        let found = match req.key_dir.as_deref() {
            Some(dir) => destination_link_key_in(observer, dir),
            None => destination_link_key(observer),
        };
        resolved_key = found;
        found
    });

    let new_level = match disposition {
        LinkAttestDisposition::Proven(level)
        | LinkAttestDisposition::Relabeled { proven: level, .. } => level,
        LinkAttestDisposition::Forged => {
            return Err(RaiseLinkAttestError::InvalidInput(
                "signature does not verify against destination-enrolled key".to_string(),
            ));
        }
        LinkAttestDisposition::Lowered(LinkLowerCause::NoSignature) => {
            return Err(RaiseLinkAttestError::InvalidInput(
                "link has no signature to verify".to_string(),
            ));
        }
        LinkAttestDisposition::Lowered(LinkLowerCause::NoEnrolledKey) => {
            return Err(RaiseLinkAttestError::InvalidInput(
                "no destination key enrolled for observed_by".to_string(),
            ));
        }
        LinkAttestDisposition::Lowered(LinkLowerCause::UnprovableLevel)
        | LinkAttestDisposition::Unsigned => {
            return Err(RaiseLinkAttestError::InvalidInput(
                "destination cannot prove a raised attest_level for this link".to_string(),
            ));
        }
    };

    if new_level.link_raise_rank() <= old_level.link_raise_rank() {
        return Err(RaiseLinkAttestError::InvalidInput(format!(
            "candidate level '{}' (rank {}) does not strictly exceed stored '{}' (rank {})",
            new_level.as_str(),
            new_level.link_raise_rank(),
            old_level.as_str(),
            old_level.link_raise_rank(),
        )));
    }

    let verifying_key = resolved_key.ok_or_else(|| {
        RaiseLinkAttestError::InvalidInput(
            "no destination key resolved for verified link".to_string(),
        )
    })?;
    let verifying_key_id = hex::encode(verifying_key.key.as_bytes());
    let signature_sha256 = hex::encode(Sha256::digest(sig_bytes));
    let preimage = link_attest_raised_signable_bytes(
        &row.source_id,
        &row.target_id,
        &row.relation,
        old_level,
        new_level,
        &verifying_key_id,
        &signature_sha256,
    );

    Ok(EvaluatedLinkRaise {
        old_level,
        new_level,
        verifying_key_id,
        signature_sha256,
        preimage,
    })
}

/// Refusal reason returned when armed-store guardian recovery is requested on
/// PostgreSQL, which has no row-attestation `K_new` signing arm (#10112 R-13).
pub const REFUSE_PG_RECOVERY_ARMED_UNSUPPORTED: &str = "PostgreSQL armed-store guardian recovery is not yet supported (no PG row-attestation K_new signing arm; #10112 R-13)";

/// Refusal when `reown` targets a PostgreSQL store with armed `#10040` row attestations (#10801).
pub const REFUSE_PG_REOWN_ARMED_UNSUPPORTED: &str =
    "PostgreSQL armed-store reown is not yet supported (no PG row-attestation signing arm; #10801)";
