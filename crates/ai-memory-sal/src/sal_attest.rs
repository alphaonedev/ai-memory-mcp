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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::keypair::encode_public_base64;
    use crate::identity::lineage::{
        CustodyClass, LineageReason, ZERO_PREV_HASH, verify_lineage_with_recovery,
    };

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn genesis_record(agent_id: &str, sk: &SigningKey, not_before: &str) -> LineageRecord {
        let pk_b64 = encode_public_base64(&sk.verifying_key());
        LineageRecord {
            agent_id: agent_id.to_string(),
            epoch: 0,
            reason: LineageReason::Genesis,
            predecessor_pubkey_b64: pk_b64.clone(),
            successor_pubkey_b64: pk_b64,
            recovery_pubkey_b64: None,
            not_before: not_before.to_string(),
            prev_record_hash: ZERO_PREV_HASH.to_vec(),
            custody_class: CustodyClass::SoftwareFile,
            suspected_compromise_from_seq: None,
            guardian_set_id: None,
            recovery_threshold: None,
            suite_id: 0,
        }
    }

    #[test]
    fn resolve_committed_quorum_refuses_unset_threshold_and_accepts_explicit() {
        let sk = signing_key(1);
        use ed25519_dalek::Signer as _;
        let genesis = genesis_record("ai:cov-attest", &sk, "2026-01-01T00:00:00Z");
        let sig = sk
            .sign(&genesis.signing_input().expect("signing_input"))
            .to_bytes()
            .to_vec();
        let genesis_hash = genesis
            .witness_payload_hash()
            .expect("genesis witness hash")
            .to_vec();
        let bound_b64 = genesis.successor_pubkey_b64.clone();
        let verified = verify_lineage_with_recovery(
            &[(genesis, sig)],
            &[genesis_hash],
            Some(&bound_b64),
            None,
        )
        .expect("verify genesis");

        let g_sk = signing_key(2);
        let unset_policy = RecoveryPolicy {
            guardians: vec![g_sk.verifying_key()],
            threshold: None,
        };
        let err = resolve_committed_quorum(&verified, &unset_policy)
            .expect_err("unset threshold must fail closed");
        assert!(
            err.to_string()
                .contains("AI_MEMORY_RECOVERY_THRESHOLD is unset")
        );

        let set_policy = RecoveryPolicy {
            guardians: vec![g_sk.verifying_key()],
            threshold: Some(1),
        };
        let (gid, thr) =
            resolve_committed_quorum(&verified, &set_policy).expect("explicit threshold succeeds");
        assert_eq!(gid, set_policy.guardian_set_id());
        assert_eq!(thr, 1);
    }

    #[test]
    fn validate_lineage_record_against_head_covers_all_failure_branches() {
        let sk0 = signing_key(10);
        let sk1 = signing_key(11);
        let head = genesis_record("ai:chain", &sk0, "2026-01-02T00:00:00Z");
        assert!(validate_lineage_record_against_head("ai:chain", &head, None).is_ok());

        // Invalid not_before timestamp
        let mut bad_ts = head.clone();
        bad_ts.not_before = "not-rfc3339".to_string();
        assert!(
            validate_lineage_record_against_head("ai:chain", &bad_ts, None)
                .expect_err("bad not_before")
                .contains("invalid lineage not_before")
        );

        // Genesis with non-zero epoch
        let mut bad_epoch = head.clone();
        bad_epoch.epoch = 1;
        assert!(
            validate_lineage_record_against_head("ai:chain", &bad_epoch, None)
                .expect_err("bad genesis epoch")
                .contains("epoch 0")
        );

        // Genesis with non-zero prev_record_hash
        let mut bad_prev = head.clone();
        bad_prev.prev_record_hash = vec![9u8; 32];
        assert!(
            validate_lineage_record_against_head("ai:chain", &bad_prev, None)
                .expect_err("bad prev hash")
                .contains("ZERO_PREV_HASH")
        );

        // Genesis with invalid predecessor / successor base64 pubkeys
        let mut bad_pred_pk = head.clone();
        bad_pred_pk.predecessor_pubkey_b64 = "!!!not-base64!!!".to_string();
        assert!(
            validate_lineage_record_against_head("ai:chain", &bad_pred_pk, None)
                .expect_err("bad pred pk")
                .contains("invalid genesis predecessor pubkey")
        );
        let mut bad_succ_pk = head.clone();
        bad_succ_pk.successor_pubkey_b64 = "!!!not-base64!!!".to_string();
        assert!(
            validate_lineage_record_against_head("ai:chain", &bad_succ_pk, None)
                .expect_err("bad succ pk")
                .contains("invalid genesis successor pubkey")
        );

        // Genesis with mismatched predecessor/successor pubkeys
        let mut diff_pk = head.clone();
        diff_pk.successor_pubkey_b64 = encode_public_base64(&sk1.verifying_key());
        assert!(
            validate_lineage_record_against_head("ai:chain", &diff_pk, None)
                .expect_err("mismatched genesis pubkeys")
                .contains("self-anchored")
        );

        // Genesis carrying guardian or compromise fields
        let mut with_guardian = head.clone();
        with_guardian.recovery_threshold = Some(2);
        assert!(
            validate_lineage_record_against_head("ai:chain", &with_guardian, None)
                .expect_err("genesis with guardian field")
                .contains("must not carry guardian")
        );

        // Non-genesis when head is None
        let mut rot_no_head = head.clone();
        rot_no_head.reason = LineageReason::Rotation;
        assert!(
            validate_lineage_record_against_head("ai:chain", &rot_no_head, None)
                .expect_err("rotation without genesis")
                .contains("enroll a genesis record first")
        );

        // Duplicate genesis when head is Some
        assert!(
            validate_lineage_record_against_head("ai:chain", &head, Some(&head))
                .expect_err("duplicate genesis")
                .contains("already has a genesis record")
        );

        // Non-genesis with wrong prev_record_hash
        let mut rot = LineageRecord {
            agent_id: "ai:chain".to_string(),
            epoch: 1,
            reason: LineageReason::Rotation,
            predecessor_pubkey_b64: head.successor_pubkey_b64.clone(),
            successor_pubkey_b64: encode_public_base64(&sk1.verifying_key()),
            recovery_pubkey_b64: None,
            not_before: "2026-01-03T00:00:00Z".to_string(),
            prev_record_hash: vec![1u8; 32],
            custody_class: CustodyClass::SoftwareFile,
            suspected_compromise_from_seq: None,
            guardian_set_id: None,
            recovery_threshold: None,
            suite_id: 0,
        };
        assert!(
            validate_lineage_record_against_head("ai:chain", &rot, Some(&head))
                .expect_err("wrong prev hash")
                .contains("prev_record_hash does not link")
        );

        // Valid prev_record_hash against a head with invalid not_before
        let mut bad_head = head.clone();
        bad_head.not_before = "corrupt-ts".to_string();
        rot.prev_record_hash = bad_head.record_hash().expect("bad head hash").to_vec();
        assert!(
            validate_lineage_record_against_head("ai:chain", &rot, Some(&bad_head))
                .expect_err("bad head timestamp")
                .contains("invalid head lineage not_before")
        );

        // Valid head + rotation with earlier timestamp
        rot.prev_record_hash = head.record_hash().expect("head hash").to_vec();
        rot.not_before = "2026-01-01T00:00:00Z".to_string();
        assert!(
            validate_lineage_record_against_head("ai:chain", &rot, Some(&head))
                .expect_err("earlier rotation timestamp")
                .contains("precedes head not_before")
        );
    }

    #[test]
    fn raise_link_attest_error_display_and_candidate_validation() {
        assert_eq!(RaiseLinkAttestError::NotFound.to_string(), "link not found");
        assert_eq!(
            RaiseLinkAttestError::Conflict("pin".into()).to_string(),
            "link raise conflict: pin"
        );
        assert_eq!(
            RaiseLinkAttestError::InvalidInput("bad".into()).to_string(),
            "link raise refused: bad"
        );
        assert_eq!(
            RaiseLinkAttestError::Database("io".into()).to_string(),
            "link raise database error: io"
        );

        let base_row = StoredLinkSnapshot {
            source_id: "src-1".to_string(),
            target_id: "dst-1".to_string(),
            relation: "related_to".to_string(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            valid_from: None,
            valid_until: None,
            observed_by: Some("ai:nonexistent-observer".to_string()),
            signature: Some(vec![0u8; 64]),
            attest_level: "bogus_level".to_string(),
            source_cid: None,
            target_cid: None,
            archived_at: None,
        };
        let req = RaiseLinkAttestRequest {
            source_id: "src-1".to_string(),
            target_id: "dst-1".to_string(),
            relation: "related_to".to_string(),
            archived: false,
            expected_signature: None,
            expected_observed_by: None,
            actor: "ai:admin".to_string(),
            key_dir: Some(PathBuf::from("/nonexistent-key-dir-for-unit-test")),
        };

        // Unrecognised attest_level fails closed.
        let err =
            evaluate_link_raise_candidate(&base_row, &req).expect_err("unrecognised attest_level");
        assert!(
            matches!(err, RaiseLinkAttestError::InvalidInput(ref m) if m.contains("unrecognised"))
        );

        // Valid attest_level but missing signature -> NoSignature.
        let mut no_sig = base_row.clone();
        no_sig.attest_level = AttestLevel::Unsigned.as_str().to_string();
        no_sig.signature = None;
        let err = evaluate_link_raise_candidate(&no_sig, &req).expect_err("no signature");
        assert!(
            matches!(err, RaiseLinkAttestError::InvalidInput(ref m) if m.contains("no signature"))
        );

        // Valid attest_level + signature + unenrolled key -> NoEnrolledKey.
        let mut unenrolled = base_row;
        unenrolled.attest_level = AttestLevel::Unsigned.as_str().to_string();
        let err = evaluate_link_raise_candidate(&unenrolled, &req).expect_err("no enrolled key");
        assert!(
            matches!(err, RaiseLinkAttestError::InvalidInput(ref m) if m.contains("no destination key"))
        );
    }
}
