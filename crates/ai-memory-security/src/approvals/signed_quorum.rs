// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! R40 (#1957) — Ed25519 signed-approval types, key resolution, and m-of-n
//! quorum verification.
//!
//! Imports only from `super::eligibility` so the `approvals` module graph
//! remains strictly acyclic.

use std::collections::{BTreeSet, HashSet};

use base64::Engine;
use ed25519_dalek::VerifyingKey;

use super::eligibility::Decision;
use crate::identity::suite::{
    ED25519_SUITE_VERIFIER, SUITE_TAG_ED25519_SHA256, SuiteVerifier, SuiteVerifyError,
};

/// Comma-separated base64 (standard OR url-safe-no-pad) Ed25519 public
/// keys enrolled as approvers, in ADDITION to `AI_MEMORY_OPERATOR_PUBKEY`
/// (the governance operator-key custody, always enrolled when resolvable).
pub const APPROVER_PUBKEYS_ENV: &str = "AI_MEMORY_APPROVER_PUBKEYS";

/// The m-of-n approval threshold — the minimum count of DISTINCT valid
/// enrolled approver signatures required before an escalated / pending
/// operation proceeds. Unset/blank defaults to 1; explicit `0` or invalid
/// tokens fail closed (`0` -> `InvalidThreshold`).
pub const APPROVAL_THRESHOLD_ENV: &str = "AI_MEMORY_APPROVAL_THRESHOLD";

/// `#10830` (`STD5-P2-10`) — strict parser for [`APPROVAL_THRESHOLD_ENV`]
/// used by enterprise-federation posture check #20: unset or blank defaults
/// to `1`, positive integers `>= 1` return `Ok(n)`, and `0` or unparseable
/// tokens fail closed (`Err`) rather than clamping to `1`.
///
/// # Errors
/// Returns a descriptive error string when `raw` is `"0"` or cannot be parsed
/// as a positive `usize`.
pub fn parse_approval_threshold(raw: Option<&str>) -> Result<usize, String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(1);
    };
    match trimmed.parse::<usize>() {
        Ok(n) if n >= 1 => Ok(n),
        Ok(_) => Err(format!("{APPROVAL_THRESHOLD_ENV} must be >= 1 (got 0)")),
        Err(_) => Err(format!(
            "{APPROVAL_THRESHOLD_ENV} is not a valid positive integer: {trimmed:?}"
        )),
    }
}

/// Domain-separation tag folded into the approval signing pre-image so an
/// approval signature can never be replayed as any other Ed25519 signature
/// the substrate verifies (and vice-versa).
pub const APPROVAL_DOMAIN: &[u8] = b"ai-memory:approval:v1";

/// #2355 — the shared `reason` text a signed-approval funnel returns when
/// the m-of-n quorum has been partially met but not yet reached. One
/// definition, referenced by every approve funnel (MCP + 4 HTTP + CLI) so
/// the wire message never drifts between surfaces.
pub const SIGNED_QUORUM_NOT_YET_MET: &str = "signed approval quorum not yet met";
/// #2355 — response field name: the distinct valid enrolled signer count
/// accumulated so far toward the m-of-n threshold.
pub const SIGNED_VOTES_FIELD: &str = "signed_votes";
/// #2355 — response field name: the m-of-n signed-approval threshold.
pub const SIGNED_QUORUM_FIELD: &str = "signed_quorum";

/// #2355 — the shared refusal message a signed-approval funnel returns when
/// the gate fails closed (missing-when-required / forged / unenrolled /
/// un-decodable). A helper (not a `const`) because the `QuorumError` detail
/// is interpolated; every funnel (MCP tool error, HTTP 403 body, CLI
/// `bail!`) formats it ONE way here.
#[must_use]
pub fn signed_approval_rejected(e: &QuorumError) -> String {
    format!("signed approval rejected: {e}")
}

/// One detached approval signature presented by an approver.
#[derive(Debug, Clone)]
pub struct SignedApproval {
    /// Base64 (standard or url-safe-no-pad) public key of the signer.
    pub signer_pubkey_b64: String,
    /// Base64 (standard or url-safe-no-pad) signature over
    /// [`approval_signing_bytes`].
    pub signature_b64: String,
    /// #10521 (`PQC-P1-3`) — advisory algorithm-suite tag (`0` = Ed25519-SHA256).
    /// Cross-checked against the enrolled [`SuiteVerifier`] before signature
    /// verification; never used to select a verification algorithm.
    pub suite_id: u64,
}

impl SignedApproval {
    /// Construct an Ed25519 (`suite_id = 0`) signed approval.
    #[must_use]
    pub fn ed25519(signer_pubkey_b64: String, signature_b64: String) -> Self {
        Self {
            signer_pubkey_b64,
            signature_b64,
            suite_id: SUITE_TAG_ED25519_SHA256,
        }
    }
}

/// Why a signed-approval quorum verification failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuorumError {
    /// No approver keys are enrolled — the gate can never be satisfied.
    NoEnrolledApprovers,
    /// No signatures were presented.
    NoSignatures,
    /// A presented public key or signature was not valid base64 / had the
    /// wrong byte length.
    BadEncoding(String),
    /// A presented approval declared an unsupported or mismatched algorithm suite (#10521).
    UnsupportedSuite { suite_id: u64 },
    /// A signature did not verify against its presented public key.
    Forged(String),
    /// A signer's key is not in the enrolled approver set.
    Unenrolled(String),
    /// The distinct valid enrolled signer count did not reach `threshold`.
    ThresholdNotMet { distinct: usize, threshold: usize },
}

impl std::fmt::Display for QuorumError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoEnrolledApprovers => write!(f, "no approver keys are enrolled"),
            Self::NoSignatures => write!(f, "no approver signatures presented"),
            Self::BadEncoding(s) => write!(f, "un-decodable approval material: {s}"),
            Self::UnsupportedSuite { suite_id } => {
                write!(f, "unsupported approval algorithm suite {suite_id}")
            }
            Self::Forged(pk) => write!(f, "forged approval signature for key {pk}"),
            Self::Unenrolled(pk) => write!(f, "approver key {pk} is not enrolled"),
            Self::ThresholdNotMet {
                distinct,
                threshold,
            } => write!(
                f,
                "signed approval quorum not met: {distinct} of {threshold} distinct signers"
            ),
        }
    }
}

impl std::error::Error for QuorumError {}

/// A met quorum: the distinct enrolled signer keys that satisfied it.
#[derive(Debug, Clone)]
pub struct QuorumMet {
    /// The threshold that was in force.
    pub threshold: usize,
    /// The number of distinct valid enrolled signers (>= `threshold`).
    pub distinct_signers: usize,
    /// Base64 (standard) of each distinct signer that counted, sorted.
    pub signer_pubkeys_b64: Vec<String>,
}

/// The canonical, domain-separated bytes an approver signs to authorize a
/// decision on `pending_id`. Both the signer (offline) and the verifier
/// reconstruct these identically.
#[must_use]
pub fn approval_signing_bytes(pending_id: &str, decision: Decision) -> Vec<u8> {
    let decision_tag: &[u8] = match decision {
        Decision::Approve => b"approve",
        Decision::Deny => b"deny",
    };
    let mut out =
        Vec::with_capacity(APPROVAL_DOMAIN.len() + pending_id.len() + decision_tag.len() + 2);
    out.extend_from_slice(APPROVAL_DOMAIN);
    out.push(0);
    out.extend_from_slice(pending_id.as_bytes());
    out.push(0);
    out.extend_from_slice(decision_tag);
    out
}

fn decode_b64(s: &str) -> Option<Vec<u8>> {
    let t = s.trim();
    base64::engine::general_purpose::STANDARD
        .decode(t)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t))
        .ok()
}

fn verifying_key_from_b64(s: &str) -> Option<VerifyingKey> {
    let bytes = decode_b64(s)?;
    let arr: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH] = bytes.as_slice().try_into().ok()?;
    VerifyingKey::from_bytes(&arr).ok()
}

fn pk_bytes_b64(pk: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(pk)
}

/// Resolve the enrolled approver key set: the governance operator key
/// (`AI_MEMORY_OPERATOR_PUBKEY` / on-disk `operator.key.pub`) plus every
/// key in `AI_MEMORY_APPROVER_PUBKEYS`. Duplicates collapse.
#[must_use]
pub fn enrolled_approver_keys() -> Vec<VerifyingKey> {
    let mut keys: Vec<VerifyingKey> = Vec::new();
    let mut seen: HashSet<[u8; ed25519_dalek::PUBLIC_KEY_LENGTH]> = HashSet::new();
    // Operator-key custody — always enrolled when resolvable.
    if let Some(op) = crate::governance::rules_store::resolve_operator_pubkey()
        && seen.insert(op.to_bytes())
    {
        keys.push(op);
    }
    if let Ok(v) = std::env::var(APPROVER_PUBKEYS_ENV) {
        for tok in v.split(',') {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            match verifying_key_from_b64(tok) {
                Some(pk) => {
                    if seen.insert(pk.to_bytes()) {
                        keys.push(pk);
                    }
                }
                None => tracing::warn!(
                    target: "approvals.signed",
                    "ignoring un-decodable enrolled approver pubkey in {APPROVER_PUBKEYS_ENV}"
                ),
            }
        }
    }
    keys
}

/// Resolve the m-of-n threshold from `AI_MEMORY_APPROVAL_THRESHOLD`.
///
/// - When unset or blank: defaults to `1`.
/// - When explicitly set to `"0"`, a negative value, or any unparseable string:
///   returns `0` (fail-closed sentinel rejected by `evaluate_m_of_n_threshold`
///   as `MofNQuorumOutcome::InvalidThreshold`, never silently downgraded to `1`,
///   #10874 audit).
#[must_use]
pub fn approval_threshold() -> usize {
    match std::env::var(APPROVAL_THRESHOLD_ENV) {
        Err(_) => 1,
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                1
            } else {
                trimmed.parse::<usize>().unwrap_or(0)
            }
        }
    }
}

/// Verify an m-of-n signed-approval quorum over `(pending_id, decision)`.
///
/// Each presented signature is verified with `verify_strict` against its
/// presented public key, AND that key must be a member of `enrolled`.
/// Distinct valid enrolled signers are counted (a duplicated signer key
/// collapses to one). The quorum is met when the distinct count reaches
/// `threshold`.
///
/// # Errors
///
/// Returns the first failing [`QuorumError`]: an empty enrolled set
/// ([`QuorumError::NoEnrolledApprovers`]), no presented signatures
/// ([`QuorumError::NoSignatures`]), un-decodable material
/// ([`QuorumError::BadEncoding`]), an unenrolled signer
/// ([`QuorumError::Unenrolled`]), a forged signature
/// ([`QuorumError::Forged`]), or an unmet threshold
/// ([`QuorumError::ThresholdNotMet`]).
/// Algorithm-agile m-of-n signed-approval quorum verification through an
/// enrolled [`SuiteVerifier`] (#10521, `PQC-P1-3`).
///
/// # Errors
/// Propagates [`QuorumError`], failing closed on unsupported/mismatched
/// `suite_id`, bad base64/key/signature encoding, unenrolled signers, forged
/// signatures, or unmet threshold.
pub fn verify_quorum_with_verifier(
    pending_id: &str,
    decision: Decision,
    presented: &[SignedApproval],
    enrolled_pubkeys: &[Vec<u8>],
    verifier: &dyn SuiteVerifier,
    threshold: usize,
) -> Result<QuorumMet, QuorumError> {
    if enrolled_pubkeys.is_empty() {
        return Err(QuorumError::NoEnrolledApprovers);
    }
    if presented.is_empty() {
        return Err(QuorumError::NoSignatures);
    }
    let msg = approval_signing_bytes(pending_id, decision);
    let enrolled_set: HashSet<&[u8]> = enrolled_pubkeys.iter().map(Vec::as_slice).collect();
    let mut distinct: BTreeSet<Vec<u8>> = BTreeSet::new();
    for sa in presented {
        if sa.suite_id != verifier.suite_id().tag() {
            return Err(QuorumError::UnsupportedSuite {
                suite_id: sa.suite_id,
            });
        }
        let pk_bytes = decode_b64(&sa.signer_pubkey_b64)
            .ok_or_else(|| QuorumError::BadEncoding(sa.signer_pubkey_b64.clone()))?;
        let sig_bytes = decode_b64(&sa.signature_b64)
            .ok_or_else(|| QuorumError::BadEncoding(sa.signature_b64.clone()))?;
        if !enrolled_set.contains(pk_bytes.as_slice()) {
            // Preserve exact BadEncoding vs Unenrolled distinction for Ed25519 keys.
            if verifier.suite_id().tag() == SUITE_TAG_ED25519_SHA256
                && (pk_bytes.len() != ed25519_dalek::PUBLIC_KEY_LENGTH
                    || sig_bytes.len() != ed25519_dalek::SIGNATURE_LENGTH)
            {
                return Err(QuorumError::BadEncoding(
                    if pk_bytes.len() != ed25519_dalek::PUBLIC_KEY_LENGTH {
                        sa.signer_pubkey_b64.clone()
                    } else {
                        sa.signature_b64.clone()
                    },
                ));
            }
            return Err(QuorumError::Unenrolled(pk_bytes_b64(&pk_bytes)));
        }
        verifier
            .verify(sa.suite_id, &pk_bytes, &msg, &sig_bytes)
            .map_err(|err| match err {
                SuiteVerifyError::Suite(_) => QuorumError::UnsupportedSuite {
                    suite_id: sa.suite_id,
                },
                SuiteVerifyError::MalformedPublicKey => {
                    QuorumError::BadEncoding(sa.signer_pubkey_b64.clone())
                }
                SuiteVerifyError::MalformedSignature => {
                    QuorumError::BadEncoding(sa.signature_b64.clone())
                }
                SuiteVerifyError::SignatureInvalid => QuorumError::Forged(pk_bytes_b64(&pk_bytes)),
            })?;
        distinct.insert(pk_bytes);
    }
    use ai_memory_core::trust_kernel::quorum_and_cap::{
        MofNQuorumOutcome, evaluate_m_of_n_threshold,
    };
    match evaluate_m_of_n_threshold(
        enrolled_pubkeys.len(),
        presented.len(),
        distinct.len(),
        threshold,
    ) {
        MofNQuorumOutcome::Met {
            distinct_signers,
            threshold,
        } => {
            let signer_pubkeys_b64 = distinct.iter().map(|b| pk_bytes_b64(b)).collect();
            Ok(QuorumMet {
                threshold,
                distinct_signers,
                signer_pubkeys_b64,
            })
        }
        MofNQuorumOutcome::NoEnrolledApprovers => Err(QuorumError::NoEnrolledApprovers),
        MofNQuorumOutcome::NoSignatures => Err(QuorumError::NoSignatures),
        MofNQuorumOutcome::InvalidThreshold => Err(QuorumError::ThresholdNotMet {
            distinct: distinct.len(),
            threshold: 1,
        }),
        MofNQuorumOutcome::ThresholdNotMet {
            distinct,
            threshold,
        } => Err(QuorumError::ThresholdNotMet {
            distinct,
            threshold,
        }),
    }
}

pub fn verify_quorum(
    pending_id: &str,
    decision: Decision,
    presented: &[SignedApproval],
    enrolled: &[VerifyingKey],
    threshold: usize,
) -> Result<QuorumMet, QuorumError> {
    let enrolled_bytes: Vec<Vec<u8>> = enrolled.iter().map(|k| k.to_bytes().to_vec()).collect();
    verify_quorum_with_verifier(
        pending_id,
        decision,
        presented,
        &enrolled_bytes,
        &ED25519_SUITE_VERIFIER,
        threshold,
    )
}

/// [`verify_quorum`] with the enrolled set + threshold resolved from the
/// environment ([`enrolled_approver_keys`] + [`approval_threshold`]).
///
/// # Errors
///
/// Propagates [`verify_quorum`]'s [`QuorumError`].
pub fn verify_quorum_from_env(
    pending_id: &str,
    decision: Decision,
    presented: &[SignedApproval],
) -> Result<QuorumMet, QuorumError> {
    verify_quorum(
        pending_id,
        decision,
        presented,
        &enrolled_approver_keys(),
        approval_threshold(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// Deterministic, rng-free keypair from a 32-byte seed. Distinct seeds
    /// within a test yield distinct keys; no `rand` dependency needed.
    fn kp(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn pk_str(sk: &SigningKey) -> String {
        base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_bytes())
    }
    fn sign(sk: &SigningKey, pending_id: &str) -> SignedApproval {
        let msg = approval_signing_bytes(pending_id, Decision::Approve);
        SignedApproval {
            signer_pubkey_b64: pk_str(sk),
            signature_b64: base64::engine::general_purpose::STANDARD
                .encode(sk.sign(&msg).to_bytes()),
            suite_id: SUITE_TAG_ED25519_SHA256,
        }
    }

    #[test]
    fn human_key_approval_accepted() {
        let op = kp(1);
        let enrolled = vec![op.verifying_key()];
        let sa = sign(&op, "pa-accept");
        let met =
            verify_quorum("pa-accept", Decision::Approve, &[sa], &enrolled, 1).expect("quorum met");
        assert_eq!(met.distinct_signers, 1);
    }

    #[test]
    fn forged_signature_rejected() {
        let op = kp(1);
        let enrolled = vec![op.verifying_key()];
        let mut sa = sign(&op, "pa-forge");
        // Replace the signature with the operator key's signature over
        // DIFFERENT bytes: valid length + enrolled signer, but wrong message.
        let msg = approval_signing_bytes("pa-DIFFERENT", Decision::Approve);
        sa.signature_b64 =
            base64::engine::general_purpose::STANDARD.encode(op.sign(&msg).to_bytes());
        let err = verify_quorum("pa-forge", Decision::Approve, &[sa], &enrolled, 1).unwrap_err();
        assert!(matches!(err, QuorumError::Forged(_)), "got {err:?}");
    }

    #[test]
    fn unenrolled_signer_rejected() {
        let op = kp(1);
        let stranger = kp(2);
        let enrolled = vec![op.verifying_key()];
        let sa = sign(&stranger, "pa-unenrolled");
        let err =
            verify_quorum("pa-unenrolled", Decision::Approve, &[sa], &enrolled, 1).unwrap_err();
        assert!(matches!(err, QuorumError::Unenrolled(_)), "got {err:?}");
    }

    #[test]
    fn m_of_n_threshold_semantics() {
        let a = kp(1);
        let b = kp(2);
        let c = kp(3);
        let enrolled = vec![a.verifying_key(), b.verifying_key(), c.verifying_key()];
        let pid = "pa-mofn";
        // M-1 (1 of 2) stays pending.
        let err =
            verify_quorum(pid, Decision::Approve, &[sign(&a, pid)], &enrolled, 2).unwrap_err();
        assert!(
            matches!(
                err,
                QuorumError::ThresholdNotMet {
                    distinct: 1,
                    threshold: 2
                }
            ),
            "got {err:?}"
        );
        // M (2 of 2) proceeds.
        let met = verify_quorum(
            pid,
            Decision::Approve,
            &[sign(&a, pid), sign(&b, pid)],
            &enrolled,
            2,
        )
        .expect("quorum met");
        assert_eq!(met.distinct_signers, 2);
        // Duplicate signer is not double-counted: two sigs from `a` = 1 distinct.
        let err = verify_quorum(
            pid,
            Decision::Approve,
            &[sign(&a, pid), sign(&a, pid)],
            &enrolled,
            2,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                QuorumError::ThresholdNotMet {
                    distinct: 1,
                    threshold: 2
                }
            ),
            "duplicate signer must not double-count: {err:?}"
        );
    }

    #[test]
    fn empty_inputs_rejected() {
        let op = kp(1);
        let enrolled = vec![op.verifying_key()];
        assert!(matches!(
            verify_quorum("pa", Decision::Approve, &[], &enrolled, 1).unwrap_err(),
            QuorumError::NoSignatures
        ));
        assert!(matches!(
            verify_quorum("pa", Decision::Approve, &[sign(&op, "pa")], &[], 1).unwrap_err(),
            QuorumError::NoEnrolledApprovers
        ));
    }
}
