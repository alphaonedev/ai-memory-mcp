// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic pending-action decision attestation helpers (#8542,
//! `ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies; re-exported from
//! `crate::storage::pending_decision_sig_8542` so existing callers compile
//! unchanged during Phase 3A.

use chrono::{DateTime, SecondsFormat, SubsecRound, Utc};
use serde::{Deserialize, Serialize};

use crate::governance::daemon_signer::{self, DaemonDomain};
use crate::models::Approval;

/// Current canonical preimage layout version stored in `decision_sig_version`.
pub const DECISION_SIG_VERSION_V1: i32 = 1;

/// At-rest attestation state reported as `decision_attestation` on read paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionAttestation {
    /// Stored daemon Ed25519 signature verified over the row's canonical fields.
    Verified,
    /// Signature present (or half-populated) but failed verification.
    Invalid,
    /// Pre-migration or unsigned decision row (`decision_sig IS NULL`); never verified.
    LegacyUnsigned,
}

impl DecisionAttestation {
    /// Canonical wire string for `PendingAction.decision_attestation`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Invalid => "invalid",
            Self::LegacyUnsigned => "legacy_unsigned",
        }
    }
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Normalize an RFC 3339 timestamp to UTC microsecond `SecondsFormat::Micros`
/// so `+00:00` vs `Z` formatting differences between SQLite and PostgreSQL
/// never cause false signature mismatches while any tampered timestamp fails.
fn canonical_timestamp(raw: &str) -> String {
    DateTime::parse_from_rfc3339(raw).map_or_else(
        |_| raw.to_string(),
        |dt| {
            dt.with_timezone(&Utc)
                .trunc_subsecs(6)
                .to_rfc3339_opts(SecondsFormat::Micros, true)
        },
    )
}

/// Deterministic, length-prefixed v1 canonical preimage for a `pending_actions`
/// decision row (`pending_id`, `status`, `decided_by`, `decided_at`, `approvals`).
#[must_use]
pub fn canonical_decision_bytes(
    pending_id: &str,
    status: &str,
    decided_by: Option<&str>,
    decided_at: Option<&str>,
    approvals: &[Approval],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&1_u32.to_be_bytes());
    push_len_prefixed(&mut out, pending_id.as_bytes());
    push_len_prefixed(&mut out, status.as_bytes());
    match decided_by {
        Some(who) => {
            out.push(1);
            push_len_prefixed(&mut out, who.as_bytes());
        }
        None => out.push(0),
    }
    match decided_at {
        Some(at) => {
            out.push(1);
            let canon = canonical_timestamp(at);
            push_len_prefixed(&mut out, canon.as_bytes());
        }
        None => out.push(0),
    }
    let vote_count = u32::try_from(approvals.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&vote_count.to_be_bytes());
    for vote in approvals {
        push_len_prefixed(&mut out, vote.agent_id.as_bytes());
        let canon_at = canonical_timestamp(&vote.approved_at);
        push_len_prefixed(&mut out, canon_at.as_bytes());
    }
    out
}

/// Sign a pending-action decision with the installed daemon Ed25519 key under
/// [`DaemonDomain::PendingDecision`]. Returns `(Some(sig), Some(version))` when
/// the daemon key is installed, or `(None, None)` when no key is installed.
#[must_use]
pub fn sign_decision(
    pending_id: &str,
    status: &str,
    decided_by: Option<&str>,
    decided_at: Option<&str>,
    approvals: &[Approval],
) -> (Option<Vec<u8>>, Option<i32>) {
    let body = canonical_decision_bytes(pending_id, status, decided_by, decided_at, approvals);
    match daemon_signer::sign(DaemonDomain::PendingDecision, &body) {
        Some((sig, _)) => (Some(sig), Some(DECISION_SIG_VERSION_V1)),
        None => (None, None),
    }
}

/// Compute `PendingAction.decision_attestation` for a stored row.
#[must_use]
pub fn attest_decision_row(
    pending_id: &str,
    status: &str,
    decided_by: Option<&str>,
    decided_at: Option<&str>,
    approvals: &[Approval],
    decision_sig: Option<&[u8]>,
    decision_sig_version: Option<i32>,
) -> Option<String> {
    let has_decision_state = status != "pending"
        || decided_by.is_some()
        || decided_at.is_some()
        || !approvals.is_empty()
        || decision_sig.is_some()
        || decision_sig_version.is_some();
    if !has_decision_state {
        return None;
    }
    let verdict = match (decision_sig, decision_sig_version) {
        (None, None) => DecisionAttestation::LegacyUnsigned,
        (Some(sig), Some(DECISION_SIG_VERSION_V1)) => {
            let body =
                canonical_decision_bytes(pending_id, status, decided_by, decided_at, approvals);
            match daemon_signer::verifying_key() {
                Some(vk)
                    if daemon_signer::verify(&vk, DaemonDomain::PendingDecision, &body, sig) =>
                {
                    DecisionAttestation::Verified
                }
                _ => DecisionAttestation::Invalid,
            }
        }
        _ => DecisionAttestation::Invalid,
    };
    Some(verdict.as_str().to_string())
}
