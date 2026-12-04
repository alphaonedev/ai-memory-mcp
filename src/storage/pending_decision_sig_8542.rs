// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8542 — at-rest cryptographic attestation of `pending_actions` approval /
//! rejection decisions and consensus votes.
//!
//! Every decision write (`decide_pending_action`, `approve_execute_pending_action`,
//! and consensus vote appends) signs a versioned canonical preimage covering
//! `(pending_id, status, decided_by, decided_at, approvals)` with the daemon's
//! Ed25519 key under [`crate::governance::daemon_signer::DaemonDomain::PendingDecision`]
//! and persists `(decision_sig, decision_sig_version)` in `pending_actions`
//! (schema `v109`).
//!
//! Every read path (`GET /api/v1/pending`, MCP `memory_pending_list`,
//! `get_pending_action`, `list_pending_actions`) verifies the stored signature
//! against the installed daemon verifying key and reports `decision_attestation`:
//! - `"verified"` — signature present, version `1`, and Ed25519 verification
//!   succeeded over the canonical preimage of the stored row.
//! - `"invalid"` — signature present (or half-populated `(sig, version)` pair)
//!   but verification failed (tampered `decided_by`/`decided_at`/`status`/`approvals`,
//!   unknown layout version, or no daemon verifying key installed).
//! - `"legacy_unsigned"` — pre-migration / unsigned decided or voted row
//!   (`decision_sig IS NULL AND decision_sig_version IS NULL`); never `"verified"`.

use anyhow::Result;
use chrono::{DateTime, SecondsFormat, SubsecRound, Utc};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::governance::daemon_signer::{self, DaemonDomain};
use crate::models::Approval;

/// Current canonical preimage layout version stored in `decision_sig_version`.
pub const DECISION_SIG_VERSION_V1: i32 = 1;

/// Column name for the Ed25519 decision signature on `pending_actions`.
pub const COL_DECISION_SIG: &str = "decision_sig";

/// Column name for the decision-signature format version on `pending_actions`.
pub const COL_DECISION_SIG_VERSION: &str = "decision_sig_version";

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

/// Current UTC instant truncated to microsecond precision so SQLite RFC 3339
/// text and PostgreSQL `TIMESTAMPTZ` (microsecond resolution) round-trip
/// identically through [`canonical_decision_bytes`].
#[must_use]
pub fn utc_now_micros() -> DateTime<Utc> {
    Utc::now().trunc_subsecs(6)
}

/// Format `ts` with exact microsecond UTC precision (`...Z`).
#[must_use]
pub fn format_utc_micros(ts: DateTime<Utc>) -> String {
    ts.trunc_subsecs(6)
        .to_rfc3339_opts(SecondsFormat::Micros, true)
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
///
/// Returns `None` only for an untouched, undecided `pending` row with no
/// recorded `decided_by`, no `approvals`, and no signature columns. Every
/// decided, voted, or signed row receives `Some("verified" | "invalid" | "legacy_unsigned")`.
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

/// SQLite v109 migration (#8542): idempotently add `decision_sig` and
/// `decision_sig_version` to `pending_actions` (canonical DDL:
/// `migrations/sqlite/0092_v109_pending_decision_sig.sql`; Postgres twin:
/// `migrations/postgres/0065_v109_pending_decision_sig.sql`).
///
/// # Errors
/// Propagates any SQLite pragma or `ALTER TABLE` error.
pub(super) fn migrate_v109(conn: &Connection) -> Result<()> {
    let mut has_sig = false;
    let mut has_ver = false;
    {
        let mut stmt = conn.prepare("PRAGMA table_info(pending_actions)")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            if name == COL_DECISION_SIG {
                has_sig = true;
            } else if name == COL_DECISION_SIG_VERSION {
                has_ver = true;
            }
        }
    }
    if !has_sig {
        conn.execute(
            "ALTER TABLE pending_actions ADD COLUMN decision_sig BLOB",
            [],
        )?;
    }
    if !has_ver {
        conn.execute(
            "ALTER TABLE pending_actions ADD COLUMN decision_sig_version INTEGER",
            [],
        )?;
    }
    Ok(())
}
