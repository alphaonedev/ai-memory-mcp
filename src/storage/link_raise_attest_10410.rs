// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10410 (Option B, R-1..R-6) — explicit operator/admin verb to raise a
//! lowered link's `attest_level` after enrolling the signer's key on the
//! destination.
//!
//! `portability::import` / `link_restore` stays strictly `INSERT OR IGNORE`
//! (R-1). Raising requires this explicit verb (CLI `links raise-attest` or
//! admin-authenticated `POST /api/v1/links/raise-attest`), derives the
//! candidate level solely from [`reconcile_imported_link_claim_with`] against
//! the destination's enrolled key for `observed_by` (R-3), enforces strict
//! `rank(new) > rank(stored)` via [`AttestLevel::link_raise_rank`] with a
//! null-safe CAS `WHERE` guard on ALL non-`attest_level` columns (R-2), and
//! appends a `signed_events` row (`event_type = "link.attest_raised"`) in the
//! SAME `IMMEDIATE` / PostgreSQL transaction as the `UPDATE` (R-4). Strictly
//! node-local — never replayed over federation push/pull (R-5).

use std::path::PathBuf;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::identity::attest::{
    DestinationKey, ImportedLinkClaim, LinkAttestDisposition, LinkLowerCause, destination_link_key,
    destination_link_key_in, reconcile_imported_link_claim_with,
};
use crate::identity::sign::SignableLink;
use crate::models::AttestLevel;
use crate::signed_events::{SignedEvent, append_signed_event_no_tx, event_types, payload_hash};
use crate::storage::connection::WriteTxn;

/// Domain separator for the canonical `link.attest_raised` signed-event
/// preimage (R-4).
pub const LINK_ATTEST_RAISED_DOMAIN: &[u8] = b"ai-memory:link.attest_raised:v1\0";

/// Operator/admin request to raise a stored link's `attest_level`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaiseLinkAttestRequest {
    /// Natural key part 1: `source_id`.
    pub source_id: String,
    /// Natural key part 2: `target_id`.
    pub target_id: String,
    /// Natural key part 3: `relation` wire string.
    pub relation: String,
    /// When `true`, target `archived_memory_links`; when `false`, target live
    /// `memory_links`.
    #[serde(default)]
    pub archived: bool,
    /// Optional expected raw signature bytes; if supplied and differing from
    /// the stored row's `signature`, the raise is refused with `Conflict`.
    #[serde(default)]
    pub expected_signature: Option<Vec<u8>>,
    /// Optional expected `observed_by`; if supplied and differing from the
    /// stored row's `observed_by`, the raise is refused with `Conflict`.
    #[serde(default)]
    pub expected_observed_by: Option<String>,
    /// Operator/admin principal recorded on the `link.attest_raised` audit row.
    #[serde(default)]
    pub actor: String,
    /// Optional key directory override (defaults to `default_key_dir()`).
    #[serde(skip)]
    pub key_dir: Option<PathBuf>,
}

/// Successful link attestation raise receipt (returned by CLI, HTTP, and SAL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaiseLinkAttestOutcome {
    pub source_id: String,
    pub target_id: String,
    pub relation: String,
    pub archived: bool,
    pub old_level: AttestLevel,
    pub new_level: AttestLevel,
    /// Hex-encoded 32-byte Ed25519 verifying key that proved the signature.
    pub verifying_key_id: String,
    /// Hex-encoded SHA-256 of the verified signature bytes.
    pub signature_sha256: String,
    /// `signed_events.id` of the `link.attest_raised` row committed in the same tx.
    pub event_id: String,
}

/// Typed failure of a link attestation raise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RaiseLinkAttestError {
    /// No row holds `(source_id, target_id, relation)` in the targeted table.
    NotFound,
    /// Caller's expected bytes differed or a concurrent writer changed the row
    /// before the CAS `UPDATE` ran (0 rows matched).
    Conflict(String),
    /// Row cannot be raised (missing/forged signature, no enrolled key, unknown
    /// stored level, or candidate rank is not strictly greater than stored).
    InvalidInput(String),
    /// Underlying storage or audit-log failure (transaction rolled back).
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

/// Deterministic fault injection for R-6 parity tests (concrete enum, zero
/// `Box<dyn FnOnce>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RaiseLinkTestFault {
    /// Normal production path.
    #[default]
    None,
    /// Mutate the stored row's `source_cid` right before the CAS `UPDATE` to
    /// prove a concurrent change causes 0-row CAS conflict and rollback.
    MutateBeforeCas,
    /// Fail the in-tx `signed_events` append AFTER the CAS `UPDATE` succeeds
    /// to prove the transaction rolls back the `UPDATE` atomically.
    FailAuditAppend,
}

/// Snapshot of every column on a stored `memory_links` / `archived_memory_links`
/// row, used by both backends for verification and the full-row CAS `WHERE`.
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

/// #10410 (R-4) — canonical preimage for `signed_events` (`event_type =
/// "link.attest_raised"`), binding `(source_id, target_id, relation, old_level,
/// new_level, verifying_key_id, signature_sha256)` with length prefixes so
/// SQLite and PostgreSQL derive byte-identical `payload_hash` values.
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

/// #10410 (R-2 + R-3) — shared pure evaluation of a stored link row against the
/// destination's enrolled key for `observed_by`, enforcing strict monotonic
/// rank raising and optional caller byte-pin checks.
///
/// # Errors
///
/// * [`RaiseLinkAttestError::Conflict`] when `expected_signature` or
///   `expected_observed_by` differs from the stored row.
/// * [`RaiseLinkAttestError::InvalidInput`] when the stored level is unknown,
///   the signature is absent/forged, no key is enrolled, or `rank(new) <= rank(old)`.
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

    // R-3: derive the candidate level solely through `reconcile_imported_link_claim_with`.
    // Passing `SelfSigned` as the probe claim causes `reconcile_imported_link_claim_with`
    // to verify the Ed25519 signature against the destination key and derive the proven
    // level strictly from `KeyCustody` (`Own` -> `SelfSigned`, `Peer` -> `PeerAttested`).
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

    // R-2: strict monotonic raise — never lower, never no-op.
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

/// #10410 (SQLite) — atomically raise a stored link's `attest_level` and record
/// the `link.attest_raised` signed event in ONE `BEGIN IMMEDIATE` transaction.
///
/// # Errors
///
/// Returns [`RaiseLinkAttestError`] on missing row, verification failure,
/// non-raising level, CAS conflict, or database/audit failure (with rollback).
pub fn raise_link_attestation(
    conn: &Connection,
    req: &RaiseLinkAttestRequest,
) -> Result<RaiseLinkAttestOutcome, RaiseLinkAttestError> {
    raise_link_attestation_with_fault(conn, req, RaiseLinkTestFault::None)
}

/// Internal entry point supporting deterministic R-6 fault injection.
///
/// # Errors
///
/// Same as [`raise_link_attestation`].
pub fn raise_link_attestation_with_fault(
    conn: &Connection,
    req: &RaiseLinkAttestRequest,
    fault: RaiseLinkTestFault,
) -> Result<RaiseLinkAttestOutcome, RaiseLinkAttestError> {
    crate::storage::record_stop::gate_storage_conn(conn)
        .map_err(|e| RaiseLinkAttestError::Database(e.to_string()))?;

    let txn = WriteTxn::begin(conn)
        .map_err(|e| RaiseLinkAttestError::Database(format!("begin immediate: {e}")))?;

    let row = read_sqlite_link_snapshot(conn, req)?.ok_or(RaiseLinkAttestError::NotFound)?;
    let eval = evaluate_link_raise_candidate(&row, req)?;

    if fault == RaiseLinkTestFault::MutateBeforeCas {
        let mutate_sql = if req.archived {
            "UPDATE archived_memory_links SET source_cid = 'fault-concurrent-cas' \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3"
        } else {
            "UPDATE memory_links SET source_cid = 'fault-concurrent-cas' \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3"
        };
        conn.execute(
            mutate_sql,
            params![&req.source_id, &req.target_id, &req.relation],
        )
        .map_err(|e| RaiseLinkAttestError::Database(format!("fault mutate: {e}")))?;
    }

    // R-2: null-safe (`IS`) CAS `WHERE` guard on ALL non-`attest_level` columns
    // plus `attest_level = ?old`.
    let updated = if req.archived {
        conn.execute(
            "UPDATE archived_memory_links \
             SET attest_level = ?1 \
             WHERE source_id = ?2 AND target_id = ?3 AND relation = ?4 \
               AND attest_level = ?5 \
               AND created_at IS ?6 \
               AND valid_from IS ?7 \
               AND valid_until IS ?8 \
               AND observed_by IS ?9 \
               AND signature IS ?10 \
               AND source_cid IS ?11 \
               AND target_cid IS ?12 \
               AND archived_at IS ?13",
            params![
                eval.new_level.as_str(),
                &row.source_id,
                &row.target_id,
                &row.relation,
                &row.attest_level,
                &row.created_at,
                &row.valid_from,
                &row.valid_until,
                &row.observed_by,
                &row.signature,
                &row.source_cid,
                &row.target_cid,
                &row.archived_at,
            ],
        )
    } else {
        conn.execute(
            "UPDATE memory_links \
             SET attest_level = ?1 \
             WHERE source_id = ?2 AND target_id = ?3 AND relation = ?4 \
               AND attest_level = ?5 \
               AND created_at IS ?6 \
               AND valid_from IS ?7 \
               AND valid_until IS ?8 \
               AND observed_by IS ?9 \
               AND signature IS ?10 \
               AND source_cid IS ?11 \
               AND target_cid IS ?12",
            params![
                eval.new_level.as_str(),
                &row.source_id,
                &row.target_id,
                &row.relation,
                &row.attest_level,
                &row.created_at,
                &row.valid_from,
                &row.valid_until,
                &row.observed_by,
                &row.signature,
                &row.source_cid,
                &row.target_cid,
            ],
        )
    }
    .map_err(|e| RaiseLinkAttestError::Database(format!("cas update link: {e}")))?;

    if updated == 0 {
        return Err(RaiseLinkAttestError::Conflict(
            "concurrent modification detected: CAS guard matched 0 rows".to_string(),
        ));
    }

    // R-4: append `signed_events` (`link.attest_raised`) inside the SAME tx.
    if fault == RaiseLinkTestFault::FailAuditAppend {
        return Err(RaiseLinkAttestError::Database(
            "injected audit append failure (testing rollback)".to_string(),
        ));
    }
    let actor = if req.actor.trim().is_empty() {
        "operator".to_string()
    } else {
        req.actor.clone()
    };
    let now = chrono::Utc::now().to_rfc3339();
    let event = SignedEvent::with_daemon_signature(
        payload_hash(&eval.preimage),
        actor,
        event_types::LINK_ATTEST_RAISED.to_string(),
        now,
        None,
    );
    let anchor = append_signed_event_no_tx(conn, &event)
        .map_err(|e| RaiseLinkAttestError::Database(format!("append signed_event: {e}")))?;

    txn.commit()
        .map_err(|e| RaiseLinkAttestError::Database(format!("commit: {e}")))?;
    anchor.emit_after_commit();

    Ok(RaiseLinkAttestOutcome {
        source_id: row.source_id,
        target_id: row.target_id,
        relation: row.relation,
        archived: req.archived,
        old_level: eval.old_level,
        new_level: eval.new_level,
        verifying_key_id: eval.verifying_key_id,
        signature_sha256: eval.signature_sha256,
        event_id: event.id,
    })
}

fn read_sqlite_link_snapshot(
    conn: &Connection,
    req: &RaiseLinkAttestRequest,
) -> Result<Option<StoredLinkSnapshot>, RaiseLinkAttestError> {
    let sql = if req.archived {
        "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                observed_by, signature, attest_level, source_cid, target_cid, archived_at \
         FROM archived_memory_links \
         WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3"
    } else {
        "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                observed_by, signature, attest_level, source_cid, target_cid, NULL \
         FROM memory_links \
         WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3"
    };
    conn.query_row(
        sql,
        params![&req.source_id, &req.target_id, &req.relation],
        |r| {
            Ok(StoredLinkSnapshot {
                source_id: r.get(0)?,
                target_id: r.get(1)?,
                relation: r.get(2)?,
                created_at: r.get(3)?,
                valid_from: r.get(4)?,
                valid_until: r.get(5)?,
                observed_by: r.get(6)?,
                signature: r.get(7)?,
                attest_level: r.get(8)?,
                source_cid: r.get(9)?,
                target_cid: r.get(10)?,
                archived_at: r.get(11)?,
            })
        },
    )
    .optional()
    .map_err(|e| RaiseLinkAttestError::Database(format!("read link snapshot: {e}")))
}
