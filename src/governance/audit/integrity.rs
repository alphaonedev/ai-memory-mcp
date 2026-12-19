// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Integrity-row envelopes and legacy-cutoff anchor classification.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, VerifyingKey};

use super::constants::{
    AUDIT_ROLLBACK_EVIDENCE_ACTOR, AUDIT_ROLLBACK_EVIDENCE_DECISION, AUDIT_ROLLBACK_EVIDENCE_KIND,
    AUDIT_WATERMARK_ACTOR, AUDIT_WATERMARK_DECISION, AUDIT_WATERMARK_KIND,
    AUDIT_WATERMARK_PAYLOAD_VERSION,
};
use super::forensic_io::{list_forensic_files, open_forensic_file_for_read};
use super::payload::{ForensicDecision, ForensicField, ForensicPayload, live_sink_dir};

pub(crate) enum IntegrityRow<'a> {
    /// #1850 truncation anchor (see [`record_audit_watermark`]).
    AuditWatermark {
        head_sequence: i64,
        head_canonical_hash: &'a str,
        db_id: Option<&'a str>,
    },
    /// #1946 open-time rollback evidence (see
    /// [`apply_rollback_disposition_at_open`]).
    RollbackEvidence {
        anchored_head: i64,
        db_head: i64,
        gap: i64,
    },
    /// #3199 a restore that no verified manifest vouched for.
    RestoreUnverified {
        actor: &'a str,
        kind: &'static str,
        outcome: &'static str,
        detail: &'static str,
        snapshot: &'a Path,
        target: &'a Path,
    },
    /// #10074 (S-3) — the off-table anchor of the single legacy cutoff row
    /// (see [`crate::signed_events::mint_legacy_cutoff`]). Read back by
    /// [`legacy_cutoff_anchor`]; its presence refuses a second mint.
    LegacyCutoff {
        cutoff_sequence: i64,
        cutoff_payload_hash: &'a str,
        db_id: &'a str,
    },
}

/// #10074 — `ForensicDecision.kind` of the legacy cutoff anchor.
pub const LEGACY_CUTOFF_ANCHOR_KIND: &str = "signed_events_legacy_cutoff";

/// #10074 — reserved pseudo-actor of the legacy cutoff anchor.
const LEGACY_CUTOFF_ANCHOR_ACTOR: &str = "audit:legacy-cutoff";

/// #10074 — `ForensicDecision.decision` of the legacy cutoff anchor.
const LEGACY_CUTOFF_ANCHOR_DECISION: &str = "legacy_cutoff";

/// #10074 — schema version of the legacy cutoff anchor payload.
const LEGACY_CUTOFF_ANCHOR_PAYLOAD_VERSION: i64 = 1;

impl IntegrityRow<'_> {
    /// `(actor, decision, kind, payload)` for the signed row; integrity rows
    /// carry an empty `rule_id`.
    pub(super) fn into_parts(self) -> (String, &'static str, &'static str, ForensicPayload) {
        match self {
            Self::AuditWatermark {
                head_sequence,
                head_canonical_hash,
                db_id,
            } => {
                let mut payload = ForensicPayload::new()
                    .number("v", AUDIT_WATERMARK_PAYLOAD_VERSION)
                    .number("head_sequence", head_sequence)
                    // System-computed hex; written verbatim for the readers.
                    .push(
                        "head_canonical_hash",
                        ForensicField::Value(head_canonical_hash.into()),
                    );
                // v1.0.0 #2955 — PRESENT-ONLY db_id binding (see
                // `record_audit_watermark`).
                if let Some(id) = db_id {
                    payload = payload.push("db_id", ForensicField::Value(id.into()));
                }
                (
                    AUDIT_WATERMARK_ACTOR.to_string(),
                    AUDIT_WATERMARK_DECISION,
                    AUDIT_WATERMARK_KIND,
                    payload,
                )
            }
            Self::RollbackEvidence {
                anchored_head,
                db_head,
                gap,
            } => (
                AUDIT_ROLLBACK_EVIDENCE_ACTOR.to_string(),
                AUDIT_ROLLBACK_EVIDENCE_DECISION,
                AUDIT_ROLLBACK_EVIDENCE_KIND,
                ForensicPayload::new()
                    .number("anchored_head", anchored_head)
                    .number("db_head", db_head)
                    .number("gap", gap),
            ),
            Self::RestoreUnverified {
                actor,
                kind,
                outcome,
                detail,
                snapshot,
                target,
            } => (
                actor.to_string(),
                "allow",
                kind,
                ForensicPayload::new()
                    .label("outcome", outcome)
                    .label("detail", detail)
                    .path("snapshot", snapshot)
                    .path("target", target),
            ),
            Self::LegacyCutoff {
                cutoff_sequence,
                cutoff_payload_hash,
                db_id,
            } => (
                LEGACY_CUTOFF_ANCHOR_ACTOR.to_string(),
                LEGACY_CUTOFF_ANCHOR_DECISION,
                LEGACY_CUTOFF_ANCHOR_KIND,
                ForensicPayload::new()
                    .number("v", LEGACY_CUTOFF_ANCHOR_PAYLOAD_VERSION)
                    .number("cutoff_sequence", cutoff_sequence)
                    // System-computed hex; written verbatim for the reader.
                    .push(
                        "cutoff_payload_hash",
                        ForensicField::Value(cutoff_payload_hash.into()),
                    )
                    .push("db_id", ForensicField::Value(db_id.into())),
            ),
        }
    }
}

/// #10103 — what the forensic log says about the legacy cutoff anchor of one
/// database. A line is used only after its signature verified under the
/// daemon key; any anchor line for the database that does not verify, or a
/// log that cannot be read, is [`LegacyCutoffAnchor::Unverified`] with the
/// exact defect, never a fallback to another line and never `Absent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyCutoffAnchor {
    /// The log was read in full and holds no anchor line for the database.
    Absent,
    /// Every anchor line for the database verified and they agree.
    Verified {
        /// Highest sequence the cutoff covers (the cutoff row is one above).
        cutoff_sequence: i64,
        /// Lower-hex `payload_hash` of the cutoff row.
        cutoff_payload_hash: String,
    },
    /// The anchor cannot be trusted; the reason is exact.
    Unverified(LegacyCutoffAnchorDefect),
}

/// #10103 — the exact reason a legacy cutoff anchor is not trusted. `line`
/// is 1-based within `file`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyCutoffAnchorDefect {
    /// The sink directory, its listing, a file or a line could not be read.
    Unreadable(String),
    /// An anchor line for the database carries no signature.
    Unsigned { file: PathBuf, line: usize },
    /// The signature of an anchor line for the database does not verify.
    BadSignature { file: PathBuf, line: usize },
    /// A line names the anchor kind but is not a well-formed anchor.
    Malformed { file: PathBuf, line: usize },
    /// Two verified anchor lines for the database disagree.
    Conflicting,
}

impl std::fmt::Display for LegacyCutoffAnchorDefect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(detail) => write!(f, "the forensic log cannot be read: {detail}"),
            Self::Unsigned { file, line } => {
                write!(f, "line {line} of {} is unsigned", file.display())
            }
            Self::BadSignature { file, line } => write!(
                f,
                "line {line} of {}: its signature does not verify",
                file.display()
            ),
            Self::Malformed { file, line } => {
                write!(f, "line {line} of {} is a malformed anchor", file.display())
            }
            Self::Conflicting => f.write_str("two signed anchors disagree"),
        }
    }
}

/// #10103 — verify the forensic signature of `row` under `vk`.
fn anchor_signature_verifies(row: &ForensicDecision, vk: &VerifyingKey) -> bool {
    let Ok(bytes) = B64.decode(row.sig.as_bytes()) else {
        return false;
    };
    let Ok(arr) = <[u8; 64]>::try_from(bytes.as_slice()) else {
        return false;
    };
    vk.verify_strict(&row.canonical_bytes(), &Signature::from_bytes(&arr))
        .is_ok()
}

/// #10103 — classify one parsed anchor line of `db_id`: `None` for a line of
/// another database, else the verified fields or the exact defect.
fn classify_anchor_line(
    row: &ForensicDecision,
    db_id: &str,
    vk: &VerifyingKey,
    file: &Path,
    line: usize,
) -> Option<Result<(i64, String), LegacyCutoffAnchorDefect>> {
    let malformed = || LegacyCutoffAnchorDefect::Malformed {
        file: file.to_path_buf(),
        line,
    };
    let Some(line_db) = row.payload.get("db_id").and_then(serde_json::Value::as_str) else {
        return Some(Err(malformed()));
    };
    if line_db != db_id {
        return None;
    }
    if row.sig.is_empty() {
        return Some(Err(LegacyCutoffAnchorDefect::Unsigned {
            file: file.to_path_buf(),
            line,
        }));
    }
    if !anchor_signature_verifies(row, vk) {
        return Some(Err(LegacyCutoffAnchorDefect::BadSignature {
            file: file.to_path_buf(),
            line,
        }));
    }
    let version = row.payload.get("v").and_then(serde_json::Value::as_i64);
    let seq = row
        .payload
        .get("cutoff_sequence")
        .and_then(serde_json::Value::as_i64);
    let hash = row
        .payload
        .get("cutoff_payload_hash")
        .and_then(serde_json::Value::as_str);
    match (version, seq, hash) {
        (Some(LEGACY_CUTOFF_ANCHOR_PAYLOAD_VERSION), Some(seq), Some(hash)) => {
            Some(Ok((seq, hash.to_string())))
        }
        _ => Some(Err(malformed())),
    }
}

/// #10074 (S-3), #10103 — the legacy cutoff anchor for `db_id` in ANY
/// forensic file of the live sink, each line used only after its signature
/// verified under `vk` (the daemon key, which also signs the sink). Every
/// file is scanned (not only the newest two) because a cutoff is minted once
/// per database lifetime and its anchor must refuse a re-mint for as long as
/// the forensic log keeps it. Fail-closed: a sink that is down or unreadable
/// is `Unverified(Unreadable)`, never `Absent`.
#[must_use]
pub fn legacy_cutoff_anchor(db_id: &str, vk: &VerifyingKey) -> LegacyCutoffAnchor {
    let unreadable =
        |d: String| LegacyCutoffAnchor::Unverified(LegacyCutoffAnchorDefect::Unreadable(d));
    let Some(dir) = live_sink_dir() else {
        return unreadable("the forensic sink is not running".to_string());
    };
    let files = match list_forensic_files(&dir) {
        Ok(files) => files,
        Err(e) => return unreadable(format!("{}: {e:#}", dir.display())),
    };
    let mut found: Option<(i64, String)> = None;
    for file in &files {
        let f = match open_forensic_file_for_read(file) {
            Ok(f) => f,
            Err(e) => return unreadable(format!("{}: {e}", file.display())),
        };
        for (idx, line) in BufReader::new(f).lines().enumerate() {
            let line_no = idx + 1;
            let line = match line {
                Ok(line) => line,
                Err(e) => return unreadable(format!("line {line_no} of {}: {e}", file.display())),
            };
            let row = match serde_json::from_str::<ForensicDecision>(&line) {
                Ok(row) if row.kind == LEGACY_CUTOFF_ANCHOR_KIND => row,
                Ok(_) => continue,
                Err(_) if line.contains(LEGACY_CUTOFF_ANCHOR_KIND) => {
                    return LegacyCutoffAnchor::Unverified(LegacyCutoffAnchorDefect::Malformed {
                        file: file.clone(),
                        line: line_no,
                    });
                }
                Err(_) => continue,
            };
            match classify_anchor_line(&row, db_id, vk, file, line_no) {
                None => {}
                Some(Err(defect)) => return LegacyCutoffAnchor::Unverified(defect),
                Some(Ok(fields)) => match &found {
                    Some(prev) if *prev != fields => {
                        return LegacyCutoffAnchor::Unverified(
                            LegacyCutoffAnchorDefect::Conflicting,
                        );
                    }
                    _ => found = Some(fields),
                },
            }
        }
    }
    match found {
        Some((cutoff_sequence, cutoff_payload_hash)) => LegacyCutoffAnchor::Verified {
            cutoff_sequence,
            cutoff_payload_hash,
        },
        None => LegacyCutoffAnchor::Absent,
    }
}
