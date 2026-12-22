// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Offline forensic hash-chain and Ed25519 signature verifier.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, VerifyingKey};

use super::constants::CHAIN_HEAD_PREV_HASH;
use super::forensic_io::{
    file_date, list_forensic_files, open_forensic_file_for_read, parse_iso_date,
};
use super::payload::ForensicDecision;

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerifyReport {
    pub total_lines: u64,
    pub unsigned_lines: u64,
    pub first_failure: Option<VerifyFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyFailure {
    pub line_number: u64,
    pub file: PathBuf,
    pub kind: VerifyFailureKind,
    pub detail: String,
}

/// Why the governance forensic-bundle Ed25519-signed chain
/// (`signed_events` rows / exported `ForensicDecision` JSONL files)
/// failed to verify.
///
/// # Disambiguation (issue #970)
///
/// A sibling enum [`crate::audit::VerifyFailureKind`] exists for the
/// **per-line `AuditEvent` hash chain** under `audit/`. Despite the
/// shared name, the two enums verify different chain shapes and
/// have different variant sets:
///
/// - `governance::audit::VerifyFailureKind` (this enum): `Parse`,
///   `ChainBreak`, `Signature`. The forensic chain signs each row
///   with an Ed25519 key (`Signature`) and verifies the cross-row
///   hash pointer (`ChainBreak`). It has no per-line `SelfHash`
///   variant (signature verification subsumes it).
/// - `audit::VerifyFailureKind`: `Parse`, `SelfHash`, `ChainBreak`,
///   `Sequence`. The audit chain hashes each line's canonical
///   bytes (`SelfHash`) and verifies a monotonically increasing
///   line counter (`Sequence`). It does NOT carry per-row
///   signatures.
///
/// They are call-site-disambiguated by their module path. See
/// `docs/internal/enum-proliferation-audit-970.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyFailureKind {
    Parse,
    ChainBreak,
    Signature,
}

/// Walk every forensic file under `dir` whose date is `>= since` and
/// verify the hash chain + every signature against `public_key`.
///
/// # Errors
/// - The directory cannot be enumerated.
/// - A file cannot be opened.
pub fn verify_since(
    dir: &Path,
    since: &str,
    public_key: Option<&VerifyingKey>,
) -> Result<VerifyReport> {
    let cutoff = parse_iso_date(since)?;
    let files = list_forensic_files(dir)?;
    let mut prev_hash = CHAIN_HEAD_PREV_HASH.to_string();
    let mut total: u64 = 0;
    let mut unsigned: u64 = 0;

    for file in &files {
        let date = file_date(file)?;
        if date >= cutoff {
            break;
        }
        let f = open_forensic_file_for_read(file)
            .with_context(|| crate::errors::msg::opening(file.display()))?;
        for line in BufReader::new(f).lines() {
            let Ok(line) = line else { continue };
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(row) = serde_json::from_str::<ForensicDecision>(&line) {
                prev_hash = row.self_hash();
            }
        }
    }

    for file in &files {
        let date = file_date(file)?;
        if date < cutoff {
            continue;
        }
        let f = open_forensic_file_for_read(file)
            .with_context(|| crate::errors::msg::opening(file.display()))?;
        for (idx, line) in BufReader::new(f).lines().enumerate() {
            let line_no = (idx as u64) + 1;
            let line = line.with_context(|| format!("reading {}:{line_no}", file.display()))?;
            if line.trim().is_empty() {
                continue;
            }
            let row: ForensicDecision = match serde_json::from_str(&line) {
                Ok(r) => r,
                Err(e) => {
                    return Ok(VerifyReport {
                        total_lines: total,
                        unsigned_lines: unsigned,
                        first_failure: Some(VerifyFailure {
                            line_number: line_no,
                            file: file.clone(),
                            kind: VerifyFailureKind::Parse,
                            detail: format!("malformed JSON: {e}"),
                        }),
                    });
                }
            };

            total += 1;

            if row.prev_hash != prev_hash {
                return Ok(VerifyReport {
                    total_lines: total,
                    unsigned_lines: unsigned,
                    first_failure: Some(VerifyFailure {
                        line_number: line_no,
                        file: file.clone(),
                        kind: VerifyFailureKind::ChainBreak,
                        detail: format!(
                            "prev_hash mismatch: expected {prev_hash}, got {}",
                            row.prev_hash
                        ),
                    }),
                });
            }

            if row.sig.is_empty() {
                unsigned += 1;
            } else if let Some(pk) = public_key {
                let canonical = row.canonical_bytes();
                let sig_bytes = match B64.decode(row.sig.as_bytes()) {
                    Ok(b) => b,
                    Err(e) => {
                        return Ok(VerifyReport {
                            total_lines: total,
                            unsigned_lines: unsigned,
                            first_failure: Some(VerifyFailure {
                                line_number: line_no,
                                file: file.clone(),
                                kind: VerifyFailureKind::Signature,
                                detail: format!("base64 decode failed: {e}"),
                            }),
                        });
                    }
                };
                if sig_bytes.len() != 64 {
                    return Ok(VerifyReport {
                        total_lines: total,
                        unsigned_lines: unsigned,
                        first_failure: Some(VerifyFailure {
                            line_number: line_no,
                            file: file.clone(),
                            kind: VerifyFailureKind::Signature,
                            detail: format!("signature has {} bytes, expected 64", sig_bytes.len()),
                        }),
                    });
                }
                let mut sig_arr = [0u8; 64];
                sig_arr.copy_from_slice(&sig_bytes);
                let sig = Signature::from_bytes(&sig_arr);
                // #1899 — verify_strict so the forensic-chain walker rejects
                // the same non-canonical / malleable Ed25519 signatures the
                // forensic-bundle verifier (bundle.rs verify_strict) and
                // identity::verify already reject. Keeps "one verifying key
                // validates both chains uniformly" true.
                if let Err(e) = pk.verify_strict(&canonical, &sig) {
                    return Ok(VerifyReport {
                        total_lines: total,
                        unsigned_lines: unsigned,
                        first_failure: Some(VerifyFailure {
                            line_number: line_no,
                            file: file.clone(),
                            kind: VerifyFailureKind::Signature,
                            detail: crate::errors::msg::signature_verify_failed(e),
                        }),
                    });
                }
            }

            prev_hash = row.self_hash();
        }
    }

    Ok(VerifyReport {
        total_lines: total,
        unsigned_lines: unsigned,
        first_failure: None,
    })
}
