// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` (`SEC-P2-6`) — bounded reader for `restore-sanctions.log`, split
//! out of `rollback.rs` to stay under the QUAL-10 module-size ceiling.

use std::io::{BufRead, BufReader, Read};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::Signature;

use super::constants::{
    AUDIT_TRACE_TARGET, RESTORE_SANCTION_DOMAIN, RESTORE_SANCTION_LOG_FILENAME,
    RESTORE_SANCTION_VERSION,
};
use super::forensic_io::open_forensic_file_for_read;
use super::keys::witness_key_dir;
use super::rollback::SanctionedRestoreWire;

/// `#10830` (`SEC-P2-6`) — maximum bytes scanned from `restore-sanctions.log`
/// per open (1 MiB) so an oversized sanction file cannot OOM store open.
pub const RESTORE_SANCTION_LOG_MAX_BYTES: u64 = 1024 * 1024;
/// `#10830` (`SEC-P2-6`) — maximum lines scanned from `restore-sanctions.log`.
pub const RESTORE_SANCTION_LOG_MAX_LINES: usize = 4_096;

#[must_use]
pub(super) fn restore_sanction_clears(
    anchored_head: i64,
    db_head: i64,
    db_id: Option<&str>,
) -> bool {
    let Some(operator_pubkey) = crate::governance::rules_store::resolve_operator_pubkey() else {
        return false;
    };
    let Ok(dir) = witness_key_dir() else {
        return false;
    };
    let path = dir.join(RESTORE_SANCTION_LOG_FILENAME);
    let Ok(f) = open_forensic_file_for_read(&path) else {
        return false;
    };
    if f.metadata()
        .is_ok_and(|m| m.len() > RESTORE_SANCTION_LOG_MAX_BYTES)
    {
        tracing::warn!(
            target: AUDIT_TRACE_TARGET,
            max_bytes = RESTORE_SANCTION_LOG_MAX_BYTES,
            "restore-sanctions log exceeds size cap; refusing to clear rollback evidence"
        );
        return false;
    }
    let mut reader = BufReader::new(f.take(RESTORE_SANCTION_LOG_MAX_BYTES.saturating_add(1)));
    let mut raw = Vec::new();
    let mut bytes_read = 0u64;
    let mut lines_scanned = 0usize;
    loop {
        if lines_scanned >= RESTORE_SANCTION_LOG_MAX_LINES {
            tracing::warn!(
                target: AUDIT_TRACE_TARGET,
                max_lines = RESTORE_SANCTION_LOG_MAX_LINES,
                "restore-sanctions log exceeded line cap; stopping scan"
            );
            break;
        }
        raw.clear();
        match reader.read_until(b'\n', &mut raw) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                bytes_read = bytes_read.saturating_add(n as u64);
                if bytes_read > RESTORE_SANCTION_LOG_MAX_BYTES {
                    tracing::warn!(
                        target: AUDIT_TRACE_TARGET,
                        max_bytes = RESTORE_SANCTION_LOG_MAX_BYTES,
                        "restore-sanctions log grew past size cap during scan; refusing to clear rollback evidence"
                    );
                    return false;
                }
            }
        }
        lines_scanned += 1;
        let Ok(line) = std::str::from_utf8(&raw) else {
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(record_val) = val.get("record") else {
            continue;
        };
        let Ok(wire) = serde_json::from_value::<SanctionedRestoreWire>(record_val.clone()) else {
            continue;
        };
        if wire.dst != RESTORE_SANCTION_DOMAIN || wire.v != RESTORE_SANCTION_VERSION {
            continue;
        }
        let Some(sig_b64) = val.get("sig").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Ok(sig_bytes) = B64.decode(sig_b64) else {
            continue;
        };
        let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
            continue;
        };
        let sig = Signature::from_bytes(&sig_arr);
        let Ok(canon) = serde_json::to_vec(&wire) else {
            continue;
        };
        if operator_pubkey.verify_strict(&canon, &sig).is_err() {
            continue;
        }
        if wire.old_head != anchored_head || wire.new_head > db_head {
            continue;
        }
        match (wire.db_id.as_deref(), db_id) {
            (Some(sid), Some(mine)) if sid == mine => return true,
            (Some(_), _) => continue,
            (None, _) => {
                tracing::warn!(
                    target: AUDIT_TRACE_TARGET,
                    "LEGACY id-less restore sanction cleared rollback evidence (#2370 one-release \
                     window) — re-run `ai-memory audit restore-attest --sign` so the sanction \
                     binds this database's identity and cannot clear a sibling database."
                );
                return true;
            }
        }
    }
    false
}
