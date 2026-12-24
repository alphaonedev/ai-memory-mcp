// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Off-database head-anchor log, restore sanctions, and rollback enforcement.

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};

use super::constants::{
    AUDIT_TRACE_TARGET, HEAD_ANCHOR_LOG_FILENAME, REQUIRE_ROLLBACK_CHECK_ENV,
    RESTORE_SANCTION_DOMAIN, RESTORE_SANCTION_LOG_FILENAME, RESTORE_SANCTION_VERSION,
    ROLLBACK_SOURCE_WITNESS_LOG,
};
use super::forensic_io::{
    env_flag_enabled, open_for_append_line_aligned, open_forensic_file_for_read,
};
use super::integrity::IntegrityRow;
use super::keys::{load_enrolled_witness_pubkey, witness_key_dir};
use super::roles::{RollbackWire, parse_witness_wire};
use super::sink_lifecycle::record_integrity;

/// K2 — `true` when [`REQUIRE_ROLLBACK_CHECK_ENV`] is set truthy (fail-closed:
/// a rollback EVIDENCE verdict or an unpinnable anchor refuses `db::open`).
/// Default `false` (emit-evidence-and-continue).
#[must_use]
pub fn require_rollback_check_enabled() -> bool {
    env_flag_enabled(REQUIRE_ROLLBACK_CHECK_ENV)
}

/// v1.0.0 #1946 A — the OSS rollback-counter binding for a witness emission at
/// `signed_head_sequence`: `value` = the head sequence, `source` = the
/// off-table head-anchor log. Threaded into [`build_signed_witness_checkpoint`]
/// so every v1.0 witness is a `v: 2` record.
#[must_use]
pub fn rollback_counter_for(signed_head_sequence: i64) -> RollbackWire {
    RollbackWire {
        value: signed_head_sequence,
        source: ROLLBACK_SOURCE_WITNESS_LOG.to_string(),
    }
}

/// v1.0.0 #1946 B — append a signed witness checkpoint to the OFF-TABLE
/// head-anchor log (fire-and-forget). One JSON line per emission on the
/// [`WITNESS_KEY_DIR_ENV`] mount; a naive `DELETE FROM …` / DB-file rollback
/// does not touch it, so `db::open` can later read the high-water head back.
///
/// A no-op (Ok) when the witness custody dir cannot be resolved or does not
/// exist (opt-in: a deployment with no enrolled witness key never emits a
/// witness in the first place). Errors are logged + swallowed by the caller.
pub fn append_head_anchor(cp: &crate::models::Checkpoint) {
    if let Err(e) = try_append_head_anchor(cp, false) {
        tracing::warn!(
            target: AUDIT_TRACE_TARGET,
            "off-table head-anchor append failed (swallowed): {e:#}"
        );
    }
}

/// Append a checkpoint to the off-table anchor and make the append durable.
///
/// This is the strict final-certification sibling of [`append_head_anchor`].
///
/// # Errors
/// Returns an error when the custody directory cannot be resolved, or when
/// serialization, append, file synchronization, or directory synchronization
/// fails.
pub fn append_head_anchor_durable(cp: &crate::models::Checkpoint) -> Result<()> {
    try_append_head_anchor(cp, true)
}

fn try_append_head_anchor(cp: &crate::models::Checkpoint, durable: bool) -> Result<()> {
    let dir = witness_key_dir()?;
    if !dir.exists() {
        return Ok(());
    }
    let path = dir.join(HEAD_ANCHOR_LOG_FILENAME);
    let created = !path.exists();
    let line = serde_json::to_string(cp).context("serialise head-anchor checkpoint")?;
    let mut f = open_for_append_line_aligned(&path)
        .with_context(|| format!("open head-anchor log at {}", path.display()))?;
    writeln!(f, "{line}").context("append head-anchor line")?;
    if durable {
        f.sync_all().context("fsync head-anchor log")?;
        if created {
            sync_anchor_directory(&dir)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn sync_anchor_directory(dir: &Path) -> Result<()> {
    File::open(dir)
        .with_context(|| format!("open witness anchor directory at {}", dir.display()))?
        .sync_all()
        .context("fsync witness anchor directory")
}

#[cfg(not(unix))]
fn sync_anchor_directory(_dir: &Path) -> Result<()> {
    Ok(())
}

/// v1.0.0 #2942 — is there ANY surviving line in the OFF-TABLE head-anchor log,
/// regardless of whether it K1-pins? The cold-boot carve-out
/// ([`compute_rollback_verdict_for_report`]) uses this as the fresh-vs-wiped
/// discriminator when the witness pin is NOT YET enrolled ([`AnchorScan::Unpinnable`]):
/// a genuinely FRESH node has no anchor log at all, whereas a DB that ran under
/// require-mode and was later wiped (its `signed_events` emptied AND its witness
/// key stripped, so the pin is now unresolvable) left anchor lines behind on the
/// mount — those must keep it fail-closed.
///
/// Reads the RAW file only — no pin / signature authority (that is
/// [`scan_head_anchor_log`]'s job). An unresolvable custody dir or a `NotFound`
/// log is "no surviving anchor" (nothing to convict FROM: an empty-chain opener
/// has no same-db truncation this could hide; the destroy-the-whole-mount case
/// is the documented off-host-witness residual, not this lane). A log that
/// EXISTS but is unreadable fails CLOSED (treated as a surviving anchor).
fn off_table_head_anchor_present() -> bool {
    let Ok(dir) = witness_key_dir() else {
        return false;
    };
    anchor_log_has_a_line(&dir.join(HEAD_ANCHOR_LOG_FILENAME))
}

/// [`off_table_head_anchor_present`] on one path. #4303 — opened never
/// through a link and never blocking on a FIFO (a FIFO here hung every db
/// open). A refused or unreadable file is an error other than `NotFound`, so
/// it reads as a surviving anchor (fail closed).
pub(super) fn anchor_log_has_a_line(path: &Path) -> bool {
    match open_forensic_file_for_read(path) {
        Ok(f) => BufReader::new(f)
            .lines()
            .any(|l| l.is_ok_and(|s| !s.trim().is_empty())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

/// v1.0.0 #1946 B — read the highest witness-signed head anchored in the
/// OFF-TABLE head-anchor log, K1-pinned against the enrolled witness pubkey.
///
/// Returns `None` — anchor ABSENT or UNPINNABLE → the safe WITHHOLD posture —
/// when: the custody dir / log file is missing, no witness pubkey is enrolled
/// out-of-band (K1 pin authority unavailable), or no line both K1-pins AND
/// signature-verifies. Every non-pinning / non-verifying line is skipped
/// (never trusted), so a forged anchor line cannot lower the high-water mark.
///
/// v1.0.0 #2370 — `db_id` scopes the shared anchor log PER DATABASE: a v3
/// line carrying a different `db_id` is skipped (it anchors a sibling DB on
/// the same witness mount), while legacy id-less v1/v2 lines are counted
/// CONSERVATIVELY for every opener (one-release window, over-detect toward
/// Evidence — never suppression). `db_id = None` (an opener with no genesis /
/// empty chain) counts EVERY pinned line, preserving the head-0-below-anchor
/// Evidence contract.
/// #10384 — maximum tail byte window read per store open from the off-table
/// `head-anchor.log`. Logs larger than this bound seek to the tail and fail
/// closed (`AnchorScan::BudgetExceeded`) unless the tail itself already proves
/// a rollback (`tail_high > db_head`).
pub const HEAD_ANCHOR_LOG_MAX_SCAN_BYTES: u64 = 4 * 1024 * 1024;

/// #10384 — maximum non-empty lines parsed per store open from
/// `head-anchor.log`. Exceeding this bound stops scanning and fails closed
/// (`AnchorScan::BudgetExceeded`), bounding per-open CPU and wall-clock work.
pub const HEAD_ANCHOR_LOG_MAX_SCAN_LINES: usize = 8_192;

#[must_use]
pub fn read_head_anchor_high_water(db_id: Option<&str>) -> Option<i64> {
    match scan_head_anchor_log(db_id) {
        AnchorScan::High(h) => Some(h),
        AnchorScan::BudgetExceeded { tail_high } => tail_high,
        AnchorScan::Unpinnable | AnchorScan::NoPinnedLines | AnchorScan::ForeignOnly => None,
    }
}

/// v1.0.0 #2370 — typed outcome of one pass over the off-table head-anchor
/// log, distinguishing the states [`compute_rollback_verdict_for_report`]
/// must treat differently (a bare `Option<i64>` collapses them).
pub(super) enum AnchorScan {
    /// No enrolled witness pubkey / unresolvable custody dir — NOTHING can be
    /// pinned, so no judgement about the log's content is possible (withhold;
    /// fail-closed `Missing` under require-mode).
    Unpinnable,
    /// The log is absent, empty, or contains no line that passes the K1 pin +
    /// signature gate.
    NoPinnedLines,
    /// Pinned lines exist, but every one is a v3 line for a DIFFERENT
    /// database — this opener has no anchor history on this mount.
    ForeignOnly,
    /// The per-database-filtered high-water mark.
    High(i64),
    /// #10384 — the log exceeded [`HEAD_ANCHOR_LOG_MAX_SCAN_BYTES`] or
    /// [`HEAD_ANCHOR_LOG_MAX_SCAN_LINES`]. Scanning stopped inside the tail
    /// window; callers MUST fail closed (never treat as clean/`NotApplicable`)
    /// unless `tail_high` itself already proves rollback (`Evidence`).
    BudgetExceeded { tail_high: Option<i64> },
}

/// Single-pass bounded scan of the head-anchor log under the K1 pin + signature
/// gate with #2370 per-database filtering (see [`read_head_anchor_high_water`])
/// and #10384 per-open byte/line bounds.
pub(super) fn scan_head_anchor_log(db_id: Option<&str>) -> AnchorScan {
    use std::io::{Seek as _, SeekFrom};

    let Ok(dir) = witness_key_dir() else {
        return AnchorScan::Unpinnable;
    };
    let path = dir.join(HEAD_ANCHOR_LOG_FILENAME);
    // K1 pin authority — no enrolled witness pubkey ⇒ unpinnable ⇒ withhold.
    let Ok(Some(enrolled)) = load_enrolled_witness_pubkey() else {
        return AnchorScan::Unpinnable;
    };
    let enrolled_bytes = enrolled.to_bytes();
    // #4303 — never through a link, never blocking on a FIFO.
    let Ok(mut f) = open_forensic_file_for_read(&path) else {
        return AnchorScan::NoPinnedLines;
    };
    let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut truncated = false;
    if file_len > HEAD_ANCHOR_LOG_MAX_SCAN_BYTES {
        if f.seek(SeekFrom::Start(file_len - HEAD_ANCHOR_LOG_MAX_SCAN_BYTES))
            .is_err()
        {
            return AnchorScan::BudgetExceeded { tail_high: None };
        }
        truncated = true;
    }
    let mut reader = BufReader::new(f);
    let mut raw = Vec::new();
    if truncated {
        // Discard the partial line landed on by the mid-file seek; fail closed on I/O error.
        if reader.read_until(b'\n', &mut raw).is_err() {
            return AnchorScan::BudgetExceeded { tail_high: None };
        }
        raw.clear();
    }
    let mut high: Option<i64> = None;
    let mut any_pinned = false;
    let mut legacy_counted = false;
    let mut lines_scanned: usize = 0;
    loop {
        raw.clear();
        match reader.read_until(b'\n', &mut raw) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => {
                // Fail closed on read error rather than treating a partial scan as complete.
                truncated = true;
                break;
            }
        }
        if lines_scanned >= HEAD_ANCHOR_LOG_MAX_SCAN_LINES {
            truncated = true;
            break;
        }
        lines_scanned += 1;
        let Ok(line) = std::str::from_utf8(&raw) else {
            // Preserve pre-#10384 skip semantics for invalid UTF-8 lines so a malformed
            // prefix cannot hide subsequent valid signed anchors.
            continue;
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(cp) = serde_json::from_str::<crate::models::Checkpoint>(line) else {
            continue;
        };
        // K1 pin: the anchor's resolver_pubkey MUST be the enrolled witness.
        if cp.resolver_pubkey.as_slice() != enrolled_bytes.as_slice() {
            continue;
        }
        let Some(wire) = parse_witness_wire(&cp) else {
            continue;
        };
        let is_foreign = matches!(
            (wire.db_id.as_deref(), db_id),
            (Some(line_id), Some(mine)) if line_id != mine
        );
        if is_foreign {
            // Only need one verified foreign line to record `any_pinned`.
            if !any_pinned && crate::identity::checkpoint_attest::verify(&cp) {
                any_pinned = true;
            }
            continue;
        }
        let is_legacy = matches!((wire.db_id.as_deref(), db_id), (None, Some(_)));
        let seq = wire.signed_events.head_sequence;
        // If `high` already holds a verified sequence >= `seq`, skip redundant
        // Ed25519 verification unless we still need to verify `legacy_counted`.
        let needs_verify =
            high.is_none_or(|h| seq > h) || !any_pinned || (is_legacy && !legacy_counted);
        if needs_verify && !crate::identity::checkpoint_attest::verify(&cp) {
            continue;
        }
        any_pinned = true;
        if is_legacy {
            legacy_counted = true;
        }
        high = Some(high.map_or(seq, |h| h.max(seq)));
    }
    if legacy_counted {
        tracing::warn!(
            target: AUDIT_TRACE_TARGET,
            "off-table head-anchor log contains LEGACY id-less (v1/v2) witness lines — counted \
             CONSERVATIVELY for every database on this witness mount (#2370 one-release window). \
             Re-emit current v3 anchors (open each DB and let the witness emit, or run a graceful \
             shutdown to force-emit) so anchors filter per-database."
        );
    }
    if truncated {
        tracing::warn!(
            target: AUDIT_TRACE_TARGET,
            file_len,
            lines_scanned,
            max_bytes = HEAD_ANCHOR_LOG_MAX_SCAN_BYTES,
            max_lines = HEAD_ANCHOR_LOG_MAX_SCAN_LINES,
            "off-table head-anchor log exceeded per-open scan bound (#10384); failing closed \
             unless the bounded tail window proves rollback. Rotate or compact head-anchor.log."
        );
        return AnchorScan::BudgetExceeded { tail_high: high };
    }
    match high {
        Some(h) => AnchorScan::High(h),
        None if any_pinned => AnchorScan::ForeignOnly,
        None => AnchorScan::NoPinnedLines,
    }
}

/// v1.0.0 #1946 A — the OPERATOR-signed sanctioned-restore record. Committed
/// off-table on the witness mount; the operator signature is the ONLY
/// discriminator between a legitimate DR restore and an attack rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct SanctionedRestoreWire {
    /// Leading domain/version discriminator (committed inside the signed bytes).
    dst: String,
    /// Schema version (`RESTORE_SANCTION_VERSION`).
    v: i64,
    /// Off-table anchor high-water head BEFORE the restore (the rollback-from).
    old_head: i64,
    /// In-DB head AFTER the restore (the rollback-to).
    new_head: i64,
    /// `old_head - new_head` (the sanctioned gap; committed for the readout).
    gap: i64,
    /// Wall-clock epoch seconds of the ceremony.
    timestamp: i64,
    /// v1.0.0 #2370 — OPTIONAL per-database binding (the genesis-derived
    /// db-id, committed INSIDE the signed bytes). Present-only + `default`
    /// keeps legacy id-less sanction lines byte-identical, so their operator
    /// signatures keep verifying; a db_id-bearing sanction clears ONLY the
    /// database it names, closing the cross-DB integer-collision replay hole
    /// (same `(old_head, new_head)` pair clearing a sibling DB's evidence).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    db_id: Option<String>,
}

/// v1.0.0 #1946 C — sign a sanctioned-restore record with the OPERATOR key.
/// Returns the JSON log line (`{record, sig, pubkey}`) ready to append to the
/// off-table [`RESTORE_SANCTION_LOG_FILENAME`].
///
/// # Errors
/// The record cannot be canonically encoded (a serialization bug in practice).
pub fn sign_restore_sanction(
    old_head: i64,
    new_head: i64,
    now: i64,
    operator: &SigningKey,
    db_id: Option<&str>,
) -> Result<String> {
    let record = SanctionedRestoreWire {
        dst: RESTORE_SANCTION_DOMAIN.to_string(),
        v: RESTORE_SANCTION_VERSION,
        old_head,
        new_head,
        gap: old_head.saturating_sub(new_head),
        timestamp: now,
        db_id: db_id.map(str::to_string),
    };
    let canon = serde_json::to_vec(&record).context("encode sanctioned-restore pre-image")?;
    let sig = operator.sign(&canon);
    let line = serde_json::json!({
        "record": record,
        "sig": B64.encode(sig.to_bytes()),
        "pubkey": B64.encode(operator.verifying_key().to_bytes()),
    });
    Ok(line.to_string())
}

/// v1.0.0 #1946 C — append an operator-signed sanctioned-restore line to the
/// off-table log on the witness mount. The operator ceremony has write
/// authority to this mount (unlike the daemon), so `create_dir_all` is safe.
///
/// # Errors
/// The witness custody dir cannot be resolved / created, or the append fails.
pub fn append_restore_sanction(line: &str) -> Result<()> {
    let dir = witness_key_dir()?;
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("create witness mount dir {}", dir.display()))?;
    let path = dir.join(RESTORE_SANCTION_LOG_FILENAME);
    let mut f = open_for_append_line_aligned(&path)
        .with_context(|| format!("open restore-sanction log at {}", path.display()))?;
    writeln!(f, "{line}").context("append restore-sanction line")?;
    // DR-P0-1 (#10830): make the operator-signed sanction durable on disk and
    // in its parent directory entry before reporting success, so a crash or
    // power loss right after `restore-attest --sign` cannot lose the sanction.
    f.sync_all().context("fsync restore-sanction log")?;
    sync_anchor_directory(&dir)?;
    Ok(())
}

/// v1.0.0 #1946 C — does an operator-signed sanction CLEAR the rollback
/// evidence for `(anchored_head, db_head)`?
///
/// `true` iff the off-table sanction log carries a record that (a)
/// operator-signature-verifies under the enrolled operator pubkey (the K1 pin
/// — no enrolled operator key ⇒ never clears, so an attacker cannot forge a
/// sanction) AND (b) attests `old_head == anchored_head` and
/// `new_head <= db_head` (the current head is inside the operator-attested DR
/// window). Every non-verifying / non-matching line is ignored.
///
/// v1.0.0 #2370 — a db_id-bearing sanction additionally binds the DATABASE it
/// sanctions: it clears ONLY when the opener's `db_id` matches. A LEGACY
/// id-less sanction still clears on a head match for one release (upgrade
/// continuity for already-attested DR restores) with a WARN naming the
/// re-attest remediation; a mismatching db_id NEVER clears (the
/// cross-database integer-collision replay hole is closed for every sanction
/// signed at or after this release).
#[must_use]
fn restore_sanction_clears(anchored_head: i64, db_head: i64, db_id: Option<&str>) -> bool {
    let Some(operator_pubkey) = crate::governance::rules_store::resolve_operator_pubkey() else {
        return false; // no operator pin ⇒ cannot distinguish DR from attack.
    };
    let Ok(dir) = witness_key_dir() else {
        return false;
    };
    let path = dir.join(RESTORE_SANCTION_LOG_FILENAME);
    // #4303 — never through a link, never blocking on a FIFO. A refused file
    // grants no sanction.
    let Ok(f) = open_forensic_file_for_read(&path) else {
        return false;
    };
    for line in BufReader::new(f).lines() {
        let Ok(line) = line else { continue };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&line) else {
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
        let sig_arr: [u8; 64] = match sig_bytes.as_slice().try_into() {
            Ok(a) => a,
            Err(_) => continue,
        };
        let sig = Signature::from_bytes(&sig_arr);
        let Ok(canon) = serde_json::to_vec(&wire) else {
            continue;
        };
        // #1808 strict verification — reject malleable signatures.
        if operator_pubkey.verify_strict(&canon, &sig).is_err() {
            continue;
        }
        if wire.old_head != anchored_head || wire.new_head > db_head {
            continue;
        }
        match (wire.db_id.as_deref(), db_id) {
            // #2370 — a db_id-bound sanction clears ONLY its own database.
            (Some(sid), Some(mine)) if sid == mine => return true,
            // Bound to a different DB (or the opener has no computable
            // identity) — NEVER clears: suppression must not cross databases.
            (Some(_), _) => continue,
            // Legacy id-less sanction — clears for one release (upgrade
            // continuity for pre-#2370 attested DR restores), loudly.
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

/// v1.0.0 #1946 B/D — compute the [`crate::signed_events::RollbackCheck`]
/// verdict for `db_head` from the off-table anchor + operator sanctions. SHARED
/// by the sqlite + postgres `verify_audit_trail` twins (K3 parity) and the
/// open-time check, so every surface returns an IDENTICAL verdict.
///
/// v1.0.0 #2370 — `db_id` (the opener's genesis-derived database identity,
/// `None` on an empty / genesis-less chain) scopes the shared anchor log per
/// database:
/// - anchor lines filter per [`read_head_anchor_high_water`] (v3 lines match
///   on db_id; legacy id-less lines count conservatively);
/// - a log whose pinned lines ALL belong to other databases resolves
///   [`crate::signed_events::RollbackCheck::NotApplicable`] (this DB has no
///   anchor history — the healthy-second-DB boot-DoS fix);
/// - an EMPTY-chain opener (`db_head == 0`, no genesis) is `NotApplicable`
///   ONLY when the log contains no pinned lines at all (bootstrap); with ANY
///   pinned line the head-0 opener stays on the Evidence path — a rollback
///   that wipes `signed_events` to empty must never become undetectable.
#[must_use]
pub fn compute_rollback_verdict_for_report(
    db_head: i64,
    db_id: Option<&str>,
) -> crate::signed_events::RollbackCheck {
    use crate::signed_events::RollbackCheck;
    let require = require_rollback_check_enabled();
    match scan_head_anchor_log(db_id) {
        AnchorScan::High(anchor) => {
            let sanctioned = anchor > db_head && restore_sanction_clears(anchor, db_head, db_id);
            crate::signed_events::compute_rollback_verdict(
                db_head,
                Some(anchor),
                sanctioned,
                require,
            )
        }
        // #2370 — every pinned line anchors a DIFFERENT database: this DB has
        // no anchor history on the shared mount. Clean, even under
        // require-mode (a healthy sibling DB must not be boot-refused).
        AnchorScan::ForeignOnly => RollbackCheck::NotApplicable,
        // #2370 C2 — the bootstrap carve-out: a genesis-less, head-0 opener
        // against a log with NO pinned lines at all is a fresh database, not
        // a rollback (clean under require-mode too). Any other no-anchor case
        // keeps the #1946 withhold / fail-closed posture.
        AnchorScan::NoPinnedLines if db_head == 0 && db_id.is_none() => {
            RollbackCheck::NotApplicable
        }
        // v1.0.0 #2942 — cold-boot carve-out for the asi-hard require path: a
        // genesis-less, head-0 opener whose witness pin is NOT YET enrolled
        // (`Unpinnable`) is a genuinely fresh asi-hard node ONLY when NO
        // off-table head anchor survives on the mount. The discriminator is the
        // SURVIVING off-table anchor, NOT chain-emptiness: a DB that ran under
        // require-mode and was later wiped (its `signed_events` emptied AND its
        // witness key stripped, so the pin is now unresolvable) left anchor
        // lines behind → NOT carved out → stays fail-closed (`Missing`) below.
        // No genesis row is minted on first open, so the witness-mount
        // write-authority invariant is preserved (genesis-emit is deferred to
        // the narrow T4 vote). Without this a brand-new asi-hard node cannot
        // boot to RUN its own witness-enrollment ceremony (the chicken-and-egg).
        AnchorScan::Unpinnable
            if db_head == 0 && db_id.is_none() && !off_table_head_anchor_present() =>
        {
            RollbackCheck::NotApplicable
        }
        AnchorScan::BudgetExceeded { tail_high } => {
            // #10384 — never fail open toward clean/`NotApplicable` when the
            // scan bound truncated earlier lines. If the bounded tail window
            // already proves a rollback (`tail_high > db_head`), preserve
            // `Evidence` (subject to an operator-signed restore sanction);
            // otherwise fail closed to `Missing` / `Withheld`.
            if let Some(anchor) = tail_high
                && anchor > db_head
            {
                let sanctioned = restore_sanction_clears(anchor, db_head, db_id);
                crate::signed_events::compute_rollback_verdict(
                    db_head,
                    Some(anchor),
                    sanctioned,
                    require,
                )
            } else {
                crate::signed_events::compute_rollback_verdict(db_head, None, false, require)
            }
        }
        AnchorScan::NoPinnedLines | AnchorScan::Unpinnable => {
            crate::signed_events::compute_rollback_verdict(db_head, None, false, require)
        }
    }
}

/// v1.0.0 #1946 B — the OPEN-TIME head check run from `db::open` (the funnel
/// all three interfaces cross). Reads the surviving `signed_events` head, then
/// applies the [`compute_rollback_verdict_for_report`] verdict via
/// [`apply_rollback_disposition_at_open`].
///
/// # Errors
/// Under REQUIRE-MODE ([`REQUIRE_ROLLBACK_CHECK_ENV`]) returns `Err` — refusing
/// the open — on a rollback EVIDENCE verdict or an unpinnable/absent anchor.
/// In the default posture it NEVER errors (emit-evidence-and-continue).
pub fn enforce_rollback_check_at_open(conn: &rusqlite::Connection) -> Result<()> {
    // Surviving in-DB head — 0 when the table is absent (legacy schema) or
    // empty, which can never exceed a positive anchor ⇒ NotDetected/Unknown.
    let db_head: i64 = conn
        .query_row(crate::signed_events::CHAIN_HEAD_SQL, [], |row| row.get(0))
        .unwrap_or(0);
    // #2370 — this database's genesis-derived identity; `None` on an empty
    // chain. A read fault also degrades to `None`, which is the CONSERVATIVE
    // count-every-line posture (over-detect toward Evidence, never suppress).
    let db_id = crate::signed_events::genesis_db_id(conn).ok().flatten();
    let verdict = compute_rollback_verdict_for_report(db_head, db_id.as_deref());
    apply_rollback_disposition_at_open(&verdict)
}

/// v1.0.0 #1946 B — the PURE refuse decision for a computed rollback
/// `verdict` under an explicit `require` flag. `Some(reason)` = refuse the
/// open; `None` = continue. Env-free so the refuse-vs-continue policy is
/// unit-testable without setting the process-global require env (which would
/// race every parallel `db::open`). `Missing` inherently implies require-mode
/// (it is only produced by [`crate::signed_events::compute_rollback_verdict`]
/// under `require`), so it always refuses.
#[must_use]
pub fn rollback_refuse_reason(
    verdict: &crate::signed_events::RollbackCheck,
    require: bool,
) -> Option<String> {
    use crate::signed_events::RollbackCheck;
    match verdict {
        RollbackCheck::Evidence {
            anchored_head,
            db_head,
        } if require => {
            let gap = anchored_head.saturating_sub(*db_head);
            Some(format!(
                "rollback-evidence refuse-open ({REQUIRE_ROLLBACK_CHECK_ENV}): surviving head \
                 {db_head} is {gap} below the off-table anchor {anchored_head}"
            ))
        }
        RollbackCheck::Missing => Some(format!(
            "rollback-check refuse-open ({REQUIRE_ROLLBACK_CHECK_ENV}): no pinnable off-table head \
             anchor available to check the DB head against"
        )),
        _ => None,
    }
}

/// v1.0.0 #1946 B — apply the open-time disposition for a computed rollback
/// `verdict`: emit the loud WARN + best-effort forensic evidence row on
/// `Evidence`, then refuse (under require-mode) per [`rollback_refuse_reason`].
///
/// # Errors
/// Returns `Err` (refuse open) only under REQUIRE-MODE on `Evidence`/`Missing`.
pub fn apply_rollback_disposition_at_open(
    verdict: &crate::signed_events::RollbackCheck,
) -> Result<()> {
    use crate::signed_events::RollbackCheck;
    match verdict {
        RollbackCheck::Evidence {
            anchored_head,
            db_head,
        } => {
            let gap = anchored_head.saturating_sub(*db_head);
            tracing::warn!(
                target: AUDIT_TRACE_TARGET,
                anchored_head = *anchored_head,
                db_head = *db_head,
                gap,
                "AUDIT ROLLBACK EVIDENCE at open: surviving signed_events head ({db_head}) is \
                 BELOW the off-table witness anchor high-water ({anchored_head}) — {gap} head(s) \
                 rolled back. If this was a sanctioned DR restore, run \
                 `ai-memory audit restore-attest --sign` to attest it; otherwise the DB file was \
                 rolled back (investigate + ship the forensic log off-host)."
            );
            // Best-effort forensic evidence row (no-op when the sink is down);
            // an integrity row, so the decision-row gate never silences it.
            record_integrity(IntegrityRow::RollbackEvidence {
                anchored_head: *anchored_head,
                db_head: *db_head,
                gap,
            });
        }
        RollbackCheck::Sanctioned {
            anchored_head,
            db_head,
        } => {
            tracing::info!(
                target: AUDIT_TRACE_TARGET,
                anchored_head = *anchored_head,
                db_head = *db_head,
                "rollback below the off-table anchor is OPERATOR-SANCTIONED (attested DR restore) \
                 — cleared, opening normally"
            );
        }
        RollbackCheck::Unknown
        | RollbackCheck::NotDetected
        | RollbackCheck::NotApplicable
        | RollbackCheck::Missing => {}
    }
    match rollback_refuse_reason(verdict, require_rollback_check_enabled()) {
        Some(reason) => Err(anyhow!(reason)),
        None => Ok(()),
    }
}
