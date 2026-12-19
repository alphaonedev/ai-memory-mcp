// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Forensic sink initialization, shutdown, and row-recording entry points.

use std::path::Path;

use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use ed25519_dalek::SigningKey;

use super::ack_barrier;
use super::chain::{ChainCursor, ChainWriter, PendingRow, append_to_chain, chain_writer};
use super::constants::{AUDIT_TRACE_TARGET, CHAIN_HEAD_PREV_HASH};
use super::integrity::IntegrityRow;
use super::payload::{
    ForensicPayload, ForensicSink, forensic_commitment_key, sanitize_row_field, sink,
};
use super::roles::{RECORDER_KEY, load_recorder_signing_key};
use super::tail::{probe_forensic_writable, read_chain_tail};
use super::writer::{WriteOp, background_writer_enabled, flush_blocking, writer};

pub fn init_audit_signers(signing_key: Option<&SigningKey>) {
    // v0.7.0 #1035 — install the same key into the process-wide
    // SQL-side audit-row signer if one was provided. Cloning the
    // ed25519 SigningKey is cheap (32-byte SecretKey copy); both
    // sinks (forensic JSONL + SQL signed_events) sign with the same
    // identity so a downstream auditor verifies one VerifyingKey
    // against both chains.
    //
    // `OnceLock::set` is idempotent-by-design: the first install
    // wins, every subsequent attempt returns Err which we swallow.
    // Tests re-running `init` (after `shutdown`) reach this path
    // repeatedly — the SqliteSignedEventsSink path keeps using the
    // first-installed key, which is the documented v0.7 posture
    // (one daemon == one signing identity per process lifetime).
    if let Some(key) = signing_key {
        let _ = crate::governance::daemon_signer::install(key);
    }
    // v0.9.0 G9 (#1826) — co-install the process-static RECORDER signer
    // alongside the daemon key so the per-row recorder signature stays off the
    // key-file I/O path (mirrors the daemon key). Opt-in: absent recorder key
    // → RECORDER_KEY stays empty → try_sign_recorder_payload returns None →
    // emit falls back to the daemon signer (byte-identical legacy).
    if let Ok(Some(kp)) = load_recorder_signing_key() {
        if let Some(sk) = kp.private {
            let _ = RECORDER_KEY.set(sk);
        }
    }
}

/// Initialise the forensic audit sink (#3647). Integrity rows and governance
/// decision rows are both written once the sink is up.
///
/// # Errors
/// - The directory cannot be created.
/// - #4199: the chain tail cannot be established (a [`ForensicTailUnreadable`]
///   inside the `anyhow::Error`): the binary runs without the sink, or refuses
///   under [`REQUIRE_FORENSIC_SINK_ENV`].
pub fn init(dir: &Path, signing_key: Option<SigningKey>) -> Result<()> {
    start_sink(dir, signing_key, true)
}

/// #9562 — start the forensic sink for a process that writes no ledger row
/// (the non-writer `wake-hub` modes): no key is loaded and no database audit
/// signer is installed (the recorder key file is never read). The sink
/// creates the forensic DIRECTORY and its probe file (removed again); no
/// forensic file is created until a row is appended, and such a process
/// appends none.
///
/// # Errors
/// The same as [`init`].
pub fn init_keyless(dir: &Path) -> Result<()> {
    start_sink(dir, None, false)
}

fn start_sink(dir: &Path, signing_key: Option<SigningKey>, install_signers: bool) -> Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating forensic audit dir {}", dir.display()))?;
    // #4302 (r1 B2 on #4272) — prove the sink can WRITE before it is up. A
    // read-only directory or daily file (chmod, a read-only mount) used to boot
    // "with the sink" while the background writer dropped every row with only
    // a trace line: no metric, no doctor signal, no refusal under
    // AI_MEMORY_REQUIRE_FORENSIC_SINK. Now it is an init error, which the boot
    // path turns into the outage signals, or exit 78 under require-mode.
    probe_forensic_writable(dir, &Utc::now())?;
    // #4199 — only a genuinely empty chain starts at genesis; an unavailable
    // tail is an error: no sink, never a fork (see `read_chain_tail`).
    let last_hash = read_chain_tail(dir)?.unwrap_or_else(|| CHAIN_HEAD_PREV_HASH.to_string());
    if install_signers {
        init_audit_signers(signing_key.as_ref());
    }
    let commitment_key = signing_key.as_ref().map(forensic_commitment_key);
    let mut guard = sink()
        .lock()
        .map_err(|_| anyhow!("forensic sink mutex poisoned"))?;
    // New appends can only be produced under this same guard, so draining the
    // background writer here (it never takes the sink lock) guarantees no row
    // of a prior epoch is still queued when the chain writer is replaced.
    // #3164 — a spawn failure surfaces as an `init` error; it no longer kills
    // the process from the main thread. #4272: the boot path treats it as
    // "forensic sink unavailable" (degrade with the outage signals, or refuse
    // under AI_MEMORY_REQUIRE_FORENSIC_SINK), like every other init failure.
    if background_writer_enabled() {
        writer()?;
        flush_blocking();
    }
    // A fresh chain writer drops any handle cached by a prior epoch, so a
    // re-init over a removed or rotated same-named file never keeps writing
    // to the unlinked inode. `at: None` makes its first append re-read the
    // tail under the lock (#4304).
    *chain_writer()
        .lock()
        .map_err(|_| anyhow!("forensic chain mutex poisoned"))? = Some(ChainWriter {
        dir: dir.to_path_buf(),
        signing_key,
        cursor: ChainCursor {
            last_hash,
            at: None,
        },
        file: None,
        lock_contended_until: None,
        sync_tracked: background_writer_enabled(),
        unsynced: false,
        retired: Vec::new(),
    });
    *guard = Some(ForensicSink {
        dir: dir.to_path_buf(),
        commitment_key,
    });
    Ok(())
}

pub fn shutdown() {
    flush_blocking();
    if let Ok(mut guard) = sink().lock() {
        *guard = None;
    }
    if let Ok(mut chain) = chain_writer().lock() {
        *chain = None;
    }
}

/// `true` when [`init`] has been called and the sink is active. Integrity and
/// governance decision rows are both written whenever this is true.
#[must_use]
pub fn is_enabled() -> bool {
    sink().lock().map(|g| g.is_some()).unwrap_or(false)
}

/// Record a governance decision to the forensic log.
///
/// A no-op unless the sink is up. `actor`, `decision` and `rule_id` are
/// sanitised here: a value that is not
/// identifier-shaped, or that carries a credential, is written as a keyed
/// commitment. `kind` is a compile-time label.
///
/// # Errors
/// - Serialisation fails.
/// - The mutex protecting the sink is poisoned.
/// - The background writer has stopped.
pub fn try_record_decision(
    actor: &str,
    decision: &str,
    kind: &'static str,
    rule_id: &str,
    payload: ForensicPayload,
) -> Result<()> {
    append_row(actor, decision, kind, rule_id, &payload)
}

/// Record an [`IntegrityRow`]. Written whenever the sink is up.
///
/// # Errors
/// As [`try_record_decision`].
pub(crate) fn try_record_integrity(row: IntegrityRow<'_>) -> Result<()> {
    let (actor, decision, kind, payload) = row.into_parts();
    append_row(&actor, decision, kind, "", &payload)
}

/// Fire-and-forget [`try_record_integrity`]. Errors logged + swallowed.
pub(crate) fn record_integrity(row: IntegrityRow<'_>) {
    if let Err(e) = try_record_integrity(row) {
        tracing::error!(
            target: AUDIT_TRACE_TARGET,
            "forensic: integrity emission failed: {e}"
        );
    }
}

pub(super) fn append_row(
    actor: &str,
    decision: &str,
    kind: &'static str,
    rule_id: &str,
    payload: &ForensicPayload,
) -> Result<()> {
    let guard = sink()
        .lock()
        .map_err(|_| anyhow!("forensic sink mutex poisoned"))?;
    let Some(s) = guard.as_ref() else {
        return Ok(());
    };
    let mac_key = s.commitment_key.as_deref();
    let row = PendingRow {
        now: Utc::now(),
        actor: sanitize_row_field(actor, mac_key),
        decision: sanitize_row_field(decision, mac_key),
        kind,
        rule_id: sanitize_row_field(rule_id, mac_key),
        payload: payload.render(mac_key),
    };
    // The row is chained, signed and written by `append_to_chain`, under the
    // cross-process forensic lock (#4304). The sink lock is held until the
    // row is written (inline) or queued (background), so a re-init can never
    // interleave with it.
    if background_writer_enabled() {
        // #1472 — `serve` / `mcp` only: the blocking lock, read, write and
        // sync run off the request thread. #9864: the row is numbered in the
        // acknowledgement ledger as it is queued, and the request's reply
        // waits on that ledger (`wait_durable`), so no acknowledgement leaves
        // before the row is durable. The #4319 exit drain covers only rows of
        // requests that were never acknowledged.
        let tx = writer()?;
        ack_barrier::LEDGER.enqueue(|seq| {
            tx.send(WriteOp::Row {
                seq,
                row: Box::new(row),
            })
            .map_err(|_| anyhow!("forensic audit writer thread has stopped"))
        })
    } else {
        // #4319 — every other process writes the row before `append_row`
        // returns, so nothing is queued when it exits. decision: inline
        // write-before-return without an fsync over an fsync per CLI row,
        // because a process kill (#9864 K-3) needs only the write. An
        // inline row that could not be written is still not an error here
        // (the inline fail-open, issue #9887).
        append_to_chain(row).map(|_outcome| ())
    }
}

/// Fire-and-forget [`try_record_decision`]. Errors logged + swallowed.
pub fn record_decision(
    actor: &str,
    decision: &str,
    kind: &'static str,
    rule_id: &str,
    payload: ForensicPayload,
) {
    if let Err(e) = try_record_decision(actor, decision, kind, rule_id, payload) {
        tracing::error!(
            target: AUDIT_TRACE_TARGET,
            "forensic: emission failed: {e}"
        );
    }
}
