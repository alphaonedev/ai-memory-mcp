// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 #697 — Ed25519-signed forensic audit log.
//!
//! The sink carries two row classes on ONE `prev_hash` chain (#3647):
//!
//! - **Integrity rows** ([`IntegrityRow`]) — system-generated, content-free
//!   evidence: the #1850 truncation watermark and the #3199 unverified-restore
//!   record. They are written whenever the sink is up, which it is on every
//!   boot, so `verify-audit-trail`'s watermark lanes work by default.
//! - **Governance decision rows** ([`record_decision`]) — also written
//!   whenever the sink is up (Conductor ruling on #3647: the screening is the
//!   fix, so the operator's evidence is kept, never suppressed). Their payload
//!   is a [`ForensicPayload`], which has no way to carry free-form text: action
//!   content, decision reasons and other free text become a keyed commitment
//!   before signing, and `actor` / `rule_id` are sanitised at this chokepoint.
//!   The commitment is DETERMINISTIC under one daemon key: identical content
//!   gives an identical `content_mac`, so an operator can see that the same
//!   command was refused twice without learning what it was. That is a
//!   feature, not a leak to fix.
//!
//! ```text
//! <forensic_dir>/forensic-<YYYY-MM-DD>.jsonl
//! ```
//!
//! Each line is a JSON object:
//!
//! ```json
//! {
//!   "ts": "2026-05-18T12:34:56.000Z",
//!   "actor": "<agent_id>",
//!   "decision": "allow|refuse|warn",
//!   "kind": "<rule_kind>",
//!   "rule_id": "R001",
//!   "payload": { ... },
//!   "prev_hash": "<sha256-hex-of-prior-line-canonical-bytes>",
//!   "sig": "<base64-ed25519-over-canonical-bytes>"
//! }
//! ```
//!
//! Canonical bytes for hashing AND signing = the JSON serialisation
//! of the same object with `sig` cleared. Files are rotated by UTC
//! date; the chain `prev_hash` carries across file boundaries.
//! `verify_since` walks every file at or after `<ISO_DATE>` in
//! lexicographic order.

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

// #1899 — `Verifier` (the non-strict verify trait) dropped: the forensic
// chain walker below now verifies with the inherent `verify_strict`.

pub mod ack_barrier;
pub use ack_barrier::{
    ACK_BARRIER_DEADLINE, ACK_BARRIER_DEADLINE_TEST_ENV, AUDIT_NOT_DURABLE_REASON, AckBarrierError,
    AckMark, AuditDurable, ack_mark, wait_durable,
};

mod chain;
mod constants;
mod forensic_io;
mod integrity;
mod keys;
mod payload;
mod reanchor;
mod roles;
mod rollback;
mod shared_key;
mod sink_lifecycle;
mod tail;
mod verify;
mod writer;

pub(crate) use self::constants::AUDIT_TRACE_TARGET;
use self::constants::AUDIT_WATERMARK_PAYLOAD_VERSION;
use self::payload::live_sink_dir;
use ed25519_dalek::VerifyingKey;
use std::io::{BufRead, BufReader};
use std::path::Path;

pub use self::chain::FORENSIC_LOCK_BUDGET;
pub use self::constants::{
    AUDIT_ROLLBACK_EVIDENCE_KIND, AUDIT_WATERMARK_KIND, CHAIN_HEAD_PREV_HASH, DOMAIN_RECORDER,
    FORENSIC_FILE_PREFIX, FORENSIC_FILE_SUFFIX, FORENSIC_LOCK_FILE,
    GOVERNANCE_ENFORCEMENT_NAMESPACE, GOVERNANCE_VERDICT_NAMESPACE, HEAD_ANCHOR_LOG_FILENAME,
    JUDGE_KEY_DIR_ENV, JUDGE_KEY_LABEL, JUDGE_PUBKEY_ENV, JUDGE_RESOLVED_BY, RECORDER_KEY_DIR_ENV,
    RECORDER_KEY_LABEL, RECORDER_PUBKEY_ENV, REQUIRE_CAUSE_BINDING_ENV,
    REQUIRE_ROLE_SEPARATION_ENV, REQUIRE_ROLLBACK_CHECK_ENV, REQUIRE_WITNESS_ENV,
    RESTORE_SANCTION_DOMAIN, RESTORE_SANCTION_LOG_FILENAME, ROLLBACK_SOURCE_TPM2_NV,
    ROLLBACK_SOURCE_WITNESS_LOG, STOPPER_KEY_DIR_ENV, STOPPER_KEY_LABEL, STOPPER_PUBKEY_ENV,
    STOPPER_RESOLVED_BY, WATERMARK_INTERVAL, WITNESS_CHECKPOINT_NAMESPACE, WITNESS_KEY_DIR_ENV,
    WITNESS_KEY_LABEL, WITNESS_PUBKEY_ENV, WITNESS_RESOLVED_BY,
};
pub(crate) use self::forensic_io::align_to_line_end;
pub use self::forensic_io::env_flag_enabled;
use self::forensic_io::{list_forensic_files, open_forensic_file_for_read};
pub use self::integrity::{
    IntegrityRow, LEGACY_CUTOFF_ANCHOR_KIND, LegacyCutoffAnchor, LegacyCutoffAnchorDefect,
    legacy_cutoff_anchor,
};
pub use self::keys::{
    BootSigningKey, LedgerSigningStatus, UNSIGNED_LEDGER_ISSUE, WitnessCustody,
    audit_key_is_installed, boot_key_refusal, boot_signing_key, ensure_daemon_signing_key,
    inspect_witness_custody, install_test_witness_key_dir, ledger_signing_status,
    load_daemon_signing_key, load_daemon_verifying_key, load_enrolled_witness_pubkey,
    load_witness_signing_key, require_cause_binding_enabled, require_witness_enabled,
    resolve_daemon_verifying_key, signing_key_generated_notice, signing_key_provisioning_command,
    unsigned_ledger_refusal, unsigned_ledger_warning, witness_key_dir,
};
pub use self::payload::{
    FORENSIC_CLAIMED_CUT_MARKER, FORENSIC_COMMITMENT_PREFIX, FORENSIC_COMMITMENT_WITHHELD,
    FORENSIC_CONTENT_KEY, ForensicDecision, ForensicPayload, escape_claimed_ident,
    forensic_commitment,
};
pub use self::reanchor::{
    REANCHOR_CHECKPOINT_NAMESPACE, REANCHOR_RESOLVED_BY, ReAnchorCheckpointError,
    build_signed_reanchor_checkpoint, build_signed_reanchor_checkpoint_for_suite,
    verify_reanchor_checkpoint, verify_reanchor_checkpoint_with_verifier,
};
pub(crate) use self::roles::recorder_signing_preimage;
pub use self::roles::{
    AUDIT_PUBKEY_ENV, RollbackWire, UNSIGNED_PREFIX_LIMITATION, WitnessDualHead, action_hash_hex,
    build_signed_enforcement_checkpoint, build_signed_verdict_checkpoint,
    build_signed_witness_checkpoint, load_enrolled_judge_pubkey, load_enrolled_recorder_pubkey,
    load_enrolled_stopper_pubkey, load_judge_signing_key, load_recorder_signing_key,
    load_stopper_signing_key, parse_witness_dual_head, recorder_key_installed,
    require_role_separation_enabled, resolve_audit_pubkey, try_sign_recorder_payload,
    witness_claim_slot, witness_interval_reached,
};
pub use self::rollback::{
    HEAD_ANCHOR_LOG_MAX_SCAN_BYTES, HEAD_ANCHOR_LOG_MAX_SCAN_LINES, append_head_anchor,
    append_head_anchor_durable, append_restore_sanction, apply_rollback_disposition_at_open,
    compute_rollback_verdict_for_report, enforce_rollback_check_at_open,
    read_head_anchor_high_water, require_rollback_check_enabled, rollback_counter_for,
    rollback_refuse_reason, sign_restore_sanction,
};
pub use self::shared_key::{AUDIT_SIGNING_KEY_FILE_ENV, load_shared_audit_signing_key};
pub use self::sink_lifecycle::{
    init, init_audit_signers, init_keyless, is_enabled, record_decision, record_integrity,
    shutdown, try_record_decision, try_record_integrity,
};
pub use self::tail::{
    ForensicTailReport, ForensicTailUnreadable, OutageRecord, REQUIRE_FORENSIC_SINK_ENV,
    boot_refusal_message, defer_forensic_outage, degraded_boot_message,
    emit_forensic_sink_unavailable, forensic_outage_day, forensic_outage_key,
    future_dated_forensic_files, future_dated_outage, inspect_forensic_tail,
    is_duplicate_forensic_outage, require_forensic_sink_enabled, take_deferred_forensic_outages,
};
pub use self::verify::{VerifyFailure, VerifyFailureKind, VerifyReport, verify_since};
pub use self::writer::{
    DrainOutcome, EXIT_DRAIN_BUDGET, TEST_FORENSIC_WRITER_DELAY_ENV,
    TEST_FORENSIC_WRITER_HELD_FILE, TEST_FORENSIC_WRITER_HOLD_DIR_ENV,
    TEST_FORENSIC_WRITER_HOLD_FILE, drain_at_exit_once, drain_bounded, exit_drain_hook,
    exit_drain_runs, flush_blocking, use_background_writer,
};

// ---------------------------------------------------------------------------
// v0.8.1 #1850 (CWE-354) — off-table audit-trail truncation anchor
// ---------------------------------------------------------------------------
//
// `signed_events::verify_audit_trail` recomputes the chain head from the
// surviving `MAX(sequence)` with NO external high-water mark, so deleting
// the trailing N rows of the `signed_events` table leaves a contiguous
// `1..=(head-N)` chain and the verifier reports `chain_intact = true` — a
// false all-clear (CWE-354 Improper Validation of Integrity Check Value).
//
// The bar-raise (5-agent vote `4d3ea1c5`, T4): periodically stamp the
// in-DB chain head into the #697 append-only forensic JSONL chain — an
// ON-HOST sibling file that a naive `DELETE FROM signed_events` does not
// touch. `verify_audit_trail` then reads the last anchored head back and
// flags `db_head < anchored_head` as truncation.
//
// T4 TRAP — the watermark is carried INSIDE the existing free-form
// `payload` Value of [`ForensicDecision`]. It MUST NOT become a new struct
// field: [`ForensicDecision::canonical_bytes`] is a field-ordered
// `serde_json::to_vec` with `sig` cleared, so a new field would perturb the
// signed-bytes layout and break cross-version signature verification of the
// WHOLE forensic chain. The payload is VERSIONED (`"v": 1`) from day one.

/// Process-static "last anchored sequence". `0` = none emitted yet this
/// process. Drives the [`WATERMARK_INTERVAL`] throttle.
static LAST_WATERMARKED_SEQ: AtomicI64 = AtomicI64::new(0);

/// #1850 — record an audit-trail truncation anchor into the #697
/// append-only forensic JSONL chain.
///
/// `head_sequence` is the in-DB `signed_events` chain head at emission
/// time; `head_canonical_hash` is the hex SHA-256 of the head row's
/// `canonical_chain_bytes` (what the NEXT row's `prev_hash` would be) so an
/// auditor can also confirm the anchored head row's content, not just its
/// ordinal. The pair is carried in the forensic `payload` Value — NEVER a
/// new [`ForensicDecision`] field (see the module-level T4 note).
///
/// Fire-and-forget [`IntegrityRow::AuditWatermark`] (#3647): written whenever
/// the sink is up, independent of the decision-row gate; a no-op when the
/// sink is not initialised, errors logged + swallowed otherwise.
///
/// v1.0.0 #2955 — `db_id` binds this database's genesis-derived identity so
/// the SHARED on-host forensic watermark file filters PER DATABASE, mirroring
/// the #2370 witness (`witness_resolution_json`) + head-anchor
/// (`scan_head_anchor_log`) db_id-scoping siblings. PRESENT-ONLY (never a new
/// `ForensicDecision` field — the T4 note): a db_id-less row stays
/// byte-identical to a legacy watermark and older readers ignore the extra
/// key, so the `v` gate is unchanged (no version bump). A watermark carrying
/// a DIFFERENT db_id anchors a sibling DB sharing this sink and must never be
/// read as THIS db's high-water (the cross-DB watermark bleed #2955 closes).
pub fn record_audit_watermark(head_sequence: i64, head_canonical_hash: &str, db_id: Option<&str>) {
    record_integrity(IntegrityRow::AuditWatermark {
        head_sequence,
        head_canonical_hash,
        db_id,
    });
}

/// #1850 — cheap, non-claiming peek at the [`WATERMARK_INTERVAL`] throttle so a
/// backend can resolve the (query-bearing) `db_id` ONLY when an emission is
/// actually due. Mirrors the witness lane's "cheap pre-check keeps key I/O off
/// every append" discipline (`try_emit_audit_head_witness`): the authoritative
/// single-emitter guarantee still lives in the CAS inside
/// [`maybe_record_audit_watermark`], so a lost race here at most wastes one
/// genesis read — never a double emission.
#[must_use]
pub fn watermark_emission_due(head_sequence: i64) -> bool {
    if head_sequence <= 0 {
        return false;
    }
    let last = LAST_WATERMARKED_SEQ.load(Ordering::Relaxed);
    // #7236 - a genesis read error backs the retry off by one interval.
    let skipped = GENESIS_SKIP_BACKOFF_SEQ.load(Ordering::Relaxed);
    // #7755 - a skip recorded by a transaction that has not committed yet
    // suppresses only the LATER heads of its own window; the re-append of a
    // rolled-back sequence (head == tentative) is never suppressed (#7746).
    let tentative = GENESIS_SKIP_TENTATIVE_SEQ.load(Ordering::Relaxed);
    let in_tentative_window =
        tentative < head_sequence && head_sequence.saturating_sub(tentative) < WATERMARK_INTERVAL;
    head_sequence.saturating_sub(last) >= WATERMARK_INTERVAL
        && head_sequence.saturating_sub(skipped) >= WATERMARK_INTERVAL
        && !in_tentative_window
}

/// #1850 — throttled emitter for the signed-events append hot path.
///
/// Writes a watermark only when `head_sequence` has advanced at least
/// [`WATERMARK_INTERVAL`] beyond the last anchored sequence (process-wide),
/// so the forensic file write is amortized across many appends. The first
/// emission of a process happens once the head reaches `WATERMARK_INTERVAL`.
///
/// Lock-free throttle via a compare-and-swap on [`LAST_WATERMARKED_SEQ`];
/// concurrent callers crossing the same interval boundary collapse to a
/// single emission.
pub fn maybe_record_audit_watermark(head_sequence: i64, head_canonical_hash: &str, db_id: &str) {
    if head_sequence <= 0 {
        return;
    }
    let last = LAST_WATERMARKED_SEQ.load(Ordering::Relaxed);
    if head_sequence.saturating_sub(last) < WATERMARK_INTERVAL {
        return;
    }
    // Claim the slot: only the CAS winner emits; a concurrent advance
    // (Err) means a sibling already anchored a head >= ours.
    if LAST_WATERMARKED_SEQ
        .compare_exchange(last, head_sequence, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    record_audit_watermark(head_sequence, head_canonical_hash, Some(db_id));
}

/// #7241 - one off-table audit watermark that a signed-events append computed
/// in its transaction, waiting for that transaction to commit.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingWatermark {
    head_sequence: i64,
    head_canonical_hash: String,
    db_id: String,
}

/// #7241 - the OFF-TABLE audit anchors a signed-events append produced, held
/// until the appending transaction COMMITS.
///
/// Both append chokepoints (the sqlite `append_signed_event_no_tx` and the
/// postgres `pg_append_signed_event_with_chain_in_tx`) run inside a caller's
/// transaction they do not commit. Writing the #1850 forensic watermark (and
/// claiming its process-wide throttle) or the #1946 head-anchor mirror there
/// recorded a head that a later ROLLBACK discards: the verifier then saw an
/// anchor above the surviving head (a false truncation verdict), and the next
/// append reused the sequence with a different row whose anchor the burned
/// throttle suppressed (a false head-hash mismatch). The chokepoints therefore
/// RETURN this value and the committing owner calls
/// [`emit_after_commit`](Self::emit_after_commit) only once `COMMIT` succeeded,
/// mirroring the `run_bulk_post_commit` (#2724) post-commit side-effect pattern.
///
/// `#[must_use]`: dropping it silently leaves that write path un-anchored (fail
/// open), so every commit site either emits it after commit, folds it into an
/// outer pending anchor with [`merge`](Self::merge), or states a rollback with
/// [`discard`](Self::discard).
#[must_use = "emit the pending audit anchor after the appending transaction commits (#7241)"]
#[derive(Debug, Clone, Default)]
pub struct PendingAuditAnchor {
    watermark: Option<PendingWatermark>,
    head_anchors: Vec<ai_memory_core::models::checkpoint::Checkpoint>,
    /// #7746 - genesis-read skips this transaction hit, applied after commit.
    genesis_skip: Option<PendingGenesisSkip>,
}

/// #7746 - the genesis-read skips of one transaction: how many there were and
/// the highest head sequence that hit one (the retry backoff anchor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingGenesisSkip {
    count: u64,
    head_sequence: i64,
}

impl PendingAuditAnchor {
    /// No anchor is due (the common 63-of-64 append).
    pub fn none() -> Self {
        Self::default()
    }

    /// A watermark for `head_sequence` / `head_canonical_hash` of the database
    /// identified by `db_id`, to be recorded after commit.
    pub fn watermark(head_sequence: i64, head_canonical_hash: &str, db_id: &str) -> Self {
        Self {
            watermark: Some(PendingWatermark {
                head_sequence,
                head_canonical_hash: head_canonical_hash.to_string(),
                db_id: db_id.to_string(),
            }),
            head_anchors: Vec::new(),
            genesis_skip: None,
        }
    }

    /// #7746 - the append at `head_sequence` skipped its watermark because the
    /// genesis db-id could not be read. The counter, the exported metric and
    /// the retry backoff are applied by
    /// [`emit_after_commit`](Self::emit_after_commit) only, so a rolled-back
    /// skip neither counts nor claims the backoff (the #7241 discipline).
    pub fn genesis_skip(head_sequence: i64) -> Self {
        Self {
            genesis_skip: Some(PendingGenesisSkip {
                count: 1,
                head_sequence,
            }),
            ..Self::default()
        }
    }

    /// Add a signed witness checkpoint whose OFF-TABLE head-anchor mirror
    /// (#1946 B) is written after commit. The checkpoint row itself is
    /// inserted in the transaction, so a rollback discards both.
    pub fn with_head_anchor(mut self, cp: crate::models::Checkpoint) -> Self {
        self.head_anchors.push(cp);
        self
    }

    /// Fold the anchor of a LATER append in the same transaction into this one.
    /// The watermark keeps the highest head (the latest committed state); the
    /// head-anchor mirrors keep their emission order.
    pub fn merge(mut self, later: Self) -> Self {
        self.watermark = match (self.watermark.take(), later.watermark) {
            (Some(a), Some(b)) => Some(if b.head_sequence >= a.head_sequence {
                b
            } else {
                a
            }),
            (a, b) => b.or(a),
        };
        self.head_anchors.extend(later.head_anchors);
        self.genesis_skip = match (self.genesis_skip.take(), later.genesis_skip) {
            (Some(a), Some(b)) => Some(PendingGenesisSkip {
                count: a.count.saturating_add(b.count),
                head_sequence: a.head_sequence.max(b.head_sequence),
            }),
            (a, b) => b.or(a),
        };
        self
    }

    /// `true` when nothing is pending.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.watermark.is_none() && self.head_anchors.is_empty() && self.genesis_skip.is_none()
    }

    /// Head sequence of the pending watermark, if one is pending.
    #[must_use]
    pub fn watermark_head(&self) -> Option<i64> {
        self.watermark.as_ref().map(|w| w.head_sequence)
    }

    /// Record the pending anchors. Call ONLY after the appending transaction
    /// committed: the watermark claims the throttle here (never in the
    /// transaction), so a rolled-back append neither anchors nor burns it.
    pub fn emit_after_commit(self) {
        // #7746 - a committed genesis-read skip counts and claims its backoff
        // here, never in the transaction. `fetch_max` so a concurrent lower
        // sequence cannot regress the backoff.
        if let Some(skip) = self.genesis_skip {
            WATERMARK_GENESIS_READ_SKIPS.fetch_add(skip.count, Ordering::Relaxed);
            for _ in 0..skip.count {
                crate::metrics::inc_audit_watermark_genesis_read_skips();
            }
            GENESIS_SKIP_BACKOFF_SEQ.fetch_max(skip.head_sequence, Ordering::Relaxed);
        }
        if let Some(w) = self.watermark {
            maybe_record_audit_watermark(w.head_sequence, &w.head_canonical_hash, &w.db_id);
        }
        for cp in &self.head_anchors {
            append_head_anchor(cp);
        }
    }

    /// The appending transaction rolled back (or never committed): the anchors
    /// describe rows that do not exist, so they are dropped unrecorded.
    pub fn discard(self) {
        drop(self);
    }
}

/// Set once the "no genesis row, watermark skipped" warning has been logged.
static WATERMARK_SKIP_WARNED: AtomicBool = AtomicBool::new(false);

/// #7228 - a store with no genesis row has no `db_id`, and a db_id-less
/// (legacy) watermark is counted against EVERY opener of the shared sink, so
/// the writers skip the emission instead of anchoring an unattributable head.
/// Logs a single WARN per process (the skip repeats on every append past the
/// interval until the genesis row exists).
pub fn warn_watermark_skipped_no_genesis() {
    if !WATERMARK_SKIP_WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            "audit watermark skipped: this database has no genesis row, so the anchor would \
             carry no db_id (#7228)"
        );
    }
}

/// #7239 / #7604 - emissions skipped because the genesis row could not be READ
/// (an error, as opposed to an absent genesis). Process-wide.
static WATERMARK_GENESIS_READ_SKIPS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// #7239 / #7604 - how many watermark emissions this process skipped because
/// the genesis db-id read failed (the append succeeded without an anchor).
#[must_use]
pub fn watermark_genesis_read_skips() -> u64 {
    WATERMARK_GENESIS_READ_SKIPS.load(Ordering::Relaxed)
}

/// #7236 - head sequence of the last emission skipped on a genesis READ
/// ERROR. It backs the retry off by one [`WATERMARK_INTERVAL`]
/// ([`watermark_emission_due`]), so a persistent fault re-reads the genesis
/// (and WARNs, and on postgres opens a savepoint) once per due window instead
/// of on every later append.
static GENESIS_SKIP_BACKOFF_SEQ: AtomicI64 = AtomicI64::new(0);

/// #7755 - head sequence of the last genesis-read skip recorded INSIDE an
/// append transaction, before that transaction commits. The committed backoff
/// ([`GENESIS_SKIP_BACKOFF_SEQ`]) is claimed only after COMMIT (#7746), so
/// without this marker every later append of the same multi-append transaction
/// would re-read the genesis, WARN and count again. It suppresses only heads
/// ABOVE it (and below one interval past it), never the head that recorded it,
/// so the re-append of a rolled-back sequence still re-reads (#7746).
static GENESIS_SKIP_TENTATIVE_SEQ: AtomicI64 = AtomicI64::new(0);

/// #7755 - record, inside the appending transaction, that the append at
/// `head_sequence` skipped its watermark on a genesis read error. Pairs with
/// [`PendingAuditAnchor::genesis_skip`]; the count and the committed backoff
/// still apply only in [`PendingAuditAnchor::emit_after_commit`].
pub fn note_genesis_skip_in_transaction(head_sequence: i64) {
    GENESIS_SKIP_TENTATIVE_SEQ.fetch_max(head_sequence, Ordering::Relaxed);
}

/// #7239 / #7604 / #7236 - a genesis READ ERROR skips the watermark emission:
/// WARN here, in the transaction. The count (process counter and the exported
/// `ai_memory_audit_watermark_genesis_read_skips_total`, #7676) and the backoff
/// of one [`WATERMARK_INTERVAL`] ride the returned
/// [`PendingAuditAnchor::genesis_skip`] and are applied only once the append
/// COMMITS (#7746, the #7241 discipline), so the WARN fires once per due
/// window and a rolled-back skip leaves both untouched; the append that hit it
/// still succeeds and the retry happens at the next emission-due append.
pub fn warn_watermark_skipped_genesis_read_error(error: &dyn std::fmt::Display) {
    tracing::warn!(
        "audit watermark skipped: the genesis db-id could not be read ({error:#}); the append \
         succeeded without an anchor and the next emission-due append retries (#7239)"
    );
}

/// #1850 — read back the most-recent audit-trail truncation anchor from the
/// #697 forensic JSONL chain: `(anchored_head_sequence, head_canonical_hash)`.
///
/// Scans the current + previous daily forensic file (newest first) for the
/// last `kind == "audit_watermark"` row and parses its versioned `payload`.
/// Returns `None` — anchor ABSENT (no live forensic sink / no watermark yet
/// / legacy DB / fresh deployment / rotated away) — in which case
/// `verify_audit_trail` reports truncation as `Unknown` rather than ever
/// raising a false alarm or claiming intact-because-of-anchor.
///
/// The forensic directory is resolved from the live sink only. In the
/// daemon and in the `ai-memory` CLI the sink is brought up at process
/// start (`init_forensic_audit`), so this is populated for the operator
/// `verify-audit-trail` surface; a raw-library caller that never called
/// [`init`] sees `None` (Unknown), which is the safe default.
#[must_use]
pub fn last_audit_watermark(db_id: Option<&str>) -> Option<(i64, String)> {
    let dir = live_sink_dir()?;
    let files = list_forensic_files(&dir).ok()?;
    // Newest first; "current + previous daily file" per the daily rotation.
    // The `signed` bit is dropped here — the CONVICTING lanes read this raw
    // (unauthenticated) anchor. The L7 exonerating lanes gate on
    // [`audit_watermark_exoneration_authenticated`] instead.
    //
    // v1.0.0 #2955 — `db_id` scopes the SHARED on-host forensic sink PER
    // DATABASE (mirrors [`read_head_anchor_high_water`]): a watermark carrying a
    // DIFFERENT db_id anchors a sibling DB on this mount and is skipped, so a
    // restored / rotated / co-located DB's head can never be read as THIS db's
    // high-water.
    //
    // v1.0.0 #3006 / #3068 — an IDENTITY-LESS opener (`db_id = None`, no genesis
    // / empty chain) WITHHOLDS instead of matching every watermark: it counts
    // only db_id-LESS (legacy) rows and SKIPS every IDENTIFIED one — it provably
    // cannot OWN a watermark stamped for an identified database, and the pre-fix
    // "None reads every watermark" posture let a freshly-migrated / co-located
    // empty chain be FALSE-CONVICTED of truncation on a live sibling's climbing
    // watermark. This mirrors [`scan_head_anchor_log`]'s `ForeignOnly` withhold
    // ([`WatermarkScan`]). Wipe-to-empty of a formerly-IDENTIFIED chain is owned
    // by the SIGNED head-anchor-log rollback lane ([`read_head_anchor_high_water`]
    // / `RollbackCheck`), which DELIBERATELY still over-counts for a `None`
    // reader — its K1 pin makes the over-count an ATTESTABLE wipe detector,
    // whereas THIS lane reads the raw UNSIGNED anchor and must not over-convict.
    let mut withheld = false;
    for file in files.iter().rev().take(2) {
        match scan_file_last_watermark(file, db_id) {
            WatermarkScan::Found(seq, hash, _signed) => return Some((seq, hash)),
            WatermarkScan::Withheld => withheld = true,
            WatermarkScan::NoEligibleRow => {}
        }
    }
    if withheld {
        // #3068 — the degrade is OBSERVABLE, never a silent withhold: an
        // operator relying on the raw forensic-watermark lane (no audit-witness
        // enrolled) is told WHY it withheld and where the attestable control is.
        // Mirrors the legacy-id-less WARN [`scan_head_anchor_log`] emits.
        tracing::warn!(
            target: AUDIT_TRACE_TARGET,
            "verify-audit-trail: this database has no genesis / empty audit chain \
             (db_head = 0), and the SHARED on-host forensic watermark sink carries \
             only watermarks stamped for OTHER (identified) databases — none can be \
             attributed to this opener, so the forensic-watermark truncation lane \
             WITHHOLDS (#3068 cross-store bleed fix). Wipe-to-empty detection for a \
             formerly-identified chain is owned by the SIGNED head-anchor-log lane; \
             enrol an audit-witness key (AI_MEMORY_WITNESS_KEY_DIR / \
             AI_MEMORY_WITNESS_PUBKEY) for that attestable control."
        );
    }
    None
}

/// v1.0.0 #3006 / #3068 — typed outcome of one forensic-file watermark scan,
/// MIRRORING [`AnchorScan`] for the raw (unsigned) forensic-watermark lane so an
/// identity-less / empty-chain / foreign-only opener WITHHOLDS (never match-all
/// `Detected`). The raw lane carries no K1 pin authority, so there is no
/// `Unpinnable` analog; the two "no high-water for this opener" states are
/// [`WatermarkScan::NoEligibleRow`] (mirrors [`AnchorScan::NoPinnedLines`]) and
/// [`WatermarkScan::Withheld`] (mirrors [`AnchorScan::ForeignOnly`]).
enum WatermarkScan {
    /// No watermark row in this file eligible for this opener (mirrors
    /// [`AnchorScan::NoPinnedLines`]): file absent/empty, or every row was
    /// malformed / wrong-version / a foreign identified row an identity-less
    /// opener could not own with NONE it could.
    NoEligibleRow,
    /// An IDENTITY-LESS opener (`db_id = None`, no genesis / empty chain)
    /// SKIPPED at least one IDENTIFIED (db_id-bearing) watermark on this shared
    /// sink and found NONE it can own (mirrors [`AnchorScan::ForeignOnly`]).
    /// WITHHOLD — never match-all `Detected`; the caller surfaces the deferral.
    Withheld,
    /// The most-recent eligible watermark for this opener (mirrors
    /// [`AnchorScan::High`]): `(head_sequence, head_canonical_hash, signed)`
    /// where `signed` is `true` iff that row carried a non-empty Ed25519 `sig`.
    Found(i64, String, bool),
}

/// The most-recent watermark row in a single forensic file eligible for this
/// opener (see [`WatermarkScan`]). Malformed / wrong-version rows are skipped.
///
/// The `signed` bit ([`WatermarkScan::Found`]) is what the L7
/// [`audit_watermark_exoneration_authenticated`] gate consumes: `verify_since`
/// tolerates an unsigned row (counts it, never fails on it), so the exonerating
/// lanes must additionally confirm the exact watermark they trust is itself
/// signed. [`last_audit_watermark`] ignores the bit (the CONVICTING lanes read
/// the raw unauthenticated anchor).
fn scan_file_last_watermark(path: &Path, db_id: Option<&str>) -> WatermarkScan {
    let Ok(f) = open_forensic_file_for_read(path) else {
        return WatermarkScan::NoEligibleRow;
    };
    let mut found: Option<(i64, String, bool)> = None;
    // #3068 — set when an identity-less opener skipped ≥1 IDENTIFIED watermark
    // (mirrors `scan_head_anchor_log`'s `any_pinned`): decides NoEligibleRow vs
    // Withheld when `found` is empty.
    let mut skipped_identified = false;
    for line in BufReader::new(f).lines() {
        let Ok(line) = line else { continue };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(row) = serde_json::from_str::<ForensicDecision>(&line) else {
            continue;
        };
        if row.kind != AUDIT_WATERMARK_KIND {
            continue;
        }
        if row.payload.get("v").and_then(serde_json::Value::as_i64)
            != Some(AUDIT_WATERMARK_PAYLOAD_VERSION)
        {
            continue;
        }
        // v1.0.0 #2955 / #3068 — per-database scoping of the SHARED on-host
        // forensic sink (mirrors `scan_head_anchor_log`'s #2370 match). A
        // watermark declares the database it anchors via its payload `db_id`.
        match (
            row.payload.get("db_id").and_then(serde_json::Value::as_str),
            db_id,
        ) {
            // #2955 — a watermark for a DIFFERENT identified DB anchors a sibling
            // sharing this mount and must NEVER become this (identified) opener's
            // high-water.
            (Some(row_db_id), Some(mine)) if row_db_id != mine => continue,
            // #3068 — an IDENTITY-LESS opener (no genesis / empty chain) cannot
            // OWN an IDENTIFIED watermark: a row that declares a db_id belongs to
            // some identified database, and an opener with neither genesis nor
            // chain is provably not it. Skip it and record the skip so an empty
            // scan resolves to WITHHOLD (`Withheld`), not `NoEligibleRow`.
            (Some(_), None) => {
                skipped_identified = true;
                continue;
            }
            // (Some, Some) matching own db_id, or a db_id-LESS legacy (pre-#2955)
            // watermark counted CONSERVATIVELY for every opener (over-detect
            // toward Evidence on the one-release compat window, never suppress).
            _ => {}
        }
        let seq = row
            .payload
            .get("head_sequence")
            .and_then(serde_json::Value::as_i64);
        let hash = row
            .payload
            .get("head_canonical_hash")
            .and_then(serde_json::Value::as_str);
        if let (Some(seq), Some(hash)) = (seq, hash) {
            found = Some((seq, hash.to_string(), !row.sig.is_empty()));
        }
    }
    match found {
        Some((seq, hash, signed)) => WatermarkScan::Found(seq, hash, signed),
        None if skipped_identified => WatermarkScan::Withheld,
        None => WatermarkScan::NoEligibleRow,
    }
}

/// L7 (PR-4, forensic-audit-trail wave) — earliest `--since` sentinel the
/// [`audit_watermark_exoneration_authenticated`] gate feeds [`verify_since`] so
/// the WHOLE forensic chain (every daily file) is authenticated under the pin.
/// Any real forensic file (dated `>= v1.0.0`) sorts at/after it, so the seed
/// loop skips none and the verify loop walks all of them from genesis.
const EARLIEST_FORENSIC_SINCE: &str = "1970-01-01";

/// L7 (PR-4, forensic-audit-trail wave) — EXONERATION-authenticity gate for the
/// audit-trail verifier ([`crate::signed_events::verify_audit_trail`] + its
/// postgres twin). Returns `true` when the exonerating verdict lanes
/// (`TruncationCheck::NotDetected`, and `HeadHashCheck::NotDetected` on the
/// forensic-watermark anchor) are PERMITTED to render a clean bill of health on
/// the current forensic watermark; `false` withholds them to the safe
/// `Unknown`.
///
/// The L7 asymmetry: a hostile host can STRIP the daemon signature off a
/// forensic watermark row, but the exonerating lanes must not trust an
/// unauthenticated anchor to mint "clean". The CONVICTING lanes (`Detected` /
/// `Mismatch`) ignore this gate and keep reading the raw
/// [`last_audit_watermark`], so a stripped signature can only DEGRADE a clean
/// verdict to WITHHELD (`Unknown`) — never SUPPRESS a truncation/rewrite
/// conviction.
///
/// Enrollment-gated, mirroring the L4 `compute_signature_verdict` posture: with
/// NO out-of-band [`AUDIT_PUBKEY_ENV`] pin there is no authority to authenticate
/// against, so the verifier keeps its legacy trust-the-anchor behaviour
/// (`true`). Once a pin IS enrolled, exoneration is permitted ONLY when the
/// forensic watermark row carries a non-empty Ed25519 signature that verifies
/// against the pin AND the prev_hash chain up to it is intact — whole-chain
/// [`verify_since`] under the pin (no reimplemented crypto; `verify_strict`
/// rejects malleable signatures). Backend-neutral (the forensic sink is
/// on-host), so both backends' `verify_audit_trail` call THIS fn and agree (K3
/// parity).
///
/// Constant-`true` here (the §5.4.5 removal-proof mutation) lets an
/// unauthenticated watermark exonerate — the L7 asymmetry defeated.
#[must_use]
pub fn audit_watermark_exoneration_authenticated(
    audit_pubkey: Option<&VerifyingKey>,
    db_id: Option<&str>,
) -> bool {
    // Enrollment gate: no out-of-band pin → no authority → legacy behaviour.
    let Some(pubkey) = audit_pubkey else {
        return true;
    };
    // A pin IS enrolled: the exonerating lanes may render clean ONLY on an
    // authenticated watermark. No live sink → no anchor to authenticate →
    // nothing for the exonerating lanes to render anyway; withhold.
    let Some(dir) = live_sink_dir() else {
        return false;
    };
    // The whole forensic chain must verify under the pin: a broken prev_hash
    // link OR a signature that does not verify → withhold exoneration.
    match verify_since(&dir, EARLIEST_FORENSIC_SINCE, Some(pubkey)) {
        Ok(report) if report.first_failure.is_none() => {}
        _ => return false,
    }
    // The chain is intact and every SIGNED row verified — but verify_since
    // TOLERATES unsigned rows. The watermark the value lanes will actually
    // consume is the LAST watermark row in the NEWEST forensic file that
    // carries one (mirrors `last_audit_watermark`'s newest-first scan over the
    // current + previous daily file). Lock onto that same row and require IT to
    // be signed, else a hostile host that appends an UNSIGNED watermark onto an
    // otherwise-verifying chain could still mint exoneration.
    //
    // v1.0.0 #2955 — lock onto the SAME db_id-scoped row [`last_audit_watermark`]
    // consumes: authenticating a SIBLING DB's watermark would let a foreign
    // (still-signed) anchor exonerate this db, so the exoneration lane threads
    // the opener's db_id through the identical per-database filter.
    let Ok(files) = list_forensic_files(&dir) else {
        return false;
    };
    for file in files.iter().rev().take(2) {
        if let WatermarkScan::Found(_, _, signed) = scan_file_last_watermark(file, db_id) {
            return signed;
        }
    }
    false
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn forensic_sink_test_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

#[cfg(test)]
#[allow(unsafe_code)]
mod chain_4304_tests;

#[cfg(test)]
#[allow(unsafe_code)]
mod ack_barrier_9864_tests;

#[cfg(test)]
#[allow(unsafe_code)]
mod claimed_ident_9390_tests;

#[cfg(test)]
pub(crate) use self::keys::ensure_daemon_signing_key_in;
#[cfg(test)]
pub(crate) use self::writer::enqueue_append_for_test;

#[cfg(test)]
use {
    self::chain::{
        ChainCursor, ChainWriter, DirLock, LOCK_BREAKER_WAIT, LOCK_BREAKER_WINDOW, PendingRow,
        RowOutcome,
    },
    self::constants::{JUDGE_KEY_SUBDIR, RECORDER_KEY_SUBDIR, STOPPER_KEY_SUBDIR},
    self::forensic_io::{
        append_record, daily_path, file_date, open_for_append_line_aligned, open_forensic_file,
        parse_iso_date, writer_failure, writer_failure_with,
    },
    self::keys::{LAST_WITNESSED_SEQ, signing_key_load_is_absent},
    self::payload::{FORENSIC_IDENT_MAX_LEN, ident_downgrade_reason},
    self::roles::{role_key_dir, witness_resolution_json},
    self::rollback::anchor_log_has_a_line,
    self::tail::{
        CHAIN_TAIL_WINDOW_BYTES, FileTail, read_chain_tail, read_chain_tail_as_of,
        read_chain_tail_from_suffix, read_chain_tail_full_scan, read_file_tail,
    },
    self::writer::{
        WriteOp, background_writer_enabled, drain_writer, exit_drain_follow_up, write_batch,
    },
    anyhow::anyhow,
    base64::{Engine, engine::general_purpose::STANDARD as B64},
    chrono::Utc,
    ed25519_dalek::{Signature, Signer},
    sha2::{Digest, Sha256},
    std::fs::{File, OpenOptions},
    std::io::Write,
    std::path::PathBuf,
};

#[cfg(test)]
#[allow(unsafe_code)]
mod payload_tests;
#[cfg(test)]
#[allow(unsafe_code)]
mod support_tests;
#[cfg(test)]
#[allow(unsafe_code)]
mod tail_tests;
#[cfg(test)]
#[allow(unsafe_code)]
mod verify_tests;
#[cfg(test)]
#[allow(unsafe_code)]
mod witness_key_dir_isolation_10421_tests;
#[cfg(test)]
#[allow(unsafe_code)]
mod writer_tests;

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::support_tests::{fresh_key, test_lock};
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn issue_3647_database_signer_does_not_enable_forensic_files() {
        let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let _ = crate::identity::test_key_dir::install();
        shutdown();
        let key = fresh_key();
        init_audit_signers(Some(&key));
        assert!(!is_enabled());
        let content_hash = Sha256::digest(b"issue-3647-database-audit");
        let (signature, _) = crate::governance::daemon_signer::sign(
            crate::governance::daemon_signer::DaemonDomain::Governance,
            &content_hash,
        )
        .expect("database signer installed");
        let verifier = resolve_daemon_verifying_key().expect("installed verifier");
        verifier
            .verify_strict(
                &crate::governance::daemon_signer::preimage(
                    crate::governance::daemon_signer::DaemonDomain::Governance,
                    &content_hash,
                ),
                &Signature::from_slice(&signature).expect("signature"),
            )
            .expect("database signature verifies while file sink is disabled");
    }

    #[test]
    fn load_daemon_signing_key_returns_none_when_dir_missing() {
        // Force KEY_DIR override to a nonexistent path so the early-out
        // (line 461-463) fires.
        let tmp = TempDir::new().unwrap();
        let nonexistent = tmp.path().join("never-created");
        let _g = crate::identity::keypair::key_dir_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prior = std::env::var("AI_MEMORY_KEY_DIR").ok();
        // SAFETY: process-wide env mutation; serialised behind the
        // keypair module's env lock so concurrent tests do not observe
        // a half-written override.
        unsafe {
            std::env::set_var("AI_MEMORY_KEY_DIR", &nonexistent);
        }
        let res = load_daemon_signing_key("ai:nobody");
        if let Some(p) = prior {
            unsafe {
                std::env::set_var("AI_MEMORY_KEY_DIR", p);
            }
        } else {
            unsafe {
                std::env::remove_var("AI_MEMORY_KEY_DIR");
            }
        }
        let got = res.expect("non-existent dir returns Ok(None)");
        assert!(got.is_none());
    }

    #[test]
    fn load_daemon_verifying_key_returns_none_when_dir_missing() {
        let tmp = TempDir::new().unwrap();
        let nonexistent = tmp.path().join("never-created");
        let _g = crate::identity::keypair::key_dir_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prior = std::env::var("AI_MEMORY_KEY_DIR").ok();
        unsafe {
            std::env::set_var("AI_MEMORY_KEY_DIR", &nonexistent);
        }
        let res = load_daemon_verifying_key("ai:nobody");
        if let Some(p) = prior {
            unsafe {
                std::env::set_var("AI_MEMORY_KEY_DIR", p);
            }
        } else {
            unsafe {
                std::env::remove_var("AI_MEMORY_KEY_DIR");
            }
        }
        let got = res.expect("non-existent dir returns Ok(None)");
        assert!(got.is_none());
    }

    #[test]
    fn load_daemon_keys_return_none_when_no_keypair_for_agent() {
        // Real key-dir exists (tempdir) but does NOT have a keypair for
        // the requested agent — the inner load(_,_) returns Err and the
        // function converts to Ok(None) (lines 464-467, 481-484).
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path()).unwrap();
        // #3354 — a key dir never inherits the ambient umask (0002 on the
        // reference host yields 0775, which the #3198 check correctly
        // refuses — that refusal is the product being right).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let _g = crate::identity::keypair::key_dir_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prior = std::env::var("AI_MEMORY_KEY_DIR").ok();
        unsafe {
            std::env::set_var("AI_MEMORY_KEY_DIR", tmp.path());
        }
        let sk = load_daemon_signing_key("ai:no-keypair-on-disk");
        let vk = load_daemon_verifying_key("ai:no-keypair-on-disk");
        if let Some(p) = prior {
            unsafe {
                std::env::set_var("AI_MEMORY_KEY_DIR", p);
            }
        } else {
            unsafe {
                std::env::remove_var("AI_MEMORY_KEY_DIR");
            }
        }
        assert!(sk.expect("Ok").is_none());
        assert!(vk.expect("Ok").is_none());
    }
}

#[cfg(test)]
#[allow(unsafe_code)]
mod unsigned_ledger_3354_tests {
    use super::*;

    /// #3354 — the ONE warning spelling names the issue, the agent id, the
    /// key directory, the `unsigned` level and the REAL provisioning verb.
    #[test]
    fn unsigned_ledger_warning_names_key_and_command_3354() {
        let dir = Path::new("/keys/sandbox");
        let w = unsigned_ledger_warning("ai:ledger-3354", dir);
        assert!(w.starts_with("WARN #3354"), "{w}");
        assert!(
            w.contains("ai:ledger-3354") && w.contains("/keys/sandbox"),
            "{w}"
        );
        assert!(w.contains("attest_level=unsigned"), "{w}");
        assert!(
            w.contains("`ai-memory identity generate --agent-id ai:ledger-3354`"),
            "the remedy must be the real verb: {w}"
        );
        assert!(
            !w.contains("keygen"),
            "there is no top-level keygen verb: {w}"
        );
    }

    /// #3354 — the status carries the warning exactly when no key is
    /// installed, and its JSON shape is the caller-visible contract.
    #[test]
    fn ledger_signing_status_is_consistent_with_the_installed_key_3354() {
        let _ = crate::identity::test_key_dir::install();
        let status = ledger_signing_status();
        assert_eq!(status.daemon_signed_events, audit_key_is_installed());
        assert_eq!(status.warning.is_none(), status.daemon_signed_events);
        let json = serde_json::to_value(&status).expect("serialise");
        assert!(json["daemon_signed_events"].is_boolean());
        assert!(json["agent_id"].is_string());
        if !status.daemon_signed_events {
            assert!(
                json["warning"]
                    .as_str()
                    .is_some_and(|w| w.contains(UNSIGNED_LEDGER_ISSUE)),
                "{json}"
            );
        }
    }
}
