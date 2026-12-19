// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use anyhow::{Context, Result, anyhow};

use super::types::compute_self_hash;
use super::{
    AUDIT_WRITE_FAILURES_TOTAL, AuditEvent, CHAIN_HEAD_PREV_HASH, read_seq_mark, seq_mark_path,
    verify_after_snapshot,
};

/// Read the last `(self_hash, sequence)` pair from an existing audit
/// log. Returns `Ok(None)` only when the file doesn't exist or holds no
/// non-blank line (a genuinely empty chain); otherwise the `self_hash`
/// and `sequence` of the last record.
///
/// **#4190:** the LAST non-blank line must be a complete audit event. A
/// torn or corrupt final record is an `Err`, as is any read error (the
/// file cannot be opened or read, or holds bytes that are not UTF-8).
/// Pre-#4190 a malformed trailing line counted as "empty" and [`init`]
/// seeded a fresh chain head, forking the chain. A malformed line that a
/// later valid record follows is still skipped here; `audit verify`
/// reports it.
///
/// **F2 (v0.7.0 round-2-fixes):** the return tuple is consumed by
/// [`init`] to seed both `last_hash` (chain continuity) AND the
/// per-process `SEQUENCE` counter (monotonicity across restarts).
///
/// **M14 (v0.7.0 round-2-fixes):** while walking the file we also
/// surface out-of-order sequence numbers via `tracing::warn!`. A line
/// with sequence N followed by a later line with sequence < N is
/// presumptive corruption — could be a partial replay, a manual edit,
/// or a clock skew on a multi-writer host. We do NOT refuse to start:
/// the hash chain is the authoritative tamper signal and the operator
/// may have intentional gaps from `audit truncate` (off-spec but
/// possible). The WARN goes to journalctl + SIEM where a human can
/// triage. The exact pair of `(prior_seq, this_seq)` is included so
/// the operator can grep the file for the offending line.
pub(super) fn read_chain_tail(path: &Path) -> Result<Option<(String, u64)>> {
    if !path.exists() {
        return Ok(None);
    }
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut last: Option<(String, u64)> = None;
    let mut prior_seq: Option<u64> = None;
    // #4190 — whether the last non-blank line parsed as an event.
    let mut last_line_parsed = true;
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let parsed = serde_json::from_str::<AuditEvent>(&line);
        last_line_parsed = parsed.is_ok();
        if let Ok(ev) = parsed {
            // M14: surface out-of-order seqnums. A higher prior_seq
            // followed by a lower this_seq is the corruption signal —
            // equal seqnums are *also* a violation (duplicate emit),
            // so we warn on `<=` not `<`. The first record establishes
            // the baseline (prior_seq = None) and never trips here.
            if let Some(prev) = prior_seq
                && prev >= ev.sequence
            {
                tracing::warn!(
                    target: "ai_memory::audit",
                    prior_seq = prev,
                    this_seq = ev.sequence,
                    path = %path.display(),
                    "audit: out-of-order sequence number detected on init scan \
                     (prior {prev} >= this {this}). Hash-chain integrity is the \
                     authoritative tamper signal; verify with `ai-memory audit verify`.",
                    prev = prev,
                    this = ev.sequence
                );
            }
            prior_seq = Some(ev.sequence);
            last = Some((ev.self_hash, ev.sequence));
        }
    }
    if !last_line_parsed {
        return Err(anyhow!(
            "the last record in {} is not a complete audit event (a torn or \
             corrupt write)",
            path.display()
        ));
    }
    Ok(last)
}

// ---------------------------------------------------------------------------
// Verify — the load-bearing tamper-evidence walk.
// ---------------------------------------------------------------------------

/// Outcome of [`verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub total_lines: u64,
    pub first_failure: Option<VerifyFailure>,
    /// #4021 — every sequence gap, in file order. `try_emit` numbers an event
    /// BEFORE it writes, so an event lost to a write failure (#3975) leaves a
    /// skipped value; in a single-writer trail a gap is evidence of a lost
    /// event. A loss at the TAIL just before a restart is a gap too: the #4086
    /// high-water mark keeps those numbers from being reused, and
    /// [`verify_chain`] reports the numbers the mark holds past the last
    /// written line (on an empty trail as well). The mark (`<trail>.seq`) is
    /// unsigned and has the trail's custody: deleting it, or rolling it back
    /// with the trail's tail, hides a tail loss (`docs/security/audit-trail.md`).
    /// The HEAD is checked too (#4191): verify always starts
    /// from the genesis anchor, whose sequence is 0, so a genesis-anchored
    /// first line above sequence 1 reports `1..=first-1`, the events lost
    /// before the first successful write.
    pub gaps: Vec<SequenceGap>,
    /// #4211 — line numbers of torn records (see
    /// [`VerifyFailureKind::TornRecord`]), in file order.
    pub torn_lines: Vec<u64>,
}

/// #4021 — a run of sequence numbers that no line carries: `from..=to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequenceGap {
    /// First missing sequence number.
    pub from: u64,
    /// Last missing sequence number (inclusive).
    pub to: u64,
}

impl SequenceGap {
    /// How many events the gap stands for.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.to - self.from + 1
    }

    /// Always false: a gap covers at least one sequence number.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        false
    }
}

impl std::fmt::Display for SequenceGap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}-{}", self.from, self.to)
    }
}

impl std::str::FromStr for SequenceGap {
    type Err = String;

    /// Parses `FROM-TO` (inclusive, `FROM <= TO`), the form verify prints.
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let (a, b) = s
            .trim()
            .split_once('-')
            .ok_or_else(|| format!("gap range `{s}` must be FROM-TO"))?;
        let from: u64 = a
            .trim()
            .parse()
            .map_err(|_| format!("gap range `{s}`: FROM is not a number"))?;
        let to: u64 = b
            .trim()
            .parse()
            .map_err(|_| format!("gap range `{s}`: TO is not a number"))?;
        if from == 0 || from > to {
            return Err(format!("gap range `{s}` must satisfy 1 <= FROM <= TO"));
        }
        Ok(Self { from, to })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyFailure {
    pub line_number: u64,
    pub kind: VerifyFailureKind,
    pub detail: String,
}

/// Why the per-line audit-event hash chain (`AuditEvent` JSONL files
/// under `audit/`) failed to verify.
///
/// # Disambiguation (issue #970)
///
/// A sibling enum
/// [`crate::governance::audit::VerifyFailureKind`] exists for the
/// **governance forensic-bundle chain** (Ed25519-signed
/// `ForensicDecision` rows in `signed_events`). Despite the shared
/// name, the two enums verify different chain shapes and have
/// different variant sets:
///
/// - `audit::VerifyFailureKind` (this enum): `Parse`, `SelfHash`,
///   `ChainBreak`, `Sequence`. The audit chain hashes each line's
///   canonical bytes (`SelfHash`) and verifies a monotonically
///   increasing `sequence` (`Sequence`). It does NOT sign rows
///   individually.
/// - `governance::audit::VerifyFailureKind`: `Parse`, `ChainBreak`,
///   `Signature`. The forensic chain signs each row with an
///   Ed25519 key (`Signature`) and verifies the cross-row hash
///   pointer (`ChainBreak`). It has no per-line `SelfHash`
///   (signature verification subsumes it) and no `Sequence`
///   variant (sequence is a SQLite column, not a line counter).
///
/// They are call-site-disambiguated by their module path. See
/// `docs/internal/enum-proliferation-audit-970.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyFailureKind {
    /// Line could not be parsed as an `AuditEvent`.
    Parse,
    /// Recomputed `self_hash` did not match the stored value.
    SelfHash,
    /// Stored `prev_hash` did not match the prior line's `self_hash`.
    ChainBreak,
    /// `sequence` did not increase monotonically.
    Sequence,
    /// #4211 — an unparseable line that the chain passes AROUND: the next
    /// record chains to the record before it. It is what a failed write
    /// leaves when its bytes cannot be removed (the append-only flag refuses
    /// truncation). Never clean and never acknowledgeable, but verify keeps
    /// checking the chain after it, so the records that follow stay verified
    /// and the lost event still surfaces as a gap.
    TornRecord,
}

impl VerifyReport {
    /// Convenience — `Ok(())` when chain is intact AND no event is missing,
    /// `Err` when not. A sequence gap fails here too (#4021): there is no
    /// acknowledgement on this path.
    pub fn into_result(self) -> Result<u64> {
        if let Some(failure) = self.first_failure {
            Err(anyhow!(
                "audit chain verification failed at line {}: {:?} — {}",
                failure.line_number,
                failure.kind,
                failure.detail
            ))
        } else if !self.gaps.is_empty() {
            Err(anyhow!("{}", lost_events_message(&self.gaps)))
        } else {
            Ok(self.total_lines)
        }
    }

    /// #4021 — the gaps NOT named by `acknowledged`. An acknowledgement
    /// matches a gap only EXACTLY (same `from` and `to`), so a broad range
    /// can never act as a blanket pass for gaps that appear later.
    #[must_use]
    pub fn unacknowledged_gaps(&self, acknowledged: &[SequenceGap]) -> Vec<SequenceGap> {
        self.gaps
            .iter()
            .copied()
            .filter(|g| !acknowledged.contains(g))
            .collect()
    }
}

/// #4021 — why a gap fails verify. Deliberately NOT the tamper wording: a
/// gap is most likely an event lost to a failed write, which #3975 counts.
#[must_use]
pub fn lost_events_message(gaps: &[SequenceGap]) -> String {
    let events: u64 = gaps.iter().map(SequenceGap::len).sum();
    let ranges = gaps
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{events} audit event(s) missing: sequence gap(s) {ranges}. These events were \
         sequenced but never written, most likely a failed write (see \
         {AUDIT_WRITE_FAILURES_TOTAL}). If the loss is known and accepted, re-run with \
         --acknowledge-gaps {ranges}"
    )
}

/// Walk an audit log file and verify the chain. Returns a structured
/// report; the binary's `audit verify` subcommand turns this into an
/// exit code.
///
/// # Errors
/// - The file cannot be opened or read.
/// - The sequence high-water mark next to the trail (#4086) exists but is
///   unreadable or corrupt: whether events were lost cannot be determined.
pub fn verify_chain(path: &Path) -> Result<VerifyReport> {
    // #4299: every writer holds the EXCLUSIVE trail lock across its
    // write-ahead mark and its append, so for that moment the mark names a
    // number whose line is not written yet. A SHARED lock here makes verify
    // wait that moment out instead of reporting it as a gap. Best effort: a
    // filesystem without locks still verifies.
    //
    // #4332: the lock is held only for a consistent SNAPSHOT, the trail's
    // length and the mark, never for the walk. While it is held no writer is
    // between its write-ahead and its append, so the two agree. The walk then
    // reads exactly that prefix with the lock released: holding it for the
    // whole walk stalled every audited operation (and back-to-back verifies
    // starved the writer, since a shared lock is not fair to an exclusive
    // waiter). Lines appended after the snapshot are simply not in this
    // verify; the mark it compares with is the one from the same snapshot.
    let lock = File::open(path).with_context(|| crate::errors::msg::opening(path.display()))?;
    let file = File::open(path).with_context(|| crate::errors::msg::opening(path.display()))?;
    let _ = lock.lock_shared();
    let snapshot = file
        .metadata()
        .with_context(|| crate::errors::msg::opening(path.display()))
        .and_then(|meta| {
            // #4086: numbers recorded as consumed past the last written line
            // are events lost at the tail (possibly just before a restart).
            // Reported as a gap like any interior one, INCLUDING on an empty
            // trail: a mark above 0 is evidence that events were numbered,
            // so a trail whose every event was lost (a disk full from the
            // first write) is the gap 1..=mark, never clean. An empty trail
            // with no mark is clean: nothing was numbered.
            Ok((
                meta.len(),
                read_seq_mark(&seq_mark_path(path))?.unwrap_or(0),
            ))
        });
    let _ = lock.unlock();
    drop(lock);
    let (len, high_water) = snapshot?;
    verify_after_snapshot();
    let mut last_sequence = 0;
    let mut report = walk_chain(file.take(len), &mut last_sequence)?;
    let chain_intact = report
        .first_failure
        .as_ref()
        .is_none_or(|f| f.kind == VerifyFailureKind::TornRecord);
    if chain_intact && high_water > last_sequence {
        report.gaps.push(SequenceGap {
            from: last_sequence + 1,
            to: high_water,
        });
    }
    Ok(report)
}

/// Verify a chain from any [`Read`] source. Lets tests run against
/// in-memory buffers without touching the filesystem. A bare reader has no
/// high-water mark, so a tail loss (#4086) is only visible through
/// [`verify_chain`].
pub fn verify_chain_from_reader<R: Read>(reader: R) -> Result<VerifyReport> {
    walk_chain(reader, &mut 0)
}

/// The chain walk behind both verify entry points. `last_sequence` receives
/// the last sequence number of a verified line (0 for an empty trail).
fn walk_chain<R: Read>(reader: R, last_sequence: &mut u64) -> Result<VerifyReport> {
    let buf = BufReader::new(reader);
    let mut total: u64 = 0;
    let mut prev_hash = CHAIN_HEAD_PREV_HASH.to_string();
    let mut prev_seq: u64 = 0;
    let mut gaps: Vec<SequenceGap> = Vec::new();
    let mut torn_lines: Vec<u64> = Vec::new();
    // Unparseable lines not yet passed around by a chained record, with the
    // first one's parse error.
    let mut pending: Vec<u64> = Vec::new();
    let mut pending_error = String::new();

    for (idx, line) in buf.lines().enumerate() {
        let line_no = (idx as u64) + 1;
        let line = line.with_context(|| format!("reading audit line {line_no}"))?;
        if line.trim().is_empty() {
            continue;
        }
        total += 1;

        // #4211: an unparseable line is set aside and the walk continues. It
        // is never clean. If a later record chains past it (its prev_hash is
        // the last ACCEPTED record's hash) it is a torn record; if nothing
        // does, it is the Parse failure it always was; and a record that does
        // not chain fails ChainBreak exactly as before.
        let ev = match serde_json::from_str::<AuditEvent>(&line) {
            Ok(ev) => ev,
            Err(e) => {
                if pending.is_empty() {
                    pending_error = format!("malformed JSON: {e}");
                }
                pending.push(line_no);
                continue;
            }
        };

        if ev.prev_hash != prev_hash {
            // A set-aside line the chain does NOT pass around keeps the
            // earliest failure it always was: Parse at that line.
            if let Some(&line_number) = pending.first() {
                return Ok(VerifyReport {
                    total_lines: total,
                    gaps: std::mem::take(&mut gaps),
                    torn_lines: std::mem::take(&mut torn_lines),
                    first_failure: Some(VerifyFailure {
                        line_number,
                        kind: VerifyFailureKind::Parse,
                        detail: std::mem::take(&mut pending_error),
                    }),
                });
            }
            return Ok(VerifyReport {
                total_lines: total,
                gaps: std::mem::take(&mut gaps),
                torn_lines: std::mem::take(&mut torn_lines),
                first_failure: Some(VerifyFailure {
                    line_number: line_no,
                    kind: VerifyFailureKind::ChainBreak,
                    detail: format!(
                        "prev_hash mismatch: expected {prev_hash}, got {}",
                        ev.prev_hash
                    ),
                }),
            });
        }

        // The chain passed around the set-aside lines: they are torn records.
        torn_lines.append(&mut pending);

        // #4191: the genesis anchor IS sequence 0 (every verifiable trail
        // starts there; a first line not chained to it fails ChainBreak
        // above), so the head is held to the same rules as every later line:
        // sequence 0 is refused, and a first line above 1 is a gap.
        if ev.sequence <= prev_seq {
            return Ok(VerifyReport {
                total_lines: total,
                gaps: std::mem::take(&mut gaps),
                torn_lines: std::mem::take(&mut torn_lines),
                first_failure: Some(VerifyFailure {
                    line_number: line_no,
                    kind: VerifyFailureKind::Sequence,
                    detail: format!(
                        "sequence not monotonic: prior={prev_seq}, this={}",
                        ev.sequence
                    ),
                }),
            });
        }

        // #4021: a skip is a lost event, at the head (#4191) as anywhere.
        if ev.sequence > prev_seq + 1 {
            gaps.push(SequenceGap {
                from: prev_seq + 1,
                to: ev.sequence - 1,
            });
        }

        let recomputed = compute_self_hash(&ev);
        if recomputed != ev.self_hash {
            return Ok(VerifyReport {
                total_lines: total,
                gaps: std::mem::take(&mut gaps),
                torn_lines: std::mem::take(&mut torn_lines),
                first_failure: Some(VerifyFailure {
                    line_number: line_no,
                    kind: VerifyFailureKind::SelfHash,
                    detail: format!(
                        "self_hash mismatch: stored={}, recomputed={}",
                        ev.self_hash, recomputed
                    ),
                }),
            });
        }

        prev_hash = ev.self_hash.clone();
        prev_seq = ev.sequence;
        *last_sequence = prev_seq;
    }

    if let Some(&line_number) = pending.first() {
        return Ok(VerifyReport {
            total_lines: total,
            gaps,
            torn_lines,
            first_failure: Some(VerifyFailure {
                line_number,
                kind: VerifyFailureKind::Parse,
                detail: pending_error,
            }),
        });
    }
    let first_failure = torn_lines.first().map(|&line_number| VerifyFailure {
        line_number,
        kind: VerifyFailureKind::TornRecord,
        detail: format!(
            "{} torn record(s) at line(s) {}: bytes of a failed write that could not be \
             removed (#4211). The chain was verified across them; the events they held are \
             reported as sequence gaps",
            torn_lines.len(),
            torn_lines
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ),
    });
    Ok(VerifyReport {
        total_lines: total,
        first_failure,
        gaps,
        torn_lines,
    })
}
