//! Pure audit-trail check enums, verdict computers, and checkpoint readers.

use anyhow::{Context, Result};
use rusqlite::{Connection, params};

/// Operator-facing end-to-end report over the append-only
/// `signed_events` V-4 cross-row hash chain.
///
/// # v0.8.0 §22 Policy-Engine PE-8 (#697 / EPIC #1709)
///
/// Backs the `ai-memory verify-audit-trail` CLI. Distinct from the
/// lower-level [`super::chain_verify::ChainVerificationReport`] in two ways the operator
/// surface needs:
///
/// 1. An explicit `sequence_gaps` list — every contiguity hole as a
///    `(from, to)` inclusive missing range — rather than only the
///    FIRST break sequence that [`super::chain_verify::verify_chain`] records. A pruned /
///    partially-restored chain can have several holes; operators want
///    the whole inventory, not just the first.
/// 2. A `since` window scoped by RFC3339 `timestamp` (the column an
///    auditor actually has), while still verifying the cross-row hash
///    links ACROSS the window boundary so the first in-window row is
///    never falsely flagged as a break merely because its `prev_hash`
///    points at an out-of-window predecessor.
///
/// `chain_intact` mirrors [`super::chain_verify::ChainVerificationReport::chain_holds`]
/// (no `prev_hash`/sequence break inside the window). An empty chain
/// (`total_events == 0`) is trivially intact with no gaps.
/// v0.8.1 #1850 (CWE-354) — verdict of the off-table tail-truncation
/// check that [`super::audit_trail::verify_audit_trail`] runs against the #697 append-only
/// forensic JSONL watermark.
///
/// The in-table cross-row hash chain is tamper-EVIDENT against in-place
/// edits and middle-of-chain deletion, but tail truncation leaves a
/// contiguous surviving chain with no gap, so `chain_intact` alone reads
/// `true`. This enum carries the independent anchor verdict:
///
/// - [`Unknown`](TruncationCheck::Unknown) — no off-table anchor was
///   available (no live forensic sink, no watermark yet, legacy / fresh
///   DB, or the anchoring file rotated away). The check makes NO claim —
///   it never reports intact-because-of-anchor and never raises a false
///   alarm.
/// - [`NotDetected`](TruncationCheck::NotDetected) — an anchor was read
///   and the in-DB head is `>=` the anchored head: no truncation evidence.
/// - [`Detected`](TruncationCheck::Detected) — the in-DB head is strictly
///   BELOW the anchored head: trailing signed-events rows were removed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TruncationCheck {
    /// No off-table anchor available — verdict withheld (see enum docs).
    Unknown,
    /// Anchor read; in-DB head `>=` anchored head — no truncation evidence.
    NotDetected,
    /// Anchor read; in-DB head `<` anchored head — tail truncation.
    Detected {
        /// Highest head recorded in the off-table forensic watermark.
        anchored_head: i64,
        /// Highest `sequence` surviving in the `signed_events` table.
        db_head: i64,
    },
}

/// v0.9.0 G5b (#1822) — verdict of the INDEPENDENT dual-chain audit-head
/// WITNESS check (K1 pin + tail-truncation of EITHER chain), computed by
/// [`compute_witness_verdict`] from the latest
/// [`crate::models::ConditionType::AuditHeadWitness`] checkpoint.
///
/// - [`Unknown`](WitnessCheck::Unknown) — no witness anchor available (or one
///   present but unpinnable/unverifiable) in the DEFAULT withhold posture:
///   never a false alarm, never clean-because-of-anchor.
/// - [`NotDetected`](WitnessCheck::NotDetected) — a pinned, signature-valid
///   witness anchors heads `>=` the surviving heads on BOTH chains.
/// - [`Detected`](WitnessCheck::Detected) — a pinned witness head is strictly
///   ABOVE the surviving head of `chain` (`signed_events` or
///   `memory_revisions`): tail truncation of that chain.
/// - [`Forged`](WitnessCheck::Forged) — K1 pin FAILED: the witness
///   `resolver_pubkey` does not match the out-of-band enrolled witness pubkey
///   (e.g. a head re-signed under the daemon key). A hard-dirty verdict.
/// - [`Missing`](WitnessCheck::Missing) — require-mode
///   (`AI_MEMORY_REQUIRE_WITNESS`) is on but no pinnable/verifiable witness is
///   available: fail-closed (dirty).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WitnessCheck {
    /// No usable witness anchor — verdict withheld (default posture).
    Unknown,
    /// Pinned + valid witness; surviving heads `>=` witnessed heads.
    NotDetected,
    /// Pinned witness head above the surviving head of `chain`.
    Detected {
        /// Which chain truncated: `"signed_events"` or `"memory_revisions"`.
        chain: String,
        /// Head anchored by the witness checkpoint.
        witness_head: i64,
        /// Surviving in-DB head of that chain.
        db_head: i64,
    },
    /// K1 pin failed — witness `resolver_pubkey` != enrolled witness pubkey.
    Forged {
        /// Human-readable reason (for the CLI/JSON surface).
        detail: String,
    },
    /// Require-mode is on but no pinnable/verifiable witness is available.
    Missing,
}

/// v0.9.0 G5b (#1822) — verdict of the cause-binding coverage scan
/// (`signed_events.cause_hash IS NULL`), computed by
/// [`compute_cause_binding_verdict`].
///
/// - [`NotDetected`](CauseBinding::NotDetected) — every walked row binds a
///   `cause_hash`.
/// - [`Unknown`](CauseBinding::Unknown) — some rows are unbound but
///   cause-binding is NOT required: withhold (default). Legacy/mixed chains
///   legitimately carry unbound rows, so this never dirties by default.
/// - [`Detected`](CauseBinding::Detected) — require-mode
///   (`AI_MEMORY_REQUIRE_CAUSE_BINDING`) is on and `rows_without_cause` rows
///   are unbound: fail-closed (dirty).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CauseBinding {
    /// Some rows unbound but not required — verdict withheld (default).
    Unknown,
    /// Every walked row binds a cause.
    NotDetected,
    /// Require-mode on + unbound rows present (fail-closed).
    Detected {
        /// Count of `signed_events` rows with `cause_hash IS NULL`.
        rows_without_cause: i64,
    },
}

/// v1.0.0 #1946 (A1 · §5.1) — verdict of the OFF-TABLE rollback-evidence
/// check: the surviving `signed_events` head vs the witness-signed off-table
/// head-anchor high-water, computed by [`compute_rollback_verdict`].
///
/// - [`Unknown`](RollbackCheck::Unknown) — no pinnable off-table anchor (no
///   witness key enrolled, no anchor log, or an unpinnable one): verdict
///   withheld (default posture — never a false all-clear).
/// - [`NotDetected`](RollbackCheck::NotDetected) — the anchor was pinned and
///   the DB head is `>=` the anchored high-water: no rollback evidence.
/// - [`Evidence`](RollbackCheck::Evidence) — the DB head is strictly BELOW the
///   anchored high-water and NO operator sanction explains it: the DB file was
///   rolled back (or a whole-host snapshot restore that was not attested).
/// - [`Sanctioned`](RollbackCheck::Sanctioned) — the DB head is below the
///   anchor but a valid OPERATOR-signed restore sanction attests it (a
///   legitimate DR restore): cleared, NOT dirty.
/// - [`Missing`](RollbackCheck::Missing) — require-mode
///   ([`crate::governance::audit::REQUIRE_ROLLBACK_CHECK_ENV`]) is on but no
///   pinnable anchor is available: fail-closed (dirty).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RollbackCheck {
    /// No pinnable off-table anchor — verdict withheld (default posture).
    Unknown,
    /// Anchor pinned; DB head `>=` anchored high-water — no rollback evidence.
    NotDetected,
    /// v1.0.0 #2370 — no anchor history for THIS database: either a fresh
    /// (empty-chain, genesis-less) database against an anchor log with no
    /// pinned lines at all, or a v3 log whose pinned lines ALL carry a
    /// DIFFERENT `db_id` (sibling databases sharing one witness mount).
    /// Clean; NEVER refuses the open, even under require-mode — the fix for
    /// the second-healthy-DB boot-DoS. A head-0 opener against a log WITH
    /// pinned id-less/own lines stays on the `Evidence` path (a rollback
    /// that wipes `signed_events` to empty must never become undetectable).
    NotApplicable,
    /// DB head below the anchor with no operator sanction — rollback evidence.
    Evidence {
        /// Highest witness-signed head anchored off-table.
        anchored_head: i64,
        /// Surviving `signed_events` head in the DB.
        db_head: i64,
    },
    /// DB head below the anchor but OPERATOR-sanctioned (attested DR restore).
    Sanctioned {
        /// Off-table anchor high-water the sanction attests a restore FROM.
        anchored_head: i64,
        /// Surviving DB head inside the operator-attested restore window.
        db_head: i64,
    },
    /// Require-mode on but no pinnable off-table anchor (fail-closed).
    Missing,
}

/// v1.0.0 #1946 — compute the [`RollbackCheck`] verdict from the surviving
/// `db_head`, the pinned off-table `anchored_head` (`None` = absent /
/// unpinnable), whether an operator sanction clears a below-anchor head, and
/// the require-mode flag. Pure (no I/O) so the refuse-vs-continue policy is
/// unit-testable; the I/O wrapper is
/// [`crate::governance::audit::compute_rollback_verdict_for_report`]. SHARED by
/// both backends' `verify_audit_trail` (K3 parity) and the open-time check.
#[must_use]
pub fn compute_rollback_verdict(
    db_head: i64,
    anchored_head: Option<i64>,
    sanctioned: bool,
    require: bool,
) -> RollbackCheck {
    match anchored_head {
        None => {
            if require {
                RollbackCheck::Missing
            } else {
                RollbackCheck::Unknown
            }
        }
        Some(anchored) => {
            if db_head >= anchored {
                RollbackCheck::NotDetected
            } else if sanctioned {
                RollbackCheck::Sanctioned {
                    anchored_head: anchored,
                    db_head,
                }
            } else {
                RollbackCheck::Evidence {
                    anchored_head: anchored,
                    db_head,
                }
            }
        }
    }
}

/// Operator-facing chain-name label for the primary audit chain, used in the
/// `chain` field of the [`HeadHashCheck`] / [`WitnessCheck`] verdicts (one
/// named SSOT, per the "no hardcoded literals" enforcement directive).
pub const CHAIN_SIGNED_EVENTS: &str = "signed_events";
/// Operator-facing chain-name label for the dual-chain revision spine.
pub const CHAIN_MEMORY_REVISIONS: &str = "memory_revisions";

/// v1.0.0 #1873 (CWE-354) — verdict of the audit-head HASH-anchor check: does
/// the surviving head row's recomputed canonical hash equal the hash the
/// off-table anchor (#1850 forensic watermark) / the dual-chain WITNESS (#1822)
/// recorded at the SAME sequence?
///
/// The pre-#1873 `TruncationCheck` / `WitnessCheck` verdicts compare the head
/// SEQUENCE only (`db_head < anchored_head`), so on an UNSIGNED daemon (no
/// enrolled key → `verify_chain` verifier `None`) an attacker with DB write
/// access can rewrite the whole suffix with recomputed `prev_hash` at the SAME
/// length and both seq-only checks read clean. Both anchors already RECORD the
/// head canonical hash (`head_canonical_hash` in the watermark payload;
/// `signed_head_hash` / `revisions_head_hash` in the witness resolution) — this
/// verdict finally COMPARES it.
///
/// `Unknown` withholds (default posture) when there is no anchor OR the head
/// row is absent — never a false alarm. `NotDetected` = the recomputed head
/// hash equals the anchored hash. `Mismatch` = a same-length suffix rewrite of
/// the head row was detected (dirty, like [`TruncationCheck::Detected`]).
///
/// # Known bounds (honest scoping — do NOT overclaim)
/// * `canonical_chain_bytes` deliberately EXCLUDES `prev_hash` (hash-agility),
///   so a single head-row hash does NOT transitively bind interior rows: an
///   interior / mid-suffix rewrite BELOW the anchored head that leaves the head
///   row's own columns intact, and a rewrite of the up-to-`WATERMARK_INTERVAL`-1
///   un-anchored rows ABOVE the last watermark, are NOT caught here. The
///   off-host `AI_MEMORY_LOG_SINK=syslog` tier (or a future rolling/accumulator
///   hash) is the residual-closing control for those.
/// * `#1930` encoding-skew transient: `canonical_chain_bytes` is NOT
///   byte-identical to the pre-#1930 encoding, so an anchor emitted by a
///   pre-#1930 binary and re-verified by a post-#1930 binary can `Mismatch` on
///   a CLEAN head row — a NARROW, one-time window that closes as soon as the
///   next watermark fires (≤`WATERMARK_INTERVAL` appends, or graceful shutdown)
///   under the new encoding. Any deployment that has emitted one watermark
///   since the #1930 upgrade is unaffected.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HeadHashCheck {
    /// No anchor available, or the head row is absent — verdict withheld
    /// (the safe default; never a false alarm).
    Unknown,
    /// The recomputed head-row canonical hash equals the anchored hash.
    NotDetected,
    /// A same-length suffix rewrite of the head row was detected: the anchored
    /// head hash and the recomputed head-row hash differ at EQUAL sequence.
    Mismatch {
        /// Which chain the mismatch was found on
        /// (`signed_events` | `memory_revisions`).
        chain: String,
        /// The anchor source + truncated hashes for the operator report.
        detail: String,
    },
}

/// v1.0.0 #1873 — compute the [`HeadHashCheck`] verdict for ONE anchor+chain.
/// Pure (no I/O) so the recompute-and-compare policy is unit-testable in
/// isolation (the `compute_rollback_verdict` precedent); the I/O wrapper reads
/// the anchors + recomputes the head-row hash and folds the per-anchor verdicts
/// (first `Mismatch` wins) inside `verify_audit_trail` on BOTH backends (K3
/// parity). `anchored_hash` = the off-table / witness head hash (`None` = no
/// anchor → withhold); `recomputed_hash` = `SHA-256(canonical_chain_bytes(head
/// row))` in lowercase hex (`None` = head row absent → withhold). Comparison is
/// case-insensitive so a hex-case difference is never a false `Mismatch`.
#[must_use]
pub fn compute_head_hash_verdict(
    anchored_hash: Option<&str>,
    recomputed_hash: Option<&str>,
    chain: &str,
) -> HeadHashCheck {
    match (anchored_hash, recomputed_hash) {
        // Structural non-comparability → withhold (never a false alarm).
        (None, _) | (_, None) => HeadHashCheck::Unknown,
        (Some(anchored), Some(recomputed)) if anchored.eq_ignore_ascii_case(recomputed) => {
            HeadHashCheck::NotDetected
        }
        (Some(anchored), Some(recomputed)) => {
            let head = |h: &str| h.chars().take(12).collect::<String>();
            HeadHashCheck::Mismatch {
                chain: chain.to_string(),
                detail: format!(
                    "{chain} head-row canonical hash mismatch at equal sequence \
                     (same-length suffix rewrite): anchored {}… != recomputed {}…",
                    head(anchored),
                    head(recomputed)
                ),
            }
        }
    }
}

/// S3-P0-1 (#10830) — version-aware [`HeadHashCheck`] verdict supporting both
/// transitive v2 anchors (`canonical_chain_bytes_v2` /
/// `canonical_revision_chain_bytes_v2`) and pre-upgrade legacy v1 anchors.
///
/// Because v2 and v1 are domain-separated SHA-256 preimages, a v2 anchor can
/// never collide with a v1 recompute: tampering any interior row below a
/// v2-anchored row changes the row's `prev_hash`, causing BOTH `recomputed_v2`
/// and `recomputed_v1` to mismatch the v2 anchor (`Mismatch`). Meanwhile a
/// pre-upgrade v1 anchor over an untampered row still matches `recomputed_v1`.
#[must_use]
pub fn compute_head_hash_verdict_v2(
    anchored_hash: Option<&str>,
    recomputed_v2: Option<&str>,
    recomputed_v1: Option<&str>,
    chain: &str,
) -> HeadHashCheck {
    let Some(anchored) = anchored_hash else {
        return HeadHashCheck::Unknown;
    };
    let (Some(v2), Some(v1)) = (recomputed_v2, recomputed_v1) else {
        return HeadHashCheck::Unknown;
    };
    if anchored.eq_ignore_ascii_case(v2) || anchored.eq_ignore_ascii_case(v1) {
        HeadHashCheck::NotDetected
    } else {
        compute_head_hash_verdict(Some(anchored), Some(v2), chain)
    }
}

/// v1.0.0 #1873 — fold the per-anchor [`HeadHashCheck`] verdicts (the #1850
/// forensic watermark + the #1822 dual-chain witness, each for the chains it
/// anchors) into the single `AuditTrailReport.head_hash` verdict. Precedence:
/// ANY `Mismatch` wins (a same-length rewrite on ANY anchored chain is dirty —
/// the FIRST such, so the forensic lane is passed first); else if ANY lane
/// verified a `NotDetected` (a real match happened) the verdict is
/// `NotDetected`; else `Unknown` (no anchor was comparable → withhold). Pure so
/// both backends' `verify_audit_trail` fold identically (K3 parity).
#[must_use]
pub fn fold_head_hash_verdicts(verdicts: Vec<HeadHashCheck>) -> HeadHashCheck {
    if let Some(mismatch) = verdicts
        .iter()
        .find(|v| matches!(v, HeadHashCheck::Mismatch { .. }))
    {
        return mismatch.clone();
    }
    if verdicts
        .iter()
        .any(|v| matches!(v, HeadHashCheck::NotDetected))
    {
        return HeadHashCheck::NotDetected;
    }
    HeadHashCheck::Unknown
}

/// v1.0.0 L7 (PR-4, forensic-audit-trail wave) — apply the exoneration
/// asymmetry to ONE forensic-watermark [`HeadHashCheck`] verdict.
///
/// A `Mismatch` (CONVICTION) always stands: a stripped daemon signature must
/// never SUPPRESS a same-length-rewrite conviction. A `NotDetected`
/// (EXONERATION) is DOWNGRADED to `Unknown` (withheld) unless `exonerate_ok`, so
/// an UNAUTHENTICATED anchor can never mint a clean head-hash bill of health.
/// `Unknown` passes through. `exonerate_ok` is
/// [`crate::governance::audit::audit_watermark_exoneration_authenticated`],
/// which is `true` when no out-of-band audit pin is enrolled (legacy
/// trust-the-anchor) OR the forensic watermark authenticates against the pin.
/// Pure so BOTH backends' `verify_audit_trail` gate the forensic-watermark
/// sub-lane identically (K3 parity). The witness dual-head sub-lane is NOT
/// routed through here — it is already consumed only via its own K1 pin +
/// signature gate (`verified_witness_dual_head`).
#[must_use]
pub fn exoneration_gated_head_hash(verdict: HeadHashCheck, exonerate_ok: bool) -> HeadHashCheck {
    match verdict {
        HeadHashCheck::NotDetected if !exonerate_ok => HeadHashCheck::Unknown,
        other => other,
    }
}

/// v0.9.0 G9 (#1826) — verdict of the three-key Recorder/Judge/Stopper
/// signing-layer SEPARATION check, computed by
/// [`compute_role_separation_verdict`]. Additive/opt-in: with no role keys
/// enrolled the verdict is [`Unknown`](RoleSeparationCheck::Unknown) and the
/// report stays byte-identical to the legacy single-key posture.
///
/// - [`Unknown`](RoleSeparationCheck::Unknown) — no role keys enrolled (or no
///   pinnable anchor) in the DEFAULT withhold posture: never a false alarm.
/// - [`NotDetected`](RoleSeparationCheck::NotDetected) — every enrolled role's
///   rows/checkpoints pinned + signature-valid; no forgery/demotion.
/// - [`Forged`](RoleSeparationCheck::Forged) — a K1 pin FAILED (a judge/stopper
///   checkpoint `resolver_pubkey` != the enrolled role pubkey), a
///   `recorder_signed` row failed recorder verification, OR a `daemon_signed`
///   governance row was DEMOTED post recorder-enrollment (C2). Hard-dirty.
/// - [`Misconfigured`](RoleSeparationCheck::Misconfigured) — the enrolled
///   recorder/judge/stopper pubkeys are NOT pairwise-distinct (C3). Dirty.
/// - [`Missing`](RoleSeparationCheck::Missing) — require-mode
///   (`AI_MEMORY_REQUIRE_ROLE_SEPARATION`) on but no usable role separation is
///   available: fail-closed (dirty).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RoleSeparationCheck {
    /// No role keys enrolled — verdict withheld (default posture).
    Unknown,
    /// All enrolled roles pinned + valid; no forgery/demotion.
    NotDetected,
    /// K1 pin failed, recorder-row forgery, or daemon-demotion detected.
    Forged {
        /// Human-readable reason (for the CLI/JSON surface).
        detail: String,
    },
    /// Enrolled role pubkeys are not pairwise-distinct (C3).
    Misconfigured {
        /// Human-readable reason (for the CLI/JSON surface).
        detail: String,
    },
    /// Require-mode on but no usable role separation available (fail-closed).
    Missing,
}

/// v0.9.0 G9 (#1826) — compute the [`RoleSeparationCheck`] verdict. Clone of
/// [`compute_witness_verdict`]'s K1-pin-FIRST discipline, applied to the newest
/// JUDGE [`crate::models::ConditionType::GovernanceVerdict`] and STOPPER
/// [`crate::models::ConditionType::GovernanceEnforcement`] checkpoints, plus
/// the per-row recorder verdict (`recorder_row_failures`) and the C3 pairwise-
/// distinctness assertion. Shared by BOTH backends so the verdict is IDENTICAL.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_role_separation_verdict(
    latest_verdict: Option<&crate::models::Checkpoint>,
    latest_enforcement: Option<&crate::models::Checkpoint>,
    enrolled_recorder: Option<&ed25519_dalek::VerifyingKey>,
    enrolled_judge: Option<&ed25519_dalek::VerifyingKey>,
    enrolled_stopper: Option<&ed25519_dalek::VerifyingKey>,
    recorder_row_failures: usize,
    require: bool,
) -> RoleSeparationCheck {
    let any_enrolled =
        enrolled_recorder.is_some() || enrolled_judge.is_some() || enrolled_stopper.is_some();
    if !any_enrolled {
        return if require {
            RoleSeparationCheck::Missing
        } else {
            RoleSeparationCheck::Unknown
        };
    }
    // C3 PAIRWISE-DISTINCT — recorder/judge/stopper must be pairwise distinct
    // (a recorder==witness alias is fine; that is a different key set). Two
    // roles sharing a key collapses the separation, so reject as Misconfigured.
    let pairs = [
        (enrolled_recorder, enrolled_judge, "recorder == judge"),
        (enrolled_recorder, enrolled_stopper, "recorder == stopper"),
        (enrolled_judge, enrolled_stopper, "judge == stopper"),
    ];
    for (a, b, label) in pairs {
        if let (Some(a), Some(b)) = (a, b) {
            if a.to_bytes() == b.to_bytes() {
                return RoleSeparationCheck::Misconfigured {
                    detail: format!("enrolled role pubkeys are not pairwise-distinct ({label})"),
                };
            }
        }
    }
    // Recorder-row forgery / daemon-demotion (from the per-row verify walk).
    if enrolled_recorder.is_some() && recorder_row_failures > 0 {
        return RoleSeparationCheck::Forged {
            detail: format!(
                "{recorder_row_failures} governance row(s) failed recorder verification \
                 or were demoted from daemon_signed after recorder enrollment"
            ),
        };
    }
    // JUDGE verdict anchor — K1 pin FIRST, then signature self-consistency.
    if let Some(judge_pk) = enrolled_judge {
        match latest_verdict {
            Some(cp) => {
                if let Some(f) = pin_and_verify_role_checkpoint(cp, judge_pk, "judge verdict") {
                    return f;
                }
            }
            None if require => return RoleSeparationCheck::Missing,
            None => {}
        }
    }
    // STOPPER enforcement anchor — K1 pin FIRST. Absence is NORMAL (enforcement
    // anchors are emitted only on a deny), so a missing one is never Missing.
    if let Some(stopper_pk) = enrolled_stopper {
        if let Some(cp) = latest_enforcement {
            if let Some(f) = pin_and_verify_role_checkpoint(cp, stopper_pk, "stopper enforcement") {
                return f;
            }
        }
    }
    RoleSeparationCheck::NotDetected
}

/// K1 pin + signature check for one role checkpoint. Returns `Some(Forged)` on
/// a pin mismatch or an invalid signature, else `None` (pinned + valid).
fn pin_and_verify_role_checkpoint(
    cp: &crate::models::Checkpoint,
    expected: &ed25519_dalek::VerifyingKey,
    role: &str,
) -> Option<RoleSeparationCheck> {
    if cp.resolver_pubkey.as_slice() != expected.to_bytes().as_slice() {
        return Some(RoleSeparationCheck::Forged {
            detail: format!(
                "{role} resolver_pubkey does not match the enrolled out-of-band pubkey (K1 pin)"
            ),
        });
    }
    if !crate::identity::checkpoint_attest::verify(cp) {
        return Some(RoleSeparationCheck::Forged {
            detail: format!("{role} checkpoint signature failed verification"),
        });
    }
    None
}

/// Chain-name tag for a `signed_events` witness [`WitnessCheck::Detected`].
pub const WITNESS_CHAIN_SIGNED_EVENTS: &str = "signed_events";
/// Chain-name tag for a `memory_revisions` witness [`WitnessCheck::Detected`].
pub const WITNESS_CHAIN_MEMORY_REVISIONS: &str = "memory_revisions";

/// K1 (#1822) — witness-pinned tail-truncation verdict over BOTH chains.
///
/// The out-of-band enrolled witness pubkey is asserted against the latest
/// witness checkpoint's `resolver_pubkey` BEFORE trusting its signature — a
/// sig-valid-but-wrong-key anchor (e.g. a head re-signed under the daemon
/// key) is [`WitnessCheck::Forged`], NOT a verbatim-reused pass. Only once
/// pinned + signature-valid are the anchored heads compared against the
/// surviving heads.
#[must_use]
pub fn compute_witness_verdict(
    latest_witness: Option<&crate::models::Checkpoint>,
    enrolled_pubkey: Option<&ed25519_dalek::VerifyingKey>,
    db_signed_head: i64,
    db_revisions_head: i64,
    require_witness: bool,
) -> WitnessCheck {
    let withhold = || {
        if require_witness {
            WitnessCheck::Missing
        } else {
            WitnessCheck::Unknown
        }
    };
    let Some(cp) = latest_witness else {
        return withhold();
    };
    // K1 pin FIRST — assert the resolver pubkey equals the out-of-band
    // enrolled witness pubkey BEFORE trusting the checkpoint signature.
    if let Some(expected) = enrolled_pubkey {
        if cp.resolver_pubkey.as_slice() != expected.to_bytes().as_slice() {
            return WitnessCheck::Forged {
                detail: "witness resolver_pubkey does not match the enrolled out-of-band \
                         witness pubkey (K1 pin) — anchor rejected"
                    .to_string(),
            };
        }
    }
    // Signature self-consistency over the canonical resolution.
    if !crate::identity::checkpoint_attest::verify(cp) {
        // #1890 — if a pin MATCHED above (enrolled_pubkey present and equal)
        // but the signature is invalid, an attacker forged a newer anchor
        // under the *public* enrolled pubkey to shadow the real witness. Fail
        // CLOSED (Forged), mirroring `pin_and_verify_role_checkpoint`. Only
        // withhold when NO out-of-band pin was available to anchor the pubkey.
        if enrolled_pubkey.is_some() {
            return WitnessCheck::Forged {
                detail: "witness checkpoint signature failed verification".to_string(),
            };
        }
        return withhold();
    }
    // No out-of-band pin available → cannot cryptographically anchor the
    // pubkey; require-mode fails closed, default withholds.
    if enrolled_pubkey.is_none() {
        return withhold();
    }
    let Some(dual) = crate::governance::audit::parse_witness_dual_head(cp) else {
        return withhold();
    };
    if dual.signed_head_sequence > db_signed_head {
        return WitnessCheck::Detected {
            chain: WITNESS_CHAIN_SIGNED_EVENTS.to_string(),
            witness_head: dual.signed_head_sequence,
            db_head: db_signed_head,
        };
    }
    if dual.revisions_head_sequence > db_revisions_head {
        return WitnessCheck::Detected {
            chain: WITNESS_CHAIN_MEMORY_REVISIONS.to_string(),
            witness_head: dual.revisions_head_sequence,
            db_head: db_revisions_head,
        };
    }
    WitnessCheck::NotDetected
}

/// v1.0.0 #1873 F3 (#2203) — the witness dual head, extracted ONLY when the
/// latest witness checkpoint passes the SAME K1 pin + signature gate
/// [`compute_witness_verdict`] enforces, so the head-hash lane can never trust a
/// FORGED in-DB checkpoint to mint a false `Mismatch` (or an unearned
/// `NotDetected`). Returns `None` — the head-hash lane then withholds
/// (`Unknown`) — when there is no anchor, no out-of-band pin to anchor the
/// pubkey, the K1 pin fails, or the signature is invalid. Mirrors the pin-FIRST
/// discipline of [`compute_witness_verdict`]; shared by both backends (K3 parity).
#[must_use]
pub fn verified_witness_dual_head(
    latest_witness: Option<&crate::models::Checkpoint>,
    enrolled_pubkey: Option<&ed25519_dalek::VerifyingKey>,
) -> Option<crate::governance::audit::WitnessDualHead> {
    let cp = latest_witness?;
    // No out-of-band pin → cannot cryptographically anchor the pubkey → withhold
    // (mirrors `compute_witness_verdict`'s `enrolled_pubkey.is_none()` withhold).
    let expected = enrolled_pubkey?;
    // K1 pin FIRST, then signature self-consistency over the canonical resolution.
    if cp.resolver_pubkey.as_slice() != expected.to_bytes().as_slice() {
        return None;
    }
    if !crate::identity::checkpoint_attest::verify(cp) {
        return None;
    }
    crate::governance::audit::parse_witness_dual_head(cp)
}

/// Cause-binding verdict (#1822 K2). `rows_without_cause == 0` →
/// [`CauseBinding::NotDetected`]; otherwise [`CauseBinding::Detected`] under
/// require-mode (fail-closed) or [`CauseBinding::Unknown`] (withhold) by
/// default. Shared by both backends so the verdict is IDENTICAL (K3).
#[must_use]
pub fn compute_cause_binding_verdict(rows_without_cause: i64, require: bool) -> CauseBinding {
    if rows_without_cause <= 0 {
        CauseBinding::NotDetected
    } else if require {
        CauseBinding::Detected { rows_without_cause }
    } else {
        CauseBinding::Unknown
    }
}

/// v0.9.0 G13 (#1828) — compute the sqlite-side [`crate::identity::lineage::LineageCheck`]
/// verdict for [`verify_audit_trail`].
///
/// Enumerates every agent with `agent_lineage` rows and walks each
/// chain through `crate::storage::verify_agent_lineage` (which enforces
/// the C1 witness anchor + C3 truncation reconciliation + head-key
/// cross-check). Additive posture: a legacy / partial-schema DB whose
/// `agent_lineage` table is absent (or unreadable) has definitionally
/// no lineage → the agent LIST read degrades to empty → `Unknown`
/// withhold (require-mode still fail-closes to `Missing`). A PER-AGENT
/// verify failure — including an infra read error once we know the
/// agent HAS lineage — is fail-closed `Forged`.
pub(super) fn compute_identity_lineage_verdict(
    conn: &Connection,
    require: bool,
) -> crate::identity::lineage::LineageCheck {
    let agents: Vec<String> = conn
        .prepare("SELECT DISTINCT agent_id FROM agent_lineage ORDER BY agent_id")
        .and_then(|mut stmt| {
            stmt.query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap_or_default();
    let outcomes: Vec<crate::identity::lineage::LineageWalkOutcome> = agents
        .into_iter()
        .map(|agent| {
            use crate::identity::lineage::{CustodyClass, LineageWalkOutcome};
            match super::lineage_sql::verify_agent_lineage(conn, &agent) {
                Ok(Ok(verified)) => LineageWalkOutcome {
                    agent_id: agent,
                    failure: None,
                    // v1.0.0 #1949 — surface the revocation window + head
                    // custody class the walk resolved.
                    revoked_from_seq: verified.revoked_from_seq,
                    head_custody_class: verified.head_custody_class,
                },
                Ok(Err(walk_err)) => LineageWalkOutcome {
                    agent_id: agent,
                    failure: Some(walk_err.to_string()),
                    revoked_from_seq: None,
                    head_custody_class: CustodyClass::default(),
                },
                // Infra read failure on an agent KNOWN to have lineage
                // rows — fail-closed (never silently withhold).
                Err(read_err) => LineageWalkOutcome {
                    agent_id: agent,
                    failure: Some(format!("lineage read failed: {read_err:#}")),
                    revoked_from_seq: None,
                    head_custody_class: CustodyClass::default(),
                },
            }
        })
        .collect();
    crate::identity::lineage::compute_lineage_check(&outcomes, require)
}

/// v0.9.0 G9 (#1826) — read the NEWEST role-separation checkpoint
/// (`GovernanceVerdict` or `GovernanceEnforcement`) in `namespace`, newest by
/// `resolved_at` then `created_at`. `None` when none has been emitted. Clone of
/// [`read_latest_witness_checkpoint`].
///
/// # Errors
/// Propagates the `rusqlite` query error.
pub(super) fn read_latest_role_checkpoint(
    conn: &Connection,
    namespace: &str,
    condition_type: crate::models::ConditionType,
) -> Result<Option<crate::models::Checkpoint>> {
    use rusqlite::OptionalExtension;
    let sql = format!(
        "{} WHERE namespace = ?1 AND condition_type = ?2 \
         ORDER BY resolved_at DESC, created_at DESC LIMIT 1",
        crate::models::checkpoint::CHECKPOINT_SELECT_SQL
    );
    conn.query_row(
        &sql,
        params![namespace, condition_type.as_str()],
        super::checkpoint_sql::row_to_checkpoint,
    )
    .optional()
    .context("read latest role-separation checkpoint")
}

/// v0.9.0 G5b (#1822) — read the NEWEST
/// [`crate::models::ConditionType::AuditHeadWitness`] checkpoint (the current
/// dual-chain head anchor), or `None` when none has been emitted. Scoped to
/// the reserved witness namespace, newest by `resolved_at` then `created_at`.
///
/// # Errors
/// Propagates the `rusqlite` query error.
pub(super) fn read_latest_witness_checkpoint(
    conn: &Connection,
) -> Result<Option<crate::models::Checkpoint>> {
    use rusqlite::OptionalExtension;
    let sql = format!(
        "{} WHERE namespace = ?1 AND condition_type = ?2 \
         ORDER BY resolved_at DESC, created_at DESC LIMIT 1",
        crate::models::checkpoint::CHECKPOINT_SELECT_SQL
    );
    conn.query_row(
        &sql,
        params![
            crate::governance::audit::WITNESS_CHECKPOINT_NAMESPACE,
            crate::models::ConditionType::AuditHeadWitness.as_str(),
        ],
        super::checkpoint_sql::row_to_checkpoint,
    )
    .optional()
    .context("read latest audit-head witness checkpoint")
}
