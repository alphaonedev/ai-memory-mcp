//! Signature verdict, `AuditTrailReport`, and end-to-end SQLite audit-trail verifier.

use anyhow::{Context, Result};
use rusqlite::{Connection, params};

use super::canonical::{CHAIN_HEAD_SQL, genesis_db_id, recompute_signed_row_hashes_at};
use super::chain_verify::verify_chain;
use super::verdicts::{
    CHAIN_MEMORY_REVISIONS, CHAIN_SIGNED_EVENTS, CauseBinding, HeadHashCheck, RoleSeparationCheck,
    RollbackCheck, TruncationCheck, WitnessCheck, compute_cause_binding_verdict,
    compute_head_hash_verdict_v2, compute_identity_lineage_verdict,
    compute_role_separation_verdict, compute_witness_verdict, exoneration_gated_head_hash,
    fold_head_hash_verdicts, read_latest_role_checkpoint, read_latest_witness_checkpoint,
    verified_witness_dual_head,
};

/// v1.0.0 L4 (PR-3) — verdict of the per-row audit-SIGNATURE coverage check,
/// driven by `unverified = rows_checked - rows_positively_verified` and whether
/// an out-of-band [`crate::governance::audit::AUDIT_PUBKEY_ENV`] pin is enrolled.
///
/// - [`Unenforced`](SignatureCheck::Unenforced) — NO audit pin enrolled: the
///   coverage is INFORMATIONAL only and NEVER dirties [`AuditTrailReport::is_clean`]
///   (byte-identical legacy — rotated / restored / federated nodes that cannot
///   verify every historical row do not regress). This is the default.
/// - [`Verified`](SignatureCheck::Verified) — an audit pin IS enrolled and EVERY
///   walked row positively verified.
/// - [`Unverified`](SignatureCheck::Unverified) — an audit pin IS enrolled and
///   `unverified` of `checked` rows did NOT positively verify (a stripped,
///   DOWNGRADED, forged, or skip-class row). A hard-dirty verdict.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignatureCheck {
    /// No audit pin enrolled — informational only, never dirties `is_clean`.
    Unenforced {
        /// Rows the chain walk visited inside the window.
        checked: u64,
        /// Rows that did NOT positively verify (informational without a pin).
        unverified: u64,
    },
    /// Audit pin enrolled and every walked row positively verified.
    Verified {
        /// Rows the chain walk visited inside the window.
        checked: u64,
    },
    /// Audit pin enrolled and `unverified` rows did not positively verify.
    Unverified {
        /// Rows the chain walk visited inside the window.
        checked: u64,
        /// Rows that did NOT positively verify (skip-class / stripped / forged).
        unverified: u64,
    },
}

/// v1.0.0 L4 (PR-3) — fold the per-row signature coverage into a
/// [`SignatureCheck`]. Pure (no I/O) so the fold policy is unit-testable and
/// SHARED by both backends' `verify_audit_trail` (K3 parity): sqlite and the
/// [`crate::store::postgres::PostgresStore::verify_audit_trail`] twin call THIS
/// same fn, so a verdict true on one backend can never be silently absent on the
/// other.
///
/// `checked` is every row the chain walk visited; `positively_verified` is the
/// subset that verified against an enrolled key. When NO audit pin is enrolled
/// (`pin_enrolled == false`) the verdict is `Unenforced` (informational; never
/// dirties `is_clean`); when a pin IS enrolled any unverified row yields
/// `Unverified` (dirty).
#[must_use]
pub fn compute_signature_verdict(
    checked: u64,
    positively_verified: u64,
    pin_enrolled: bool,
) -> SignatureCheck {
    let unverified = checked.saturating_sub(positively_verified);
    if !pin_enrolled {
        return SignatureCheck::Unenforced {
            checked,
            unverified,
        };
    }
    if unverified == 0 {
        SignatureCheck::Verified { checked }
    } else {
        SignatureCheck::Unverified {
            checked,
            unverified,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditTrailReport {
    /// Rows walked inside the `since` window (the whole table when
    /// `since` is `None`).
    pub total_events: usize,
    /// `true` when the cross-row hash chain held end-to-end across the
    /// window (no `prev_hash` mismatch, no sequence-contiguity break).
    pub chain_intact: bool,
    /// `Some(seq)` of the FIRST row whose chain link failed (its
    /// `prev_hash` no longer matches the recomputed canonical digest
    /// of its predecessor, OR its `sequence` is not `prior + 1`).
    /// Mirrors [`super::chain_verify::ChainVerificationReport::chain_break`].
    pub first_break_sequence: Option<i64>,
    /// Every monotonic-sequence hole inside the window as an inclusive
    /// `(from, to)` MISSING range. `[(4, 6)]` means sequences 4, 5, 6
    /// are absent (the row at 3 is followed directly by the row at 7).
    pub sequence_gaps: Vec<(i64, i64)>,
    /// Highest `sequence` present in the ENTIRE table (chain head),
    /// independent of the `since` window. `0` for an empty table.
    pub head_sequence: i64,
    /// Echoes the caller's RFC3339 `since` filter (or `None` for a
    /// full-table verification).
    pub since: Option<String>,
    /// v0.8.1 #1850 (CWE-354) — off-table tail-truncation verdict from the
    /// #697 forensic JSONL watermark. `Unknown` when no anchor is available
    /// (the safe default — never a false alarm, never intact-by-anchor);
    /// `Detected { anchored_head, db_head }` when the in-DB head dropped
    /// below the anchored head. Independent of `chain_intact`, which a tail
    /// truncation does not disturb. See [`TruncationCheck`].
    pub truncation: TruncationCheck,
    /// v0.9.0 G5b (#1822) — INDEPENDENT dual-chain audit-head WITNESS verdict
    /// (K1 pin + tail-truncation of `signed_events` OR `memory_revisions`
    /// against the out-of-band-enrolled witness anchor). `Unknown` withholds
    /// (default); `Detected`/`Forged`/`Missing` are dirty. See [`WitnessCheck`].
    pub witness: WitnessCheck,
    /// v0.9.0 G5b (#1822) — cause-binding coverage verdict
    /// (`cause_hash IS NULL` scan). `Unknown` withholds by default;
    /// `Detected` (require-mode) is dirty. See [`CauseBinding`].
    pub cause_binding: CauseBinding,
    /// v0.9.0 G9 (#1826) — per-row Ed25519 signature failures (sequences).
    /// Populated IDENTICALLY by both backends (the postgres twin builds per-row
    /// verification from scratch under C7). Informational — a daemon-signed
    /// legacy chain surfaces its failures here without dirtying `is_clean`
    /// (that preserves the byte-identical legacy verdict); the security-bearing
    /// recorder/judge/stopper forgeries land in `role_separation`.
    pub signature_failures: Vec<i64>,
    /// #10105 — agent-signed domain-object rows in the window whose chain
    /// linkage was checked but whose signature this walk did NOT verify (their
    /// per-domain verifier owns them). Never part of a positive verification.
    /// Populated IDENTICALLY by both backends.
    pub agent_signed_rows_not_verified: u64,
    /// v0.9.0 G9 (#1826) — three-key Recorder/Judge/Stopper signing-layer
    /// SEPARATION verdict (K1 pin of the judge/stopper checkpoints + per-row
    /// recorder verification + C3 distinctness + C2 daemon-demotion).
    /// `Unknown` withholds (default, legacy-identical); `Forged` /
    /// `Misconfigured` / `Missing` are dirty. See [`RoleSeparationCheck`].
    pub role_separation: RoleSeparationCheck,
    /// v0.9.0 G13 (#1828) — identity-lineage verdict: every enrolled
    /// agent's succession chain is walked genesis→head through
    /// [`crate::identity::lineage::verify_lineage`] (C1 witness anchor
    /// + C3 truncation reconciliation included). `Unknown` withholds
    /// (default — no lineage enrolled, byte-identical legacy);
    /// `Forged` / `Missing` (require-mode
    /// `AI_MEMORY_REQUIRE_IDENTITY_LINEAGE`) are dirty. Populated
    /// IDENTICALLY by both backends via
    /// [`crate::identity::lineage::compute_lineage_check`].
    pub lineage: crate::identity::lineage::LineageCheck,
    /// v1.0.0 #1946 (A1) — OFF-TABLE rollback-evidence verdict: the surviving
    /// `signed_events` head vs the witness-signed off-table head-anchor
    /// high-water. `Unknown` withholds (default — no anchor / no witness key,
    /// byte-identical legacy); `Evidence` / `Missing` (require-mode) are dirty;
    /// `Sanctioned` (operator-attested DR) and `NotDetected` are clean. SHARED
    /// off-table reader on both backends (K3 parity). See [`RollbackCheck`].
    pub rollback: RollbackCheck,
    /// v1.0.0 #1873 (CWE-354) — audit-head HASH-anchor verdict: the surviving
    /// head row's recomputed canonical hash vs the anchored/witnessed head hash
    /// at EQUAL sequence, catching a same-length suffix rewrite the seq-only
    /// `truncation`/`witness` checks miss on an unsigned daemon. `Unknown`
    /// withholds (default — no anchor / head row absent, byte-identical
    /// legacy); `Mismatch` is dirty. Populated IDENTICALLY by both backends.
    /// See [`HeadHashCheck`] for the known bounds (interior-row / sub-interval /
    /// #1930 encoding-skew).
    pub head_hash: HeadHashCheck,
    /// v1.0.0 L4 (PR-3) — per-row audit-SIGNATURE coverage verdict, driven by
    /// `unverified = rows_checked - rows_positively_verified` and whether an
    /// out-of-band `AI_MEMORY_AUDIT_PUBKEY` pin is enrolled. `Unenforced` (no
    /// pin) is INFORMATIONAL and never dirties (byte-identical legacy);
    /// `Unverified` (pin enrolled + an unverifiable/skip-class/downgraded row)
    /// is dirty. Populated IDENTICALLY by both backends via the SHARED
    /// [`compute_signature_verdict`] (K3 parity). See [`SignatureCheck`].
    pub signature_check: SignatureCheck,
    /// S3-P0-2 (#10830) — full `memory_revisions` hash-chain + signature walk
    /// verdict (SQLite + Postgres parity). Any chain break, sequence gap,
    /// invalid sequence, unknown kind, or signature failure dirties `is_clean`.
    pub revisions_chain: crate::revisions::RevisionChainReport,
}

impl AuditTrailReport {
    /// `true` when the chain held, no sequence gaps were found, zero per-row
    /// signature failures occurred, `memory_revisions` verified cleanly, AND
    /// no off-table / witness / role-separation / lineage / rollback /
    /// head-hash / audit-pin check reported a failure — the all-clear an
    /// operator (or CI exit-code 0) wants.
    ///
    /// A [`TruncationCheck::Unknown`] verdict (no anchor available) does
    /// NOT make the report dirty — the off-table check withholds judgement
    /// rather than raising a false alarm (#1850, CWE-354), so a deployment
    /// without a forensic watermark keeps the pre-#1850 clean semantics.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.chain_intact
            && self.sequence_gaps.is_empty()
            // S3-P0-2 (#10830) — fail closed on ANY per-row signature failure
            // (forged daemon/operator/agent row) regardless of audit-pin mode.
            && self.signature_failures.is_empty()
            // S3-P0-2 (#10830) — fail closed on any `memory_revisions` chain
            // break, sequence gap, or signature failure.
            && self.revisions_chain.is_clean()
            && !matches!(self.truncation, TruncationCheck::Detected { .. })
            // v0.9.0 G5b (#1822) — witness Detected/Forged/Missing are dirty;
            // Unknown withholds (never dirties an otherwise-clean report).
            && !matches!(
                self.witness,
                WitnessCheck::Detected { .. } | WitnessCheck::Forged { .. } | WitnessCheck::Missing
            )
            // Cause-binding Detected (require-mode) is dirty; Unknown withholds.
            && !matches!(self.cause_binding, CauseBinding::Detected { .. })
            // v0.9.0 G9 (#1826) — role-separation Forged/Misconfigured/Missing
            // are dirty; Unknown/NotDetected keep an otherwise-clean report
            // clean (so an unconfigured deployment is byte-identical legacy).
            && !matches!(
                self.role_separation,
                RoleSeparationCheck::Forged { .. }
                    | RoleSeparationCheck::Misconfigured { .. }
                    | RoleSeparationCheck::Missing
            )
            // v0.9.0 G13 (#1828) — identity-lineage Forged/Missing are
            // dirty; Unknown/NotDetected keep an otherwise-clean report
            // clean (no lineage enrolled = byte-identical legacy).
            && !matches!(
                self.lineage,
                crate::identity::lineage::LineageCheck::Forged { .. }
                    | crate::identity::lineage::LineageCheck::Missing
            )
            // v1.0.0 #1946 (A1) — rollback Evidence/Missing (require-mode) are
            // dirty; Sanctioned (operator-attested DR) / Unknown / NotDetected
            // keep an otherwise-clean report clean (no anchor = legacy-identical).
            && !matches!(
                self.rollback,
                RollbackCheck::Evidence { .. } | RollbackCheck::Missing
            )
            // v1.0.0 #1873 (CWE-354) — a head-hash Mismatch (same-length suffix
            // rewrite detected at equal sequence) is dirty, like
            // TruncationCheck::Detected; Unknown/NotDetected keep an otherwise-
            // clean report clean (no anchor / head row absent = legacy-identical).
            && !matches!(self.head_hash, HeadHashCheck::Mismatch { .. })
            // v1.0.0 L4 (PR-3) — a per-row signature-coverage Unverified verdict
            // is dirty ONLY when an audit pin is enrolled (that is the sole
            // variant `compute_signature_verdict` emits with a pin + an
            // unverified row). Unenforced (no pin) / Verified keep an otherwise-
            // clean report clean, so a deployment without a pin is byte-identical
            // legacy (rotated / restored / federated nodes do not regress).
            && !matches!(self.signature_check, SignatureCheck::Unverified { .. })
    }
}

/// Verify the append-only `signed_events` V-4 cross-row hash chain
/// end-to-end and surface any gaps for operator review.
///
/// # v0.8.0 §22 Policy-Engine PE-8 (#697 / EPIC #1709)
///
/// Reuses [`verify_chain`] verbatim for the cross-row hash-chain +
/// sequence-contiguity integrity — no chain crypto is reimplemented
/// here. The added value over the raw verifier is the operator-facing
/// [`AuditTrailReport`]: a full `sequence_gaps` inventory and an
/// RFC3339-`timestamp` window.
///
/// ## `since` boundary handling
///
/// `verify_chain` is sequence-scoped, not timestamp-scoped. When
/// `since` is `Some(ts)` we resolve `ts` to a sequence FLOOR — the
/// max `sequence` of any row whose `timestamp < ts` — and pass that
/// floor to `verify_chain` as `since_sequence`. `verify_chain`
/// already recomputes the predecessor row's canonical hash from the
/// row AT the floor, so the first in-window row's `prev_hash` is
/// checked against its real (out-of-window) predecessor: a `--since`
/// view never falsely reports the window edge as a break. Rows whose
/// `timestamp >= ts` are the verified window; the gap scan runs over
/// that same `sequence > floor` window.
///
/// An empty chain (or an empty window) is trivially intact with a
/// `total_events` of 0 and no gaps.
///
/// # Limitations (security review #1850, CWE-354)
///
/// The hash chain is tamper-EVIDENT against in-place edits and
/// middle-of-chain row deletion (which leave a hash break or a
/// `sequence_gap`), but it is NOT a complete integrity oracle:
///
/// - **Tail truncation — now DETECTION-flagged, not silently clean.**
///   `head_sequence` is recomputed from the surviving `MAX(sequence)`
///   with no in-table high-water mark, so deleting the trailing N rows
///   leaves a contiguous `1..=(head-N)` chain with no gap — `chain_intact`
///   alone reports `true`. The [`AuditTrailReport::truncation`] field
///   closes this by comparing the in-DB head against the most-recent head
///   anchored into the OFF-TABLE #697 append-only forensic JSONL chain
///   (the on-host watermark stamped by every signed-events append, see
///   [`crate::governance::audit::maybe_record_audit_watermark`]):
///   `db_head < anchored_head` → [`TruncationCheck::Detected`].
///
///   **What the on-host anchor IS — a detection bar-raise.** It reliably
///   catches naive / accidental / crash-induced truncation and disk
///   corruption of the table suffix, and it forces any deliberate tamper
///   to be DUAL-atomic: an attacker must now rewrite BOTH the
///   `signed_events` suffix AND the append-only forensic JSONL sibling in
///   lockstep, not just the one writable table.
///
///   **What it is NOT — unconditional cryptographic proof.** Its strength
///   is CONDITIONAL on an enrolled signing key. On a SIGNED daemon the
///   forensic rows (watermark included) carry an Ed25519 `sig`, so a
///   forged watermark is detectable. On an UNSIGNED daemon
///   (`load_daemon_signing_key` → `None`, verifier `None`) the JSONL
///   watermark is unsigned too, so a DB-file-write attacker can rewrite
///   BOTH the `signed_events` suffix AND the unsigned JSONL watermark and
///   evade detection. The residual-closing control for that hostile-host /
///   unsigned posture is shipping the forensic log OFF-HOST via the
///   `AI_MEMORY_LOG_SINK=syslog` tier (RFC 5424 over TLS, RFC 5425;
///   `ARCHITECTURE_REFERENCE.md` env rows #86 / #88-90) so the anchor lands on a collector
///   the host attacker cannot reach. A [`TruncationCheck::Unknown`]
///   verdict (no anchor available) withholds judgement — it never raises a
///   false alarm and never reports intact-because-of-anchor.
/// - **Unsigned-daemon whole-suffix rewrite is undetectable.** When the
///   daemon boots without an enrolled signing key (`load_daemon_signing_key`
///   → `None`, "continuing unsigned"), [`verify_chain`]'s signature
///   verifier is `None`, so an attacker with DB-file write access can
///   rewrite a suffix with recomputed `prev_hash` values and zero
///   `signature_failures` (and, per the tail-truncation note above, the
///   unsigned JSONL watermark alongside it). Run with an enrolled audit
///   key — and ship the forensic log off-host — for cryptographic (not
///   merely hash-chain) tamper evidence.
///
/// # Errors
///
/// Returns the underlying `rusqlite` error if any of the head /
/// floor / gap-scan queries fail, or the `verify_chain` error.
#[allow(clippy::too_many_lines)]
pub fn verify_audit_trail(
    conn: &Connection,
    since: Option<&str>,
    audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
) -> Result<AuditTrailReport> {
    // Chain head — highest sequence in the WHOLE table (independent of
    // the window). `MAX(sequence)` is NULL on an empty table → 0.
    let head_sequence: i64 = conn
        .query_row(CHAIN_HEAD_SQL, [], |row| row.get(0))
        .context("verify_audit_trail: read chain head sequence")?;

    // v0.8.1 #1850 (CWE-354) — off-table tail-truncation check. The in-DB
    // head above is recomputed from the surviving `MAX(sequence)`, so a
    // trailing-row DELETE leaves a contiguous chain and `chain_intact`
    // alone cannot see it. Read the last head anchored into the #697
    // append-only forensic JSONL chain and compare:
    //   - in-DB head  <  anchored head  → tail TRUNCATION detected.
    //   - no anchor available            → UNKNOWN (withhold judgement —
    //     never a false alarm, never intact-because-of-anchor).
    //   - in-DB head  >= anchored head   → no truncation evidence.
    // No SIEM/syslog call here (the report is the surface); the off-host
    // `AI_MEMORY_LOG_SINK=syslog` tier is the residual-closing control for
    // the hostile-host / unsigned-daemon posture (see fn-level docs).
    // v1.0.0 L7 (PR-4) — EXONERATION-authenticity gate. The exonerating verdict
    // lanes (`TruncationCheck::NotDetected`, `HeadHashCheck::NotDetected` on the
    // forensic watermark) may render clean ONLY when this holds; the CONVICTING
    // lanes ignore it and keep reading the raw unauthenticated watermark.
    // Enrollment-gated on the out-of-band `AI_MEMORY_AUDIT_PUBKEY` pin (no pin →
    // legacy trust-the-anchor). SHARED with the postgres twin (K3 parity).
    // v1.0.0 #2955 — this database's genesis-derived identity scopes the SHARED
    // on-host forensic watermark reads below (both the truncation lane and the
    // #1873 head-hash lane), so a sibling DB sharing this sink can never bleed
    // its head into THIS db's verdict. `Ok(None)` on an empty chain = the #3068
    // WITHHOLD posture (an identity-less opener cannot own an identified
    // sibling's watermark). v1.0.0 #3006/#3068 — PROPAGATE a genuine read fault
    // instead of the pre-fix silent `Err → None` degrade: `None` now WITHHOLDS
    // the truncation verdict, so swallowing a read fault to `None` would
    // silently blind the lane rather than surface the fault. The chain head read
    // above already `?`-propagates the same-table read, so this is consistent
    // (mirrors the rollback/emission lanes' propagation, and the pg twin's
    // `.map_err(…)?` on the identical genesis fetch — K3 parity).
    let watermark_db_id = genesis_db_id(conn)
        .context("verify_audit_trail: read genesis db-id for per-database watermark scoping")?;
    let exonerate_ok = crate::governance::audit::audit_watermark_exoneration_authenticated(
        audit_pubkey,
        watermark_db_id.as_deref(),
    );
    let truncation =
        match crate::governance::audit::last_audit_watermark(watermark_db_id.as_deref()) {
            Some((anchored_head, _head_canonical_hash)) => {
                if head_sequence < anchored_head {
                    // CONVICT on the raw (unauthenticated) anchor — a stripped
                    // signature must never SUPPRESS a truncation conviction.
                    TruncationCheck::Detected {
                        anchored_head,
                        db_head: head_sequence,
                    }
                } else if exonerate_ok {
                    TruncationCheck::NotDetected
                } else {
                    // L7 — a pin is enrolled but the anchor did not authenticate:
                    // WITHHOLD the clean bill of health rather than exonerate on
                    // unauthenticated evidence.
                    TruncationCheck::Unknown
                }
            }
            None => TruncationCheck::Unknown,
        };

    // Resolve the RFC3339 `since` timestamp to a sequence FLOOR: the
    // max sequence of any row strictly BEFORE the window. `verify_chain`
    // walks `sequence > floor` and re-derives the predecessor hash from
    // the row at `floor`, so the boundary link is checked, not assumed.
    let floor: i64 = match since {
        Some(ts) => conn
            .query_row(
                "SELECT COALESCE(MAX(sequence), 0) FROM signed_events \
                 WHERE sequence IS NOT NULL AND timestamp < ?1",
                params![ts],
                |row| row.get(0),
            )
            .context("verify_audit_trail: resolve since-timestamp to sequence floor")?,
        None => 0,
    };

    let since_sequence = if floor > 0 { Some(floor) } else { None };

    // Reuse the canonical chain verifier — no reimplemented crypto. v1.0.0 L4
    // (PR-3) — thread the out-of-band audit pin so the walk verifies daemon rows
    // against it (when enrolled) and counts positively-verified rows.
    let report = verify_chain(conn, since_sequence, audit_pubkey)
        .context("verify_audit_trail: verify_chain")?;

    // Independent monotonic-sequence gap scan over the SAME window.
    // `verify_chain` records only the FIRST break sequence; operators
    // want every hole. Walk the present sequences in order and emit an
    // inclusive (from, to) missing range for each discontinuity.
    let mut stmt = conn
        .prepare(
            "SELECT sequence FROM signed_events \
             WHERE sequence IS NOT NULL AND sequence > ?1 \
             ORDER BY sequence ASC",
        )
        .context("verify_audit_trail: prepare gap scan")?;
    let mut rows = stmt
        .query(params![floor])
        .context("verify_audit_trail: gap-scan query")?;

    let mut sequence_gaps: Vec<(i64, i64)> = Vec::new();
    // The first in-window row is expected at `floor + 1`.
    let mut expected = floor + 1;
    while let Some(row) = rows.next().context("verify_audit_trail: gap-scan next")? {
        let seq: i64 = row
            .get(0)
            .context("verify_audit_trail: gap-scan sequence")?;
        if seq > expected {
            // Sequences [expected, seq - 1] are missing.
            sequence_gaps.push((expected, seq - 1));
        }
        // Realign past this row (handles duplicate / non-monotonic
        // sequences gracefully without spurious negative ranges).
        expected = seq + 1;
    }

    // v0.9.0 G5b (#1822) / S3-P0-2 (#10830) — INDEPENDENT dual-chain witness
    // verdict (K1 pin) + cause-binding coverage + full `memory_revisions` chain
    // walk. Fail closed if an enrolled witness pubkey env var is malformed.
    let require_witness = crate::governance::audit::require_witness_enabled();
    let require_cause = crate::governance::audit::require_cause_binding_enabled();
    let enrolled_pubkey = crate::governance::audit::load_enrolled_witness_pubkey()
        .context("verify_audit_trail: load enrolled witness pubkey")?;
    // The witness tier is ADDITIVE + optional: a legacy / minimal schema with
    // no `checkpoints` (or `memory_revisions`) table has definitionally no
    // witness, so any read failure degrades to "no anchor" → the safe withhold
    // (Unknown) posture — never aborts the whole verify. Require-mode
    // (`AI_MEMORY_REQUIRE_WITNESS`) still fail-closes on the resulting None.
    let latest_witness = read_latest_witness_checkpoint(conn).ok().flatten();
    let revisions_chain = crate::revisions::verify_revisions_chain(conn, audit_pubkey)
        .context("verify_audit_trail: verify_revisions_chain")?;
    let revisions_head = revisions_chain.head_sequence;
    let witness = compute_witness_verdict(
        latest_witness.as_ref(),
        enrolled_pubkey.as_ref(),
        head_sequence,
        revisions_head,
        require_witness,
    );
    // Cause-binding coverage scan. A missing `cause_hash` column (pre-v73
    // hand-rolled schema) degrades to 0 unbound rows → NotDetected rather than
    // aborting the verify.
    let rows_without_cause: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events \
             WHERE cause_hash IS NULL AND sequence IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);
    let cause_binding = compute_cause_binding_verdict(rows_without_cause, require_cause);

    // v0.9.0 G9 (#1826) / S3-P0-2 (#10830) — three-key role-separation verdict.
    // Fail closed if any enrolled role pubkey env var is malformed (never
    // collapse load failures to None via `.ok().flatten()`).
    let require_role = crate::governance::audit::require_role_separation_enabled();
    let enrolled_recorder = crate::governance::audit::load_enrolled_recorder_pubkey()
        .context("verify_audit_trail: load enrolled recorder pubkey")?;
    let enrolled_judge = crate::governance::audit::load_enrolled_judge_pubkey()
        .context("verify_audit_trail: load enrolled judge pubkey")?;
    let enrolled_stopper = crate::governance::audit::load_enrolled_stopper_pubkey()
        .context("verify_audit_trail: load enrolled stopper pubkey")?;
    let latest_verdict = read_latest_role_checkpoint(
        conn,
        crate::governance::audit::GOVERNANCE_VERDICT_NAMESPACE,
        crate::models::ConditionType::GovernanceVerdict,
    )
    .ok()
    .flatten();
    let latest_enforcement = read_latest_role_checkpoint(
        conn,
        crate::governance::audit::GOVERNANCE_ENFORCEMENT_NAMESPACE,
        crate::models::ConditionType::GovernanceEnforcement,
    )
    .ok()
    .flatten();
    let role_separation = compute_role_separation_verdict(
        latest_verdict.as_ref(),
        latest_enforcement.as_ref(),
        enrolled_recorder.as_ref(),
        enrolled_judge.as_ref(),
        enrolled_stopper.as_ref(),
        report.role_separation_failures.len(),
        require_role,
    );

    // v0.9.0 G13 (#1828) — identity-lineage verdict. Walks every
    // enrolled agent's chain through `verify_lineage` (C1/C3 enforced);
    // additive: no `agent_lineage` table / no rows → Unknown (or
    // Missing under AI_MEMORY_REQUIRE_IDENTITY_LINEAGE). Shared verdict
    // fn → identical to the postgres twin (K3 parity).
    let require_lineage = crate::identity::lineage::require_identity_lineage_enabled();
    let lineage = compute_identity_lineage_verdict(conn, require_lineage);

    // v1.0.0 #1946 D — rollback-evidence verdict from the SHARED off-table
    // anchor reader. #2370: scoped by this database's genesis-derived id (a
    // read fault degrades to `None` = the conservative count-every-line
    // posture). The postgres twin passes `None` pending the check-side
    // db-id parity follow-up (#2373).
    let db_id = genesis_db_id(conn).ok().flatten();
    let rollback = crate::governance::audit::compute_rollback_verdict_for_report(
        head_sequence,
        db_id.as_deref(),
    );

    // v1.0.0 #1873 (CWE-354) — audit-head HASH-anchor check. The seq-only
    // `truncation` + `witness` verdicts above miss a SAME-LENGTH suffix rewrite
    // on an unsigned daemon (recomputed `prev_hash`, equal row count). For every
    // anchor that records a head hash — the #1850 forensic watermark
    // (signed_events) + the #1822 dual-chain WITNESS (signed_events AND
    // memory_revisions) — recompute the canonical hash of the SURVIVING ROW AT
    // THE ANCHORED SEQUENCE and compare whenever `anchored_seq <= db_head`
    // (#2202). Comparing AT the anchored sequence — not only when it is still the
    // head — convicts a rewrite spanning the anchored row even after the daemon
    // has appended past the watermark (the steady state ~63/64 of the time) or
    // the attacker appended one linked row to push the head past the anchor.
    // `canonical_chain_bytes` excludes `prev_hash` and rows are append-immutable,
    // so the anchored row's hash is stable under later appends and this can never
    // false-positive; `anchored_seq > db_head` stays withheld (the truncation /
    // witness lanes own that) and a missing row at the anchored sequence (a gap
    // surfaced above) → `None` → withhold. F3 (#2203): the witness anchor is
    // consumed ONLY THROUGH the K1 pin + signature gate
    // (`verified_witness_dual_head`) so a forged in-DB checkpoint can't mint a
    // false verdict. `recompute_signed_row_hash_at` /
    // `revisions::recompute_revision_row_hash_at` + the pure
    // `fold_head_hash_verdicts` → the postgres twin computes an identical verdict
    // (K3 parity). See [`HeadHashCheck`] for the interior-row / sub-interval /
    // #1930 bounds.
    let head_hash = {
        let witness_dual =
            verified_witness_dual_head(latest_witness.as_ref(), enrolled_pubkey.as_ref());
        let mut verdicts: Vec<HeadHashCheck> = Vec::new();
        // (a) forensic watermark → signed_events row AT the anchored sequence.
        // v1.0.0 L7 (PR-4) — CONVICT (Mismatch) on the raw anchor, but EXONERATE
        // (NotDetected) only behind the authenticity gate (`exonerate_ok`).
        if let Some((anchored_head, anchored_hash)) =
            crate::governance::audit::last_audit_watermark(watermark_db_id.as_deref())
            && anchored_head > 0
            && anchored_head <= head_sequence
        {
            let recomputed = recompute_signed_row_hashes_at(conn, anchored_head)
                .ok()
                .flatten();
            verdicts.push(exoneration_gated_head_hash(
                compute_head_hash_verdict_v2(
                    Some(&anchored_hash),
                    recomputed.as_ref().map(|(v2, _)| v2.as_str()),
                    recomputed.as_ref().map(|(_, v1)| v1.as_str()),
                    CHAIN_SIGNED_EVENTS,
                ),
                exonerate_ok,
            ));
        }
        // (b) witness dual anchor → signed_events + memory_revisions rows AT the
        //     anchored sequences.
        if let Some(dual) = witness_dual {
            if dual.signed_head_sequence > 0 && dual.signed_head_sequence <= head_sequence {
                let recomputed = recompute_signed_row_hashes_at(conn, dual.signed_head_sequence)
                    .ok()
                    .flatten();
                verdicts.push(compute_head_hash_verdict_v2(
                    Some(&dual.signed_head_hash),
                    recomputed.as_ref().map(|(v2, _)| v2.as_str()),
                    recomputed.as_ref().map(|(_, v1)| v1.as_str()),
                    CHAIN_SIGNED_EVENTS,
                ));
            }
            if dual.revisions_head_sequence > 0 && dual.revisions_head_sequence <= revisions_head {
                let recomputed = crate::revisions::recompute_revision_row_hashes_at(
                    conn,
                    dual.revisions_head_sequence,
                )
                .ok()
                .flatten();
                verdicts.push(compute_head_hash_verdict_v2(
                    Some(&dual.revisions_head_hash),
                    recomputed.as_ref().map(|(v2, _)| v2.as_str()),
                    recomputed.as_ref().map(|(_, v1)| v1.as_str()),
                    CHAIN_MEMORY_REVISIONS,
                ));
            }
        }
        fold_head_hash_verdicts(verdicts)
    };

    Ok(AuditTrailReport {
        total_events: usize::try_from(report.rows_checked).unwrap_or(usize::MAX),
        chain_intact: report.chain_holds(),
        first_break_sequence: report.chain_break,
        sequence_gaps,
        head_sequence,
        since: since.map(ToString::to_string),
        truncation,
        witness,
        head_hash,
        cause_binding,
        signature_failures: report.signature_failures.clone(),
        agent_signed_rows_not_verified: report.agent_signed_rows_not_verified,
        role_separation,
        lineage,
        rollback,
        // v1.0.0 L4 (PR-3) — SHARED fold (K3 parity with the pg twin). The pin
        // is enrolled iff `audit_pubkey` was threaded in.
        signature_check: compute_signature_verdict(
            report.rows_checked,
            report.rows_positively_verified,
            audit_pubkey.is_some(),
        ),
        revisions_chain,
    })
}
