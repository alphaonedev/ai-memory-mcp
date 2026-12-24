//! Cross-row hash-chain verification report and SQLite chain walker.

use anyhow::{Context, Result};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};

use super::canonical::{SignedEvent, ZERO_HASH, canonical_chain_bytes, canonical_chain_bytes_v2};
use super::row_signature::{RowSignatureVerdict, SignatureFailure, resolve_sqlite_legacy_cutoff};

/// #10802 — structured diagnostic for one failing row in [`ChainVerificationReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureFailureDetail {
    pub sequence: i64,
    pub event_type: String,
    pub agent_id: String,
    pub reason: SignatureFailure,
}

/// Outcome of a [`verify_chain`] pass over the `signed_events` table.
///
/// `rows_checked` counts every row the verifier walked.
/// `chain_break` is `Some(sequence)` when the FIRST detected break
/// happens — that row's stored `prev_hash` does not equal
/// SHA-256(canonical_chain_bytes(row N-1)), OR the row's `sequence`
/// is not the expected `prior + 1` (gap / duplicate / non-monotonic
/// jump). `signature_failures` records sequences whose Ed25519
/// signature did not verify against the supplied key set — the
/// chain itself may still be intact even if individual signatures
/// fail (defense-in-depth split).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerificationReport {
    pub rows_checked: u64,
    /// v1.0.0 L4 (PR-3) — count of rows whose per-row signature POSITIVELY
    /// verified against an enrolled key (the audit-pin daemon key or the
    /// recorder pin). `rows_checked - rows_positively_verified` is the
    /// `unverified` count that drives [`super::audit_trail::SignatureCheck`].
    pub rows_positively_verified: u64,
    pub chain_break: Option<i64>,
    pub signature_failures: Vec<i64>,
    /// #10802 — per-row structured diagnostics matching `signature_failures` 1-for-1
    /// (`sequence`, `event_type`, `agent_id`, exact [`SignatureFailure`] reason).
    pub signature_failure_details: Vec<SignatureFailureDetail>,
    /// v0.9.0 G9 (#1826) — sequences of ROLE-SEPARATION failures disjoint from
    /// `signature_failures`: a `recorder_signed` row that failed verification
    /// against the enrolled recorder pubkey, OR a `daemon_signed` governance
    /// row DEMOTED because a recorder key is now enrolled (C2). Empty in the
    /// legacy posture (no recorder key enrolled).
    pub role_separation_failures: Vec<i64>,
    /// #10105 — rows classified `Skipped(AgentSignedDomainObject)`: agent-signed
    /// domain objects whose chain linkage this walk checked but whose signature
    /// it did NOT verify. Never counted in `rows_positively_verified`.
    pub agent_signed_rows_not_verified: u64,
    /// #10105 — agent-signed rows with a missing or malformed signature, each
    /// with its exact failure. Their sequences are also in `signature_failures`.
    pub agent_signature_defects: Vec<(i64, SignatureFailure)>,
}

impl ChainVerificationReport {
    /// `true` when the cross-row chain held end-to-end. Per-row
    /// signature failures are surfaced separately because they are a
    /// disjoint property (a chain break is structurally worse than a
    /// signature failure).
    #[must_use]
    pub fn chain_holds(&self) -> bool {
        self.chain_break.is_none()
    }
}

pub fn verify_chain(
    conn: &Connection,
    since_sequence: Option<i64>,
    audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
) -> Result<ChainVerificationReport> {
    if let Some(since) = since_sequence
        && since < 0
    {
        anyhow::bail!("verify_chain: negative --since sequence ({since}) is invalid");
    }
    let lower = since_sequence.unwrap_or(0);

    // S3-P0-2 (#10830) — reject any row with NULL or <= 0 sequence instead of
    // silently hiding it behind `WHERE COALESCE(sequence, 0) > 0`.
    let (bad_seq_count, bad_seq_sample): (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(MIN(sequence), 0) \
             FROM signed_events \
             WHERE sequence IS NULL OR sequence <= 0",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .context("verify_chain: check for NULL or non-positive sequence rows")?;

    let mut stmt = conn
        .prepare(
            "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                    timestamp, prev_hash, sequence, cause_hash \
             FROM signed_events \
             WHERE sequence IS NOT NULL AND sequence > ?1 \
             ORDER BY sequence ASC",
        )
        .context("verify_chain: prepare")?;
    let mut rows = stmt.query(params![lower]).context("verify_chain: query")?;

    let mut rows_checked: u64 = 0;
    let mut chain_break: Option<i64> = if bad_seq_count > 0 {
        Some(bad_seq_sample)
    } else {
        None
    };
    // v0.7.0 #1071 (SR-2 #1, HIGH) — actually walk Ed25519 signatures.
    // Resolved once outside the loop so we don't re-lock the OnceLock
    // per row. Returns `None` when the daemon process has no audit
    // signing key installed (i.e. `governance::audit::init` was called
    // with `signing_key: None`); in that case we record no signature
    // failures because there is no key to verify against — the
    // verifier is structure-only on an unsigned daemon.
    // v1.0.0 L4 (PR-3) — the EFFECTIVE daemon verifier: the out-of-band
    // `AI_MEMORY_AUDIT_PUBKEY` pin (threaded as `audit_pubkey`) takes precedence
    // when enrolled, else the in-process daemon key. The pin lets a verify-only
    // auditor (a rotated / restored / federated node without the private signing
    // key in-process) actually verify daemon-signed rows, and — folded into
    // `is_clean` via [`SignatureCheck`] — makes an unverifiable row (a stripped /
    // downgraded / forged row) DIRTY. When no pin is enrolled this is exactly the
    // pre-L4 in-process key (byte-identical legacy).
    let in_process: Option<ed25519_dalek::VerifyingKey> =
        crate::governance::audit::resolve_daemon_verifying_key();
    let verifier: Option<&ed25519_dalek::VerifyingKey> = audit_pubkey.or(in_process.as_ref());
    // v0.9.0 G9 (#1826) / S3-P0-2 (#10830) — recorder K1 pin authority.
    // Fail closed when AI_MEMORY_RECORDER_PUBKEY is configured but malformed
    // (never swallow load errors into None via `.ok().flatten()`).
    let recorder_verifier: Option<ed25519_dalek::VerifyingKey> =
        crate::governance::audit::load_enrolled_recorder_pubkey()
            .context("verify_chain: load enrolled recorder pubkey")?;
    // #10684 — operator pubkey authority (`AI_MEMORY_OPERATOR_PUBKEY` or
    // `operator.key.pub` in the key dir). Resolved once per walk so
    // `operator_signed` rows verify against the operator key instead of
    // false-failing against the daemon key.
    let operator_verifier: Option<ed25519_dalek::VerifyingKey> =
        crate::governance::rules_store::resolve_operator_pubkey();
    // #10074 (S-2) — the cutoff is resolved over the WHOLE table, whatever
    // `since_sequence` is, so a windowed walk that starts above the cutoff
    // still refuses every legacy form when the cutoff is missing or invalid.
    let cutoff = resolve_sqlite_legacy_cutoff(conn, verifier)?;
    let mut signature_failures: Vec<i64> = Vec::new();
    let mut signature_failure_details: Vec<SignatureFailureDetail> = Vec::new();
    let mut role_separation_failures: Vec<i64> = Vec::new();
    let mut rows_positively_verified: u64 = 0;
    let mut agent_signed_rows_not_verified: u64 = 0;
    let mut agent_signature_defects: Vec<(i64, SignatureFailure)> = Vec::new();

    let mut expected_seq = lower + 1;
    let mut prev_canonical_hash_v2: [u8; 32] = ZERO_HASH;
    let mut prev_canonical_hash_v1: [u8; 32] = ZERO_HASH;
    let mut seen_v2_link = false;
    // When resuming with `since_sequence`, the prior row's canonical
    // hash must be recomputed from the row immediately before `lower`
    // so the chain check at `lower + 1` lines up. S3-P0-2 (#10830):
    // refuse (fail closed) if the requested `--since` boundary row is missing.
    if lower > 0 {
        let mut head_stmt = conn
            .prepare(
                "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                        timestamp, sequence, cause_hash, prev_hash \
                 FROM signed_events \
                 WHERE sequence = ?1",
            )
            .context("verify_chain: prepare head")?;
        let head: Option<SignedEvent> = head_stmt
            .query_map(params![lower], |row| {
                Ok(SignedEvent {
                    id: row.get(0)?,
                    agent_id: row.get(1)?,
                    event_type: row.get(2)?,
                    payload_hash: row.get(3)?,
                    signature: row.get(4)?,
                    attest_level: row.get(5)?,
                    timestamp: row.get(6)?,
                    sequence: row.get(7)?,
                    // v73: include the resume-boundary row's cause so the
                    // first in-window row's prev_hash lines up.
                    cause_hash: row.get::<_, Option<Vec<u8>>>(8)?,
                    // S3-P0-1: include prev_hash for v2 transitive chaining.
                    prev_hash: row.get::<_, Option<Vec<u8>>>(9)?.unwrap_or_default(),
                })
            })
            .context("verify_chain: head query")?
            .next()
            .transpose()
            .context("verify_chain: head collect")?;
        let Some(h) = head else {
            anyhow::bail!(
                "verify_chain: missing --since boundary row at sequence={lower}; \
                 cannot anchor chain verification"
            );
        };
        let mut h2 = Sha256::new();
        h2.update(canonical_chain_bytes_v2(&h));
        prev_canonical_hash_v2.copy_from_slice(&h2.finalize());
        let mut h1 = Sha256::new();
        h1.update(canonical_chain_bytes(&h));
        prev_canonical_hash_v1.copy_from_slice(&h1.finalize());

        // S3-P0-1 (#10830) — seed `seen_v2_link` for windowed `--since` walks so
        // an attacker cannot hide a v2->v1 downgrade at `lower + 1` behind a
        // windowed resume. Inspect row `lower`'s v2 daemon signature form AND
        // (when `lower > 1`) row `lower`'s `prev_hash` against `lower - 1`.
        if let Some(vk) = verifier
            && super::legacy_cutoff::daemon_signature_form(vk, &h)
                == super::legacy_cutoff::DaemonForm::EventRowV2Tagged
        {
            seen_v2_link = true;
        }
        if !seen_v2_link
            && lower > 1
            && let Some(prev_h) = head_stmt
                .query_map(params![lower - 1], |row| {
                    Ok(SignedEvent {
                        id: row.get(0)?,
                        agent_id: row.get(1)?,
                        event_type: row.get(2)?,
                        payload_hash: row.get(3)?,
                        signature: row.get(4)?,
                        attest_level: row.get(5)?,
                        timestamp: row.get(6)?,
                        sequence: row.get(7)?,
                        cause_hash: row.get::<_, Option<Vec<u8>>>(8)?,
                        prev_hash: row.get::<_, Option<Vec<u8>>>(9)?.unwrap_or_default(),
                    })
                })
                .context("verify_chain: pre-boundary query")?
                .next()
                .transpose()
                .context("verify_chain: pre-boundary collect")?
        {
            let mut ph2 = Sha256::new();
            ph2.update(canonical_chain_bytes_v2(&prev_h));
            if h.prev_hash.as_slice() == ph2.finalize().as_slice() {
                seen_v2_link = true;
            }
        }
    }

    while let Some(row) = rows.next().context("verify_chain: next row")? {
        rows_checked += 1;
        let event = SignedEvent {
            id: row.get(0).context("verify_chain: id")?,
            agent_id: row.get(1).context("verify_chain: agent_id")?,
            event_type: row.get(2).context("verify_chain: event_type")?,
            payload_hash: row.get(3).context("verify_chain: payload_hash")?,
            signature: row.get(4).context("verify_chain: signature")?,
            attest_level: row.get(5).context("verify_chain: attest_level")?,
            timestamp: row.get(6).context("verify_chain: timestamp")?,
            prev_hash: row
                .get::<_, Option<Vec<u8>>>(7)
                .context("verify_chain: prev_hash")?
                .unwrap_or_default(),
            sequence: row.get(8).context("verify_chain: sequence")?,
            cause_hash: row
                .get::<_, Option<Vec<u8>>>(9)
                .context("verify_chain: cause_hash")?,
        };

        // (1) Sequence contiguity.
        if event.sequence != expected_seq {
            if chain_break.is_none() {
                chain_break = Some(event.sequence);
            }
            // Keep walking so we still count rows + can later add
            // signature-failure tracking; but realign expected_seq to
            // the row we read so subsequent rows aren't ALL flagged.
            expected_seq = event.sequence;
        }

        // (2) prev_hash chain (S3-P0-1: transitive v2 with monotonic
        // backward-verifying v1 support — never allows a v2->v1 downgrade).
        let link_ok = if event.prev_hash.len() != 32 {
            false
        } else if event.sequence == 1 && lower == 0 {
            event.prev_hash.as_slice() == ZERO_HASH.as_slice()
        } else if event.prev_hash.as_slice() == prev_canonical_hash_v2.as_slice() {
            seen_v2_link = true;
            true
        } else {
            !seen_v2_link && event.prev_hash.as_slice() == prev_canonical_hash_v1.as_slice()
        };
        if !link_ok && chain_break.is_none() {
            chain_break = Some(event.sequence);
        }

        if let Some(vk) = verifier
            && super::legacy_cutoff::daemon_signature_form(vk, &event)
                == super::legacy_cutoff::DaemonForm::EventRowV2Tagged
        {
            seen_v2_link = true;
        }

        // (3) v0.7.0 #1071 / v0.9.0 G9 (#1826) / S3-P0-1 (#10830) — per-row
        // Ed25519 verification via the SHARED [`classify_row_signature_v2`] so
        // the sqlite walk and the postgres verify twin surface IDENTICAL
        // signature_failures + role_separation_failures and reject v1 daemon
        // signature downgrades once v2 is active.
        let rv = super::row_signature::classify_row_signature_v2(
            &event,
            verifier,
            recorder_verifier.as_ref(),
            operator_verifier.as_ref(),
            &cutoff,
            seen_v2_link,
        );
        if rv.is_verified() {
            rows_positively_verified += 1;
        }
        if rv.signature_failure() {
            signature_failures.push(event.sequence);
            if let RowSignatureVerdict::Failed(reason) = rv {
                signature_failure_details.push(SignatureFailureDetail {
                    sequence: event.sequence,
                    event_type: event.event_type.clone(),
                    agent_id: event.agent_id.clone(),
                    reason,
                });
            }
        }
        if rv.role_separation_failure() {
            role_separation_failures.push(event.sequence);
        }
        // #10105 — agent-signed rows: their own counter and exact defects.
        if rv.is_agent_signed_skip() {
            agent_signed_rows_not_verified += 1;
        }
        if let Some(f) = rv.agent_signature_defect() {
            agent_signature_defects.push((event.sequence, f));
        }

        // Recompute both v2 (transitive) and v1 (legacy) canonical hashes for
        // the NEXT iteration.
        let mut h2 = Sha256::new();
        h2.update(canonical_chain_bytes_v2(&event));
        prev_canonical_hash_v2.copy_from_slice(&h2.finalize());
        let mut h1 = Sha256::new();
        h1.update(canonical_chain_bytes(&event));
        prev_canonical_hash_v1.copy_from_slice(&h1.finalize());

        expected_seq += 1;
    }

    Ok(ChainVerificationReport {
        rows_checked,
        rows_positively_verified,
        chain_break,
        signature_failures,
        signature_failure_details,
        role_separation_failures,
        agent_signed_rows_not_verified,
        agent_signature_defects,
    })
}
