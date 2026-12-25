// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use rusqlite::OptionalExtension as _;

/// Typed validation/chain/crypto refusal emitted by [`append_lineage_record_in_tx`]
/// so [`apply_inbound_lineage_record`] classifies validation refusals as
/// [`InboundLineageOutcome::Rejected`] while propagating storage and record-stop
/// errors as `Err` (matching Postgres `StoreError::InvalidInput` parity).
#[derive(Debug)]
struct LineageValidationError(String);

impl std::fmt::Display for LineageValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LineageValidationError {}

fn lineage_validation_err(msg: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(LineageValidationError(msg.into()))
}

/// Append one signed lineage record ATOMICALLY (#1828 G13, C4/C5).
///
/// One `BEGIN IMMEDIATE` transaction (the `capture_turn_idempotent`
/// single-tx contract — NEVER the deferred audit drainer) covers all
/// three writes, so a crash can never half-migrate the identity:
///
/// 1. `agent_lineage` body INSERT — the composite PK
///    `(agent_id, epoch)` is the C5 anti-equivocation constraint
///    (a duplicate epoch is refused by the DATABASE, not just code);
/// 2. flat `metadata.agent_pubkey` sync to the record's successor via
///    [`bind_agent_pubkey`] (the untouched `attest_write` gate keeps
///    reading that key — C6);
/// 3. the append-only `signed_events` WITNESS row
///    (`payload_hash` = SHA-256 over the exact domain-tagged bytes the
///    predecessor signed) via the in-transaction
///    [`crate::signed_events::append_signed_event_no_tx`] — the C1/C3
///    anchor `verify_lineage` cross-checks.
///
/// Pre-flight (fail-closed, nothing persisted on violation): the
/// record must belong to `agent_id`, must not be a `recovery` record
/// (v1.0), must chain onto the current head (contiguous epoch,
/// predecessor == head successor, `prev_record_hash` == head's
/// canonical hash; genesis only on an empty chain), and its signature
/// must `verify_strict` under the predecessor key.
///
/// # Errors
///
/// Any pre-flight violation, an unregistered agent (the pubkey sync
/// requires a `_agents` row), the C5 duplicate-epoch constraint, or an
/// underlying SQL failure — all of which roll the whole append back.
/// #10141 — In-transaction lineage append: runs the chain-consistency head
/// check, signature/quorum verification, body insert, flat-binding sync, and
/// audit-witness append under the caller's already-open [`connection::WriteTxn`].
///
/// # Errors
///
/// Any pre-flight violation, an unregistered agent, the C5 duplicate-epoch
/// constraint, or an underlying SQL failure.
pub fn append_lineage_record_in_tx(
    txn: &connection::WriteTxn<'_>,
    agent_id: &str,
    record: &crate::identity::lineage::LineageRecord,
    signature: &[u8],
) -> Result<()> {
    let conn = txn.conn();
    crate::storage::record_stop::gate_storage_conn(conn)?;
    use crate::identity::lineage::{LineageReason, RecoveryPolicy, verify_succession};

    if record.agent_id != agent_id {
        return Err(lineage_validation_err(format!(
            "lineage record agent_id '{}' does not match '{agent_id}'",
            record.agent_id
        )));
    }
    record
        .custody_class
        .ensure_oss_mintable()
        .map_err(|e| lineage_validation_err(format!("{e}")))?;
    // #10141 + #10830 (`NHI-P1-6`): chain-consistency, genesis self-anchoring,
    // and monotonic `not_before` pre-flight run INSIDE the open WriteTxn so
    // two racing writers serialize on the SQLite write lock before reading head.
    let head = lineage_head(conn, agent_id)?;
    crate::store::sal_attest::validate_lineage_record_against_head(
        agent_id,
        record,
        head.as_ref().map(|(h, _)| h),
    )
    .map_err(lineage_validation_err)?;
    if record.reason == LineageReason::Recovery {
        let policy = RecoveryPolicy::from_env().ok_or_else(|| {
            lineage_validation_err(
                "cannot mint a recovery record — no recovery guardians enrolled \
                 (set AI_MEMORY_RECOVERY_GUARDIAN_PUBKEYS)",
            )
        })?;
        // #10112 R-2 + #10830 (`NHI-P1-6`): committed-quorum parity with PG —
        // verify the prior lineage chain and refuse any recovery record whose
        // `(guardian_set_id, recovery_threshold)` drifts from the committed quorum.
        let verified = recovery_rebind::verify_agent_lineage_for_recovery(conn, agent_id, &policy)?
            .map_err(|e| {
                lineage_validation_err(format!("lineage recovery chain verification failed: {e}"))
            })?;
        let (committed_gid, committed_thr) =
            recovery_rebind::resolve_committed_quorum(&verified, &policy)
                .map_err(|e| lineage_validation_err(format!("{e:#}")))?;
        if record.guardian_set_id.as_deref() != Some(committed_gid.as_slice())
            || record.recovery_threshold != Some(committed_thr)
        {
            return Err(lineage_validation_err(
                crate::store::sal_attest::REFUSE_RECOVERY_QUORUM_DRIFT,
            ));
        }
        crate::identity::lineage::verify_recovery_record(record, signature, &policy).map_err(
            |e| {
                lineage_validation_err(format!(
                    "refusing to persist unverifiable recovery record: {e}"
                ))
            },
        )?;
    } else {
        let predecessor =
            crate::identity::keypair::decode_public_base64(&record.predecessor_pubkey_b64)
                .map_err(|e| {
                    lineage_validation_err(format!("decoding lineage predecessor pubkey: {e:#}"))
                })?;
        verify_succession(record, signature, &predecessor).map_err(|e| {
            lineage_validation_err(format!(
                "refusing to persist unverifiable lineage record: {e}"
            ))
        })?;
    }

    let record_bytes = record.canonical_bytes()?;
    let witness_hash = record.witness_payload_hash()?;
    let now = Utc::now().to_rfc3339();

    recovery_rebind::insert_agent_lineage_row(conn, record, signature, &record_bytes, &now)
        .context("append_lineage_record: insert body")?;

    let proof = if record.reason == LineageReason::Recovery {
        crate::identity::pubkey_bind::PossessionProof::from_verified_guardian_recovery(
            agent_id,
            &record.predecessor_pubkey_b64,
            &record.successor_pubkey_b64,
        )
    } else {
        crate::identity::pubkey_bind::PossessionProof::from_verified_lineage_succession(
            agent_id,
            &record.predecessor_pubkey_b64,
            &record.successor_pubkey_b64,
        )
    }
    .map_err(|e| lineage_validation_err(format!("lineage binding proof error: {e}")))?;
    let successor_pubkey =
        crate::identity::keypair::canonical_public_base64(&record.successor_pubkey_b64)
            .map_err(|e| lineage_validation_err(format!("canonicalize successor pubkey: {e}")))?;
    let _sync = bind_agent_pubkey_no_tx(conn, agent_id, &successor_pubkey, &proof)?;
    // NHI-P0-2 (#10830) — stamp `revoked_at` + `compromised_from` on the
    // predecessor's `agent_pubkey_history` row in the same atomic transaction
    // so revoked keys immediately lose write-path attestation authority.
    if record.reason == LineageReason::Revocation {
        pubkey_history::mark_agent_pubkey_revoked_no_tx(
            conn,
            agent_id,
            &record.predecessor_pubkey_b64,
            &now,
            Some(&record.not_before),
        )?;
    }

    let witness = crate::signed_events::SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: agent_id.to_string(),
        event_type: lineage_witness_event_type(record.reason).to_string(),
        payload_hash: witness_hash,
        signature: Some(signature.to_vec()),
        attest_level: crate::models::AttestLevel::LineageSigned
            .as_str()
            .to_string(),
        timestamp: now,
        ..crate::signed_events::SignedEvent::default()
    };
    let anchor = crate::signed_events::append_signed_event_no_tx(conn, &witness)
        .context("append_lineage_record: witness append")?;
    escalation_deferral::defer_audit_anchor(conn, anchor);
    Ok(())
}

pub fn append_lineage_record(
    conn: &Connection,
    agent_id: &str,
    record: &crate::identity::lineage::LineageRecord,
    signature: &[u8],
) -> Result<()> {
    // C4 / #10141 — open IMMEDIATE WriteTxn BEFORE reading lineage_head so
    // head check, body insert, pubkey sync, and witness share one atomic tx.
    let write_txn = connection::WriteTxn::begin(conn).context("append_lineage_record: begin tx")?;
    match append_lineage_record_in_tx(&write_txn, agent_id, record, signature) {
        Ok(()) => {
            write_txn
                .commit()
                .context("append_lineage_record: commit")?;
            Ok(())
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}

pub use crate::signed_events::lineage_sql::{
    lineage_head, lineage_witness_hashes, read_lineage, verify_agent_lineage,
    verify_agent_lineage_with_policy,
};

/// THE lineage-aware resolver: the current authoritative key for
/// `agent_id` (#1828 G13). ADVISORY/verdict-only this train (C6) —
/// the `attest_write` enforcement hot path does NOT call this.
///
/// - **No lineage enrolled** → byte-identical legacy fall-through:
///   exactly [`agent_pubkey`] decoded (`None` when no key is bound).
///   No lineage code influences the result.
/// - **Lineage present** → the full [`verify_agent_lineage`] walk.
///   `Ok` ⇒ the verified head key. Any [`crate::identity::lineage::LineageError`]
///   ⇒ `Ok(None)` + WARN — fail-closed: a broken chain never silently
///   falls back to the flat key (which is exactly the forgery target
///   the walk exists to catch).
///
/// # Errors
///
/// Infrastructure failures only: SQL read errors, or a bound flat key
/// that does not decode on the legacy fall-through path.
pub fn current_authoritative_key(
    conn: &Connection,
    agent_id: &str,
) -> Result<Option<ed25519_dalek::VerifyingKey>> {
    let records = read_lineage(conn, agent_id)?;
    if records.is_empty() {
        // Legacy fall-through — byte-identical to the flat binding.
        return match agent_pubkey(conn, agent_id)? {
            Some(b64) => Ok(Some(
                crate::identity::keypair::decode_public_base64(&b64)
                    .context("decoding bound agent_pubkey")?,
            )),
            None => Ok(None),
        };
    }
    let witnesses = lineage_witness_hashes(conn, agent_id)?;
    let bound = agent_pubkey(conn, agent_id)?;
    // v1.0.0 #1831 (G17) — recovery-aware resolution (see `verify_agent_lineage`).
    let recovery_policy = crate::identity::lineage::RecoveryPolicy::from_env();
    match crate::identity::lineage::verify_lineage_with_recovery(
        &records,
        &witnesses,
        bound.as_deref(),
        recovery_policy.as_ref(),
    ) {
        Ok(verified) => Ok(Some(verified.head_key)),
        Err(e) => {
            tracing::warn!(
                agent_id,
                error = %e,
                "identity lineage failed verification — resolving NO authoritative key \
                 (fail-closed; the flat agent_pubkey is NOT trusted for an enrolled chain)"
            );
            Ok(None)
        }
    }
}

/// Enroll an identity lineage: mint + persist the epoch-0 self-signed
/// GENESIS record anchored in `keypair` (#1828 G13).
///
/// The agent must already be registered, and any currently-bound
/// `metadata.agent_pubkey` must equal `keypair`'s public key — genesis
/// anchors the chain in the key the registry ALREADY trusts, so
/// enrollment needs no external trust bootstrap (and cannot silently
/// re-key an identity). The genesis witness row written in the same
/// transaction pins the genesis at enroll-time (C1).
///
/// # Errors
///
/// Public-only `keypair`, an already-enrolled lineage, a bound-key
/// mismatch, an undecodable `recovery_pubkey_b64`, or any
/// [`append_lineage_record`] failure.
pub fn enroll_lineage(
    conn: &Connection,
    agent_id: &str,
    keypair: &crate::identity::keypair::AgentKeypair,
    recovery_pubkey_b64: Option<&str>,
) -> Result<crate::identity::lineage::LineageRecord> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    if !keypair.can_sign() {
        anyhow::bail!("keypair for '{agent_id}' is public-only — cannot self-sign a genesis");
    }
    if recovery_pubkey_b64.is_none() {
        anyhow::bail!(
            "a recovery_pubkey is REQUIRED to enroll a new lineage for '{agent_id}' (#1949) — \
             pass --recovery-pubkey so a stolen-and-lost key is recoverable"
        );
    }
    if let Some(rec) = recovery_pubkey_b64 {
        crate::identity::keypair::decode_public_base64(rec).context(CTX_DECODE_RECOVERY_PUBKEY)?;
    }
    let txn = connection::WriteTxn::begin(conn).context("enroll_lineage: begin tx")?;
    if lineage_head(txn.conn(), agent_id)?.is_some() {
        anyhow::bail!("lineage already enrolled for '{agent_id}'");
    }
    let k0_b64 = keypair.public_base64();
    if let Some(bound) = agent_pubkey(txn.conn(), agent_id)? {
        let bound_key = crate::identity::keypair::decode_public_base64(&bound)
            .context("decoding bound agent_pubkey")?;
        if bound_key.to_bytes() != keypair.public.to_bytes() {
            anyhow::bail!(
                "bound agent_pubkey for '{agent_id}' does not match the enrolling keypair — \
                 genesis must anchor in the key the registry already trusts"
            );
        }
    }
    let record = crate::identity::lineage::LineageRecord::genesis(
        agent_id,
        &k0_b64,
        recovery_pubkey_b64.map(str::to_string),
        &Utc::now().to_rfc3339(),
    );
    let sig = crate::identity::sign::sign_succession(keypair, &record.to_signable())?;
    append_lineage_record_in_tx(&txn, agent_id, &record, &sig)?;
    txn.commit().context("enroll_lineage: commit")?;
    Ok(record)
}

/// v1.0.0 #1831 (G17) — deterministically mint the recovery record that
/// succeeds the current head, WITHOUT signing/persisting it. Shared by the
/// two-phase recovery ceremony so the record the guardians sign
/// (`prepare_recovery_challenge`) is byte-identical to the one persisted
/// (`append_recovery`).
///
/// The committed trust anchor — the SHA-256 `guardian_set_id` over the
/// SORTED enrolled guardians and the M-of-N threshold — rides the SIGNED
/// body (#1831 ratification delta A), so `mint_recovery_record` resolves the
/// [`RecoveryPolicy`] from env: env is the guardian KEY-MATERIAL + the
/// EXPLICIT mint threshold source (delta C — a mint with guardians enrolled
/// but no explicit `AI_MEMORY_RECOVERY_THRESHOLD` is REFUSED, never
/// defaulted to `M = 1`).
///
/// # Errors
/// No enrolled lineage, no enrolled guardians, no explicit threshold, an
/// undecodable successor / recovery key, or a CBOR hashing failure.
fn mint_recovery_record(
    conn: &Connection,
    agent_id: &str,
    successor_pubkey_b64: &str,
    suspected_compromise_from_seq: Option<u64>,
    recovery_pubkey_b64: Option<&str>,
    not_before: &str,
) -> Result<crate::identity::lineage::LineageRecord> {
    if read_lineage(conn, agent_id)?.is_empty() {
        anyhow::bail!("no lineage enrolled for '{agent_id}' — nothing to recover");
    }
    crate::identity::keypair::decode_public_base64(successor_pubkey_b64)
        .context("decoding recovery successor pubkey")?;
    if let Some(rec) = recovery_pubkey_b64 {
        crate::identity::keypair::decode_public_base64(rec).context(CTX_DECODE_RECOVERY_PUBKEY)?;
    }
    let policy = crate::identity::lineage::RecoveryPolicy::from_env().ok_or_else(|| {
        anyhow::anyhow!(
            "cannot mint a recovery record — no recovery guardians enrolled \
             (set AI_MEMORY_RECOVERY_GUARDIAN_PUBKEYS)"
        )
    })?;
    // #10159 (S-F1): verify the entire chain into `VerifiedLineage` before
    // reading committed quorum or head. If the agent's key was explicitly
    // revoked via `revoke_agent_pubkey` (clearing `metadata.agent_pubkey` to
    // None while closing the `agent_pubkey_history` window), verify the head
    // against that latest closed history key so guardian recovery can still
    // proceed on a revoked identity without weakening tamper detection.
    let verified = recovery_rebind::verify_agent_lineage_for_recovery(conn, agent_id, &policy)?
        .map_err(|e| anyhow::anyhow!("refusing recovery on unverified lineage chain: {e}"))?;
    let head = verified.head_record();
    // #10112 R-2: read quorum set and threshold from `&VerifiedLineage` only.
    let (guardian_set_id, threshold_u64) =
        recovery_rebind::resolve_committed_quorum(&verified, &policy)?;
    // None carries the existing recovery commitment forward.
    let recovery = recovery_pubkey_b64
        .map(str::to_string)
        .or_else(|| head.recovery_pubkey_b64.clone());
    crate::identity::lineage::LineageRecord::recovery(
        head,
        successor_pubkey_b64,
        suspected_compromise_from_seq,
        recovery,
        guardian_set_id,
        threshold_u64,
        not_before,
    )
}

/// v1.0.0 #1831 (G17) — phase 1 of the recovery ceremony: mint the
/// prospective recovery record and return it PLUS the exact
/// `LINEAGE_DOMAIN`-tagged bytes each guardian must sign (the "recovery
/// challenge"). The caller distributes the challenge to the guardians; each
/// signs it offline and returns a `{guardian_pubkey, signature}` pair.
///
/// The `not_before` MUST be reused verbatim in [`append_recovery`] so the
/// re-minted record is byte-identical to the one the guardians signed.
///
/// # Errors
/// Propagates [`mint_recovery_record`] + the (unreachable) CBOR-encode
/// failure of the signing input.
pub fn prepare_recovery_challenge(
    conn: &Connection,
    agent_id: &str,
    successor_pubkey_b64: &str,
    suspected_compromise_from_seq: Option<u64>,
    recovery_pubkey_b64: Option<&str>,
    not_before: &str,
) -> Result<(crate::identity::lineage::LineageRecord, Vec<u8>)> {
    let record = mint_recovery_record(
        conn,
        agent_id,
        successor_pubkey_b64,
        suspected_compromise_from_seq,
        recovery_pubkey_b64,
        not_before,
    )?;
    let challenge = record.signing_input()?;
    Ok((record, challenge))
}

/// v1.0.0 #1831 (G17) — phase 2 of the recovery ceremony: re-mint the SAME
/// recovery record (from `not_before` echoed out of
/// [`prepare_recovery_challenge`]), assemble the collected M-of-N guardian
/// attestations into the quorum blob, and persist it via
/// [`append_lineage_record`] — which verifies the quorum against the
/// env-enrolled guardian set (M-of-N) + the committed trust bar (threshold
/// + guardian-set id, read from the SIGNED record body) BEFORE anything is
/// written. Ordering is pure `not_before` anti-rollback monotonicity; there
/// is NO wall-clock / liveness / dead-man silence-window check — that
/// time-windowed resolution is deferred to a future release (see the
/// honest-scope note in [`crate::identity::lineage`]). On success the fresh
/// `successor_pubkey_b64` is the new head and the identity has survived key LOSS.
///
/// # Errors
/// No enrolled lineage, an undecodable key, a quorum that fails to meet the
/// committed M-of-N threshold (or a forged / unenrolled / stale signature),
/// a `not_before` that violates the anti-rollback ordering, or any
/// [`append_lineage_record`] failure. Nothing is persisted on any failure.
pub fn append_recovery(
    conn: &Connection,
    agent_id: &str,
    successor_pubkey_b64: &str,
    quorum: &[crate::identity::lineage::RecoveryAttestation],
    suspected_compromise_from_seq: Option<u64>,
    recovery_pubkey_b64: Option<&str>,
    not_before: &str,
) -> Result<crate::identity::lineage::LineageRecord> {
    // #10112 (Option B, R-8 / C-F14): an armed store MUST route recovery through
    // `recovery_preconditions` + `execute_recovery_rebind` with a `K_new`
    // signing arm — never an unattested direct lineage/rebind write.
    if row_attest::sqlite::was_armed(conn)? {
        anyhow::bail!(
            "{}",
            row_attest::sqlite::REFUSE_DIRECT_RECOVERY_ON_ARMED_STORE
        );
    }
    let record = mint_recovery_record(
        conn,
        agent_id,
        successor_pubkey_b64,
        suspected_compromise_from_seq,
        recovery_pubkey_b64,
        not_before,
    )?;
    let quorum_blob = crate::identity::lineage::encode_recovery_quorum(quorum)?;
    append_lineage_record(conn, agent_id, &record, &quorum_blob)?;
    Ok(record)
}

/// `#10830` (`NHI-P1-6`) — read signed `agent_lineage` records created at or
/// after `since` (or all records when `since` is `None`), ordered by
/// `(agent_id ASC, epoch ASC)` and capped at `limit`.
///
/// # Errors
/// SQL query failure or an unknown stored `reason` / `custody_class` slug.
pub fn read_lineage_since(
    conn: &Connection,
    since: Option<&str>,
    limit: usize,
) -> Result<Vec<crate::identity::lineage::WireLineageRecord>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let table_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
             WHERE type = 'table' AND name = 'agent_lineage')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !table_exists {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let has_suite_id = recovery_rebind::agent_lineage_has_suite_id(conn);
    let select_sql = if has_suite_id {
        "SELECT agent_id, epoch, reason, predecessor_pubkey, successor_pubkey, \
                recovery_pubkey, not_before, prev_record_hash, signature, \
                custody_class, suspected_compromise_from_seq, \
                guardian_set_id, recovery_threshold, created_at, suite_id \
         FROM agent_lineage \
         WHERE (?1 IS NULL OR created_at >= ?1) \
         ORDER BY agent_id ASC, epoch ASC \
         LIMIT ?2"
    } else {
        "SELECT agent_id, epoch, reason, predecessor_pubkey, successor_pubkey, \
                recovery_pubkey, not_before, prev_record_hash, signature, \
                custody_class, suspected_compromise_from_seq, \
                guardian_set_id, recovery_threshold, created_at, 0 \
         FROM agent_lineage \
         WHERE (?1 IS NULL OR created_at >= ?1) \
         ORDER BY agent_id ASC, epoch ASC \
         LIMIT ?2"
    };
    let mut stmt = conn
        .prepare_cached(select_sql)
        .context("read_lineage_since: prepare")?;
    let rows = stmt
        .query_map(params![since, limit_i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, Vec<u8>>(7)?,
                row.get::<_, Vec<u8>>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, Option<i64>>(10)?,
                row.get::<_, Option<Vec<u8>>>(11)?,
                row.get::<_, Option<i64>>(12)?,
                row.get::<_, Option<String>>(13)?,
                row.get::<_, i64>(14)?,
            ))
        })
        .context("read_lineage_since: query")?;

    let mut out = Vec::new();
    for row in rows {
        let (
            aid,
            epoch,
            reason,
            pred,
            succ,
            recovery,
            not_before,
            prev_hash,
            sig,
            custody,
            from_seq,
            guardian_set_id,
            recovery_threshold,
            created_at,
            suite_id,
        ) = row.context("read_lineage_since: row decode")?;
        let reason =
            crate::identity::lineage::LineageReason::from_str(&reason).with_context(|| {
                format!("invalid stored lineage reason '{reason}' for agent '{aid}'")
            })?;
        let custody_class = crate::identity::lineage::CustodyClass::from_stored(custody.as_deref())
            .with_context(|| {
                format!(
                    "invalid stored lineage custody_class '{}' for agent '{aid}'",
                    custody.as_deref().unwrap_or("")
                )
            })?;
        let suite_id = u64::try_from(suite_id).context("negative lineage suite_id")?;
        let record = crate::identity::lineage::LineageRecord {
            agent_id: aid,
            epoch: u64::try_from(epoch).context("negative lineage epoch")?,
            reason,
            predecessor_pubkey_b64: pred,
            successor_pubkey_b64: succ,
            recovery_pubkey_b64: recovery,
            not_before,
            prev_record_hash: prev_hash,
            custody_class,
            suspected_compromise_from_seq: from_seq.map(|s| u64::try_from(s).unwrap_or(0)),
            guardian_set_id,
            recovery_threshold: recovery_threshold.map(|m| u64::try_from(m).unwrap_or(0)),
            suite_id,
        };
        out.push(crate::identity::lineage::WireLineageRecord::from_record(
            &record, &sig, created_at,
        ));
    }
    Ok(out)
}

/// `#10830` (`NHI-P1-6`) — verify and apply one federated signed
/// `agent_lineage` record on SQLite.
///
/// Enforces:
/// 1. Structural & cryptographic validation (`WireLineageRecord::to_record`,
///    `validate_agent_id`, predecessor/guardian signature via `append_lineage_record`).
/// 2. Replay safety: an identical `(record, signature)` already at
///    `(agent_id, epoch)` returns [`InboundLineageOutcome::Noop`].
/// 3. Anti-equivocation: a differing record or signature at an existing epoch
///    returns [`InboundLineageOutcome::Rejected`].
/// 4. Genesis anti-takeover: a federated genesis must agree with any locally
///    bound `_agents` pubkey AND any on-disk enrolled peer key.
/// 5. Unregistered deferral: if `_agents` has no registration row for
///    `agent_id` yet, returns [`InboundLineageOutcome::DeferredUnregistered`]
///    so the push/pull handler can retry after `memories[]` lands.
///
/// # Errors
/// Propagates record-stop or underlying storage I/O failures.
pub fn apply_inbound_lineage_record(
    conn: &Connection,
    wire: &crate::identity::lineage::WireLineageRecord,
) -> Result<crate::identity::lineage::InboundLineageOutcome> {
    use crate::identity::lineage::{InboundLineageOutcome, LineageReason};

    crate::storage::record_stop::gate_storage_conn(conn)?;
    let (record, signature) = match wire.to_record() {
        Ok(v) => v,
        Err(e) => return Ok(InboundLineageOutcome::Rejected(e.to_string())),
    };
    if let Err(e) = crate::validate::validate_agent_id(&record.agent_id) {
        return Ok(InboundLineageOutcome::Rejected(format!(
            "invalid lineage agent_id: {e}"
        )));
    }
    let existing = read_lineage(conn, &record.agent_id)?;
    if let Some((existing_rec, existing_sig)) =
        existing.iter().find(|(rec, _)| rec.epoch == record.epoch)
    {
        if *existing_rec == record && *existing_sig == signature {
            return Ok(InboundLineageOutcome::Noop);
        }
        return Ok(InboundLineageOutcome::Rejected(format!(
            "equivocating lineage record for '{}' at epoch {}",
            record.agent_id, record.epoch
        )));
    }
    let title = crate::models::agent_registration_title(&record.agent_id);
    let agent_row: Option<Option<String>> = conn
        .query_row(
            "SELECT json_extract(metadata, '$.agent_pubkey') FROM memories \
             WHERE namespace = ?1 AND title = ?2",
            params![crate::models::AGENTS_NAMESPACE, &title],
            |row| row.get(0),
        )
        .optional()
        .context("apply_inbound_lineage_record: probe _agents row")?;
    let Some(bound_pubkey) = agent_row else {
        return Ok(InboundLineageOutcome::DeferredUnregistered);
    };
    if record.reason == LineageReason::Genesis {
        let succ_vk =
            match crate::identity::keypair::decode_public_base64(&record.successor_pubkey_b64) {
                Ok(vk) => vk,
                Err(e) => {
                    return Ok(InboundLineageOutcome::Rejected(format!(
                        "invalid genesis successor pubkey: {e}"
                    )));
                }
            };
        let mut anchored = false;
        if let Some(bound_b64) = bound_pubkey.as_deref() {
            match crate::identity::keypair::decode_public_base64(bound_b64) {
                Ok(bound_vk) if bound_vk.to_bytes() != succ_vk.to_bytes() => {
                    return Ok(InboundLineageOutcome::Rejected(format!(
                        "federated genesis for '{}' does not match locally bound agent_pubkey",
                        record.agent_id
                    )));
                }
                Err(e) => {
                    return Ok(InboundLineageOutcome::Rejected(format!(
                        "locally bound agent_pubkey for '{}' is undecodable: {e}",
                        record.agent_id
                    )));
                }
                Ok(_) => {
                    anchored = true;
                }
            }
        }
        if let Some(enrolled_vk) = crate::identity::verify::lookup_peer_public_key(&record.agent_id)
        {
            if enrolled_vk.to_bytes() != succ_vk.to_bytes() {
                return Ok(InboundLineageOutcome::Rejected(format!(
                    "federated genesis for '{}' does not match enrolled peer public key",
                    record.agent_id
                )));
            }
            anchored = true;
        }
        // #10830 (`NHI-P1-6` / `#3464`) — never allow unanchored TOFU genesis
        // over federation: either a locally bound `agent_pubkey` OR an on-disk
        // enrolled peer public key MUST anchor the genesis key.
        if !anchored {
            return Ok(InboundLineageOutcome::Rejected(format!(
                "federated genesis for '{}' refused: no local trust anchor \
                 (neither bound agent_pubkey nor enrolled peer public key)",
                record.agent_id
            )));
        }
    }
    match append_lineage_record(conn, &record.agent_id, &record, &signature) {
        Ok(()) => Ok(InboundLineageOutcome::Applied),
        Err(e) if e.downcast_ref::<LineageValidationError>().is_some() => {
            Ok(InboundLineageOutcome::Rejected(format!("{e:#}")))
        }
        Err(e) => Err(e),
    }
}
