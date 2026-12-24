// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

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
        anyhow::bail!(
            "lineage record agent_id '{}' does not match '{agent_id}'",
            record.agent_id
        );
    }
    record
        .custody_class
        .ensure_oss_mintable()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    // #10141: chain-consistency pre-flight runs INSIDE the open WriteTxn so
    // two racing writers serialize on the SQLite write lock before reading head.
    let head = lineage_head(conn, agent_id)?;
    match (&head, record.reason) {
        (None, LineageReason::Genesis) => {}
        (None, _) => {
            anyhow::bail!("no lineage enrolled for '{agent_id}' — enroll a genesis record first")
        }
        (Some(_), LineageReason::Genesis) => anyhow::bail!(
            "lineage for '{agent_id}' already has a genesis record — append a rotation instead"
        ),
        (Some((head_rec, _)), _) => {
            if record.epoch != head_rec.epoch + 1 {
                anyhow::bail!(
                    "lineage epoch {} does not succeed the head epoch {} for '{agent_id}' — {SUCCESSION_ERR_NOT_HEAD}",
                    record.epoch,
                    head_rec.epoch
                );
            }
            if record.predecessor_pubkey_b64 != head_rec.successor_pubkey_b64 {
                anyhow::bail!(
                    "lineage record predecessor is not the current head key for '{agent_id}' — {SUCCESSION_ERR_NOT_HEAD}"
                );
            }
            if record.prev_record_hash != head_rec.record_hash()? {
                anyhow::bail!(
                    "lineage record prev_record_hash does not link to the head record \
                     for '{agent_id}'"
                );
            }
        }
    }
    if record.reason == LineageReason::Recovery {
        let policy = RecoveryPolicy::from_env().ok_or_else(|| {
            anyhow::anyhow!(
                "cannot mint a recovery record — no recovery guardians enrolled \
                 (set AI_MEMORY_RECOVERY_GUARDIAN_PUBKEYS)"
            )
        })?;
        crate::identity::lineage::verify_recovery_record(record, signature, &policy).map_err(
            |e| anyhow::anyhow!("refusing to persist unverifiable recovery record: {e}"),
        )?;
    } else {
        let predecessor =
            crate::identity::keypair::decode_public_base64(&record.predecessor_pubkey_b64)
                .context("decoding lineage predecessor pubkey")?;
        verify_succession(record, signature, &predecessor)
            .map_err(|e| anyhow::anyhow!("refusing to persist unverifiable lineage record: {e}"))?;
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
        )?
    } else {
        crate::identity::pubkey_bind::PossessionProof::from_verified_lineage_succession(
            agent_id,
            &record.predecessor_pubkey_b64,
            &record.successor_pubkey_b64,
        )?
    };
    let successor_pubkey =
        crate::identity::keypair::canonical_public_base64(&record.successor_pubkey_b64)?;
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
