// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Caller-supplied fields for [`pg_append_signed_event_with_chain`].
/// Bundled in a struct rather than positional args so the helper
/// doesn't trip `clippy::too_many_arguments`.
pub(crate) struct PgSignedEventInsert<'a> {
    pub(crate) id: &'a str,
    pub(crate) agent_id: &'a str,
    pub(crate) event_type: &'a str,
    pub(crate) payload_hash: &'a [u8],
    pub(crate) signature: Option<&'a [u8]>,
    pub(crate) attest_level: &'a str,
    pub(crate) timestamp: chrono::DateTime<chrono::Utc>,
    /// v73 (#1822, G5a) — audit cause-binding. `Some` when the write
    /// binds a triggering cause (see
    /// [`crate::signed_events::compute_cause_hash`]); `None` for the
    /// legacy/no-cause path. Carried into the row's `cause_hash` column
    /// so it folds into the canonical chain bytes. NB: the postgres
    /// append path does not itself Ed25519-sign — the caller supplies
    /// the already-cause-folded `signature` — so this field only feeds
    /// the canonical-bytes fold, not a signing step here.
    pub(crate) cause_hash: Option<&'a [u8]>,
}

/// Postgres-side companion to
/// [`crate::signed_events::append_signed_event`]. Computes the
/// chain head (`MAX(sequence)` + canonical hash of that row) and
/// INSERTs the new row inside a single transaction. The
/// `SERIALIZABLE` isolation isn't required — the UNIQUE INDEX on
/// `sequence` enforces correctness under concurrent writers — but
/// we wrap in a transaction so the read+insert pair is atomic
/// against rollback.
///
/// v1.0.0 #3527 — the read-then-insert pair is not atomic against a
/// CONCURRENT appender either (two READ COMMITTED snapshots read the same
/// head), so the allocation runs through
/// [`chain_append::append_with_sequence_retry`]: the losing appender
/// re-derives `sequence` from a fresh head read instead of failing the
/// caller's whole write. Availability restored; the chain's
/// one-row-per-sequence invariant is still enforced by the same UNIQUE
/// index, which is now the ARBITER of the retry rather than its trigger.
///
/// # Errors
///
/// Returns the underlying `sqlx::Error` wrapped in `StoreError` on
/// failure.
pub(super) async fn pg_append_signed_event_with_chain(
    pool: &PgPool,
    row: PgSignedEventInsert<'_>,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let anchor = pg_append_signed_event_with_chain_in_tx(&mut tx, row).await?;
    pg_commit_and_emit(tx, anchor).await
}

/// #7241 - the single postgres commit helper for a transaction that appended
/// signed events: COMMIT first, then record the off-table audit anchors the
/// appends produced. A failed commit (including a deferred constraint that
/// raises at COMMIT) returns its error and drops the anchors unrecorded, so a
/// rolled-back append never anchors a head that does not exist and never
/// claims the watermark throttle.
pub(crate) async fn pg_commit_and_emit(
    tx: sqlx::Transaction<'_, sqlx::Postgres>,
    anchor: ai_memory_security::governance::audit::PendingAuditAnchor,
) -> Result<(), sqlx::Error> {
    tx.commit().await?;
    anchor.emit_after_commit();
    Ok(())
}

/// Transaction-scoped twin of [`pg_append_signed_event_with_chain`].
/// Computes the chain head and INSERTs the new `signed_events` row
/// against a caller-owned transaction so multi-row writes (e.g. the L4
/// `capture_turn_idempotent` path, #1416) can append the audit row in
/// the SAME transaction as the data rows — the chain never lags the
/// data, and a rollback discards both. The caller owns BEGIN/COMMIT.
///
/// #7241 - returns the [`PendingAuditAnchor`](crate::governance::audit::PendingAuditAnchor)
/// of this append; the owner of the transaction records it only after the
/// commit succeeded ([`pg_commit_and_emit`]).
pub(crate) async fn pg_append_signed_event_with_chain_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    row: PgSignedEventInsert<'_>,
) -> Result<ai_memory_security::governance::audit::PendingAuditAnchor, sqlx::Error> {
    // Every field is `Copy`, so this reads the row without consuming it —
    // `row` is handed to the #3527 allocation funnel below by reference.
    let PgSignedEventInsert {
        id,
        agent_id,
        event_type,
        payload_hash,
        signature: _,
        attest_level,
        timestamp,
        cause_hash,
    } = row;
    use ai_memory_security::signed_events::canonical_chain_bytes;
    use sha2::{Digest, Sha256};

    // v1.0.0 #2203 (CWE-354) — normalize the anchor-side timestamp to the
    // MICROSECOND precision postgres durably stores in TIMESTAMPTZ BEFORE it is
    // hashed into the #1850 watermark / #1822 witness head anchor. The verify-side
    // recompute (and every chain walk) reads the row back as microseconds, so
    // hashing the in-memory `Utc::now()` NANOSECOND value here would make the
    // anchored hash differ from the recomputed hash on essentially every row → a
    // false `HeadHashCheck::Mismatch` on a CLEAN pg chain (the #2203 K3 parity
    // break). Truncate ONCE and use it for BOTH the column bind and the
    // `head_view` canonical bytes so anchor-hash == readback-recompute-hash by
    // construction (mirrors the `link_internal` G3 truncate-before-sign discipline).
    let timestamp = truncate_to_microseconds(timestamp);

    // v1.0.0 #3527 — the head read, the sequence derivation, the identity
    // re-sign and the INSERT are ONE indivisible allocation attempt, and they
    // live in `chain_append` so no funnel can drive them differently. A race
    // lost to a concurrent appender re-derives `sequence` from a fresh READ
    // COMMITTED head read instead of failing the caller's whole write; a
    // replayed `id` still fails PERMANENTLY on the primary key, which the
    // `ON CONFLICT (sequence)` arbiter deliberately does not cover.
    //
    // Returns the sequence the WINNING attempt claimed, the signature it
    // actually stored, and the winning `prev_hash`, so the watermark + witness
    // anchors below commit to the exact v2/v1 row as it landed.
    let (next_seq, resigned, prev_hash) =
        chain_append::append_signed_event_row(tx, &row, timestamp).await?;

    // Compute the just-written head row's canonical hash (exactly what the
    // NEXT row's prev_hash would be) — shared by the #1850 watermark (item 7)
    // and the #1822 dual-chain witness (item 6) below.
    let head_view = ai_memory_security::signed_events::SignedEvent {
        id: id.to_string(),
        agent_id: agent_id.to_string(),
        event_type: event_type.to_string(),
        payload_hash: payload_hash.to_vec(),
        // v1.0.0 L4 (PR-3) — anchor the STORED (re-signed) signature so the
        // off-table watermark / witness head hash matches what a verifier
        // recomputes for the next row's prev_hash.
        // #3527 — this is the signature the WINNING attempt actually stored
        // (the retry funnel returns it), never a value from a lost attempt.
        signature: resigned,
        attest_level: attest_level.to_string(),
        timestamp: timestamp.to_rfc3339(),
        prev_hash,
        sequence: next_seq,
        cause_hash: cause_hash.map(<[u8]>::to_vec),
        key_id: None,
        suite_id: 0,
    };
    let mut head_hasher = Sha256::new();
    if ai_memory_security::signed_events::chain_hash_v2_enabled() {
        head_hasher.update(ai_memory_security::signed_events::canonical_chain_bytes_v2(
            &head_view,
        ));
    } else {
        head_hasher.update(canonical_chain_bytes(&head_view));
    }
    let head_hash_hex =
        ai_memory_security::signed_events::hex_lower(head_hasher.finalize().as_slice());

    // v0.8.1 #1850 (item 7, G5b) — POSTGRES WATERMARK PARITY. Stamp the head
    // into the OFF-TABLE #697 forensic JSONL chain (throttled). Pre-G5b this
    // was sqlite-only, so a postgres deployment's `TruncationCheck` was
    // permanently `Unknown`; wiring it here closes that gap. The forensic
    // write is a FILE write (never touches this pg tx), so it is safe
    // fire-and-forget.
    //
    // #7241 - the watermark is only COMPUTED here and returned pending; the
    // transaction owner records it after COMMIT (`pg_commit_and_emit`). A
    // rolled-back append must neither anchor nor claim the throttle (sqlite
    // parity).
    //
    // v1.0.0 #2955 — stamp this database's genesis-derived identity (the SAME
    // stable stored columns as the witness lane below, never a TIMESTAMPTZ
    // readback) so the shared on-host watermark filters per database. The
    // (query-bearing) genesis fetch is gated behind the cheap emission-due peek
    // so it stays off the 63-of-64 non-emitting appends (K3 parity with sqlite).
    let mut anchor = ai_memory_security::governance::audit::PendingAuditAnchor::none();
    if ai_memory_security::governance::audit::watermark_emission_due(next_seq) {
        // decision (#7238, #7239, #7604): a genesis read error SKIPS the
        // emission and the append succeeds, as on sqlite (3-agent vote
        // (6def5ab6), 3-0). A failed statement aborts a postgres transaction, so
        // the read runs in a SAVEPOINT: on error it is rolled back explicitly
        // and the append's own transaction stays usable.
        let mut savepoint = sqlx::Acquire::begin(&mut *tx).await?;
        let genesis: Result<Option<(String, String, Vec<u8>)>, sqlx::Error> =
            sqlx::query_as(ai_memory_security::signed_events::GENESIS_ROW_SQL)
                .fetch_optional(&mut *savepoint)
                .await;
        match genesis {
            Ok(genesis) => {
                savepoint.commit().await?;
                // #7228 — never anchor a db_id-less (legacy) watermark (sqlite
                // parity): an absent genesis skips the emission with a single WARN.
                if let Some((gid, gagent, gpayload)) = genesis {
                    let db_id = ai_memory_security::signed_events::db_id_from_genesis_parts(
                        &gid, &gagent, &gpayload,
                    );
                    anchor = ai_memory_security::governance::audit::PendingAuditAnchor::watermark(
                        next_seq,
                        &head_hash_hex,
                        &db_id,
                    );
                } else {
                    ai_memory_security::governance::audit::warn_watermark_skipped_no_genesis();
                }
            }
            Err(e) => {
                savepoint.rollback().await?;
                ai_memory_security::governance::audit::warn_watermark_skipped_genesis_read_error(
                    &e,
                );
                anchor = ai_memory_security::governance::audit::PendingAuditAnchor::genesis_skip(
                    next_seq,
                );
                ai_memory_security::governance::audit::note_genesis_skip_in_transaction(next_seq);
            }
        }
    }

    // v0.9.0 G5b (#1822, item 6) — INDEPENDENT dual-chain audit-head witness
    // anchor at the postgres chokepoint (parity with sqlite). Emitted in THIS
    // tx so the witness lands atomically with the head it binds. Opt-in
    // (no-op unless a witness key is enrolled). Unlike sqlite's swallow, a
    // genuine DB error propagates: postgres aborts the tx on any statement
    // error, so the atomic append fails rather than committing a half-written
    // pair — the correct fail-closed posture. #7241 - the checkpoint row is
    // inserted here (atomic with the head); its OFF-TABLE head-anchor mirror
    // rides the pending anchor and is written after commit.
    if let Some(cp) = pg_emit_audit_head_witness_in_tx(tx, next_seq, &head_hash_hex, false).await? {
        anchor = anchor.with_head_anchor_for_seq(cp, next_seq, false);
    }

    Ok(anchor)
}

/// v0.9.0 G5b (#1822) — postgres twin of `signed_events`'
/// `maybe_emit_audit_head_witness`. Throttled, opt-in emission of a signed
/// dual-chain [`crate::models::ConditionType::AuditHeadWitness`] checkpoint in
/// the caller's transaction. Cheap boundary pre-check FIRST (no key I/O off
/// the hot path), then load the witness key, claim the slot (CAS), and INSERT
/// the signed anchor. #7241 - returns the inserted checkpoint so the caller
/// mirrors it OFF-TABLE only after the transaction commits.
pub(super) async fn pg_emit_audit_head_witness_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    signed_head_seq: i64,
    signed_head_hash: &str,
    force: bool,
) -> Result<Option<ai_memory_core::models::Checkpoint>, sqlx::Error> {
    use ai_memory_security::governance::audit as witness;
    if !force && !witness::witness_interval_reached(signed_head_seq) {
        return Ok(None);
    }
    let keypair = match witness::load_witness_signing_key() {
        Ok(Some(kp)) => kp,
        Ok(None) => return Ok(None),
        Err(e) => {
            tracing::warn!(
                target: ai_memory_security::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                "audit-witness key load failed (pg, swallowed): {e:#}"
            );
            return Ok(None);
        }
    };
    // #10830 (`DATA-P2-15`) — defer `LAST_WITNESSED_SEQ` advancement to
    // post-commit (`PendingAuditAnchor::emit_after_commit`) so a PG rollback
    // or `23505` retry never burns the witness emission slot.
    if signed_head_seq <= 0 {
        return Ok(None);
    }
    let (mem_seq, mem_hash_hex) = pg_read_revision_head_in_tx(tx).await?;
    let dual = witness::WitnessDualHead {
        signed_head_sequence: signed_head_seq,
        signed_head_hash: signed_head_hash.to_string(),
        revisions_head_sequence: mem_seq,
        revisions_head_hash: mem_hash_hex,
    };
    let now = chrono::Utc::now().timestamp();
    // v1.0.0 #1946 A — bind the OSS rollback counter so the pg twin emits the
    // same `v: 2`-lineage witness records as sqlite (K3 parity).
    let rollback = Some(witness::rollback_counter_for(signed_head_seq));
    // v1.0.0 #2370 — bind this database's genesis-derived identity (`v: 3`),
    // derived from the SAME stable stored columns as the sqlite twin
    // (id/agent_id/payload_hash — never a TIMESTAMPTZ readback, the #2203
    // drift class). A legacy chain with NULL `sequence` (no seq=1 row, C2b)
    // fetches no genesis and emits a v2 / db_id-less record.
    let genesis: Option<(String, String, Vec<u8>)> =
        sqlx::query_as(ai_memory_security::signed_events::GENESIS_ROW_SQL)
            .fetch_optional(&mut **tx)
            .await?;
    let db_id = genesis.map(|(gid, gagent, gpayload)| {
        ai_memory_security::signed_events::db_id_from_genesis_parts(&gid, &gagent, &gpayload)
    });
    let cp = witness::build_signed_witness_checkpoint(&dual, rollback, db_id, now, &keypair)
        .map_err(|e| sqlx::Error::Encode(format!("audit-witness sign: {e:#}").into()))?;
    sqlx::query(
        "INSERT INTO checkpoints \
            (id, namespace, title, condition_type, condition, state, created_by, \
             resolved_by, resolution, resolution_note, signature, resolver_pubkey, \
             created_at, deadline_at, resolved_at, metadata) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
    )
    .bind(&cp.id)
    .bind(&cp.namespace)
    .bind(&cp.title)
    .bind(cp.condition_type.as_str())
    .bind(cp.condition.to_string())
    .bind(cp.state.as_str())
    .bind(&cp.created_by)
    .bind(&cp.resolved_by)
    .bind(&cp.resolution)
    .bind(&cp.resolution_note)
    .bind(&cp.signature)
    .bind(&cp.resolver_pubkey)
    .bind(cp.created_at)
    .bind(cp.deadline_at)
    .bind(cp.resolved_at)
    .bind(cp.metadata.to_string())
    .execute(&mut **tx)
    .await?;
    // v1.0.0 #1946 B — the signed anchor is mirrored OFF-TABLE (fire-and-forget)
    // so the pg-backed daemon also seeds the open-time rollback high-water mark.
    // #7241 - the caller writes that mirror after COMMIT, never in this tx.
    Ok(Some(cp))
}

impl PostgresStore {
    /// `#10830` (`STD5-P1-1`) — PostgreSQL graceful-shutdown dual-chain
    /// audit-head witness flush (twin of
    /// `ai_memory_security::signed_events::try_force_emit_audit_head_witness`).
    ///
    /// Reads the current PostgreSQL `signed_events` and `memory_revisions`
    /// heads, signs a forced `AuditHeadWitness` checkpoint when a witness key
    /// is enrolled, inserts it into PostgreSQL `checkpoints`, commits, and
    /// durably mirrors the off-table anchor. No-op when `signed_events` is
    /// empty or no witness key is enrolled.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::IntegrityFailed`] if enrolled witness custody is
    /// unloadable or off-table anchor durability fails, or
    /// [`StoreError::BackendUnavailable`] on PostgreSQL query/commit error.
    pub async fn try_force_emit_audit_head_witness(&self) -> StoreResult<()> {
        use ai_memory_security::governance::audit as witness;
        use ai_memory_security::signed_events::{
            SignedEvent, canonical_chain_bytes, canonical_chain_bytes_v2, chain_hash_v2_enabled,
            hex_lower,
        };
        use sha2::{Digest, Sha256};

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("force witness begin", e))?;
        let head: Option<PgSignedEventWalkRow> = sqlx::query_as(
            "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                    timestamp, prev_hash, sequence, cause_hash, key_id, suite_id \
             FROM signed_events WHERE sequence IS NOT NULL \
             ORDER BY sequence DESC LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("force witness read signed_events head", e))?;

        let Some((
            id,
            agent,
            etype,
            ph,
            sig,
            attest,
            ts,
            prev_hash,
            head_seq,
            cause,
            key_id,
            suite_id,
        )) = head
        else {
            tx.rollback().await.ok();
            return Ok(());
        };
        if head_seq <= 0 {
            tx.rollback().await.ok();
            return Ok(());
        }

        match witness::inspect_witness_custody() {
            Ok(witness::WitnessCustody::Absent) => {
                tx.rollback().await.ok();
                return Ok(());
            }
            Ok(witness::WitnessCustody::Unloadable(detail)) => {
                tx.rollback().await.ok();
                return Err(StoreError::IntegrityFailed {
                    detail: format!("witness custody is enrolled but unloadable: {detail}"),
                });
            }
            Ok(witness::WitnessCustody::Signer(_)) => {}
            Err(e) => {
                tx.rollback().await.ok();
                return Err(StoreError::IntegrityFailed {
                    detail: format!("witness custody inspection failed: {e:#}"),
                });
            }
        }

        let event = SignedEvent {
            id,
            agent_id: agent,
            event_type: etype,
            payload_hash: ph,
            signature: sig,
            attest_level: attest,
            timestamp: ts.to_rfc3339(),
            prev_hash,
            sequence: head_seq,
            cause_hash: cause,
            key_id,
            suite_id,
        };
        let mut h = Sha256::new();
        if chain_hash_v2_enabled() {
            h.update(canonical_chain_bytes_v2(&event));
        } else {
            h.update(canonical_chain_bytes(&event));
        }
        let head_hash_hex = hex_lower(h.finalize().as_slice());

        let emitted = pg_emit_audit_head_witness_in_tx(&mut tx, head_seq, &head_hash_hex, true)
            .await
            .map_err(|e| to_store_err("force witness insert checkpoint", e))?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("force witness commit", e))?;
        if let Some(cp) = emitted {
            witness::append_head_anchor_durable(&cp).map_err(|e| StoreError::IntegrityFailed {
                detail: format!("audit-witness durable anchor (pg): {e:#}"),
            })?;
            witness::witness_record_committed_slot(head_seq, true);
        }
        Ok(())
    }

    /// `#2217` / `#10521` Phase 3 — PostgreSQL `signed_events` re-anchor
    /// ceremony twin (parity with SQLite
    /// `ai_memory_security::signed_events::emit_reanchor_ceremony_for_suite`).
    ///
    /// Unthrottled, operator-invoked, disposition-returned (never
    /// fire-and-forget):
    /// 1. Inspects witness custody FIRST (Ed25519 envelope + ML-DSA-87 when
    ///    `target_suite` is post-quantum) so unloadable custody is never masked
    ///    by an empty chain.
    /// 2. Reads the PostgreSQL `signed_events` chain head.
    /// 3. Enforces monotonic anti-downgrade against any previously persisted
    ///    PostgreSQL `re_anchor` checkpoint (`MlDsa87` -> `Ed25519Sha256`
    ///    refused fail-closed).
    /// 4. Runs full pre-countersign [`Self::verify_audit_trail`] so a tampered
    ///    PostgreSQL chain is REFUSED (`RefusedChainDirty`), never laundered
    ///    under a fresh anchor.
    /// 5. Builds the FROZEN `re-anchor/v1` checkpoint via
    ///    `build_signed_reanchor_checkpoint_with_pqc` and inserts it into
    ///    PostgreSQL `checkpoints`.
    ///
    /// # Errors
    /// Returns [`StoreError::BackendUnavailable`] on PostgreSQL query/commit
    /// failure or [`StoreError::IntegrityFailed`] on custody-dir / signing failure.
    pub async fn pg_emit_reanchor_ceremony(
        &self,
        target_suite: Option<ai_memory_security::identity::suite::SuiteId>,
    ) -> StoreResult<ai_memory_security::signed_events::ReAnchorOutcome> {
        use ai_memory_security::governance::audit::{
            self as witness, WitnessCustody, WitnessMlDsa87Custody,
        };
        use ai_memory_security::identity::suite::{SuiteId, verify_no_downgrade};
        use ai_memory_security::signed_events::{
            ReAnchorOutcome, SignedEvent, canonical_chain_bytes, canonical_chain_bytes_v2,
            chain_hash_v2_enabled, dirty_chain_summary,
        };
        use sha2::{Digest, Sha256};

        self.gate_record_stop().await?;
        let suite = target_suite.unwrap_or(SuiteId::Ed25519Sha256);
        let keypair =
            match witness::inspect_witness_custody().map_err(|e| StoreError::IntegrityFailed {
                detail: format!("pg re-anchor: inspect witness custody: {e:#}"),
            })? {
                WitnessCustody::Absent => return Ok(ReAnchorOutcome::SkippedNoCustody),
                WitnessCustody::Unloadable(detail) => {
                    return Ok(ReAnchorOutcome::KeyUnloadable(detail));
                }
                WitnessCustody::Signer(kp) => kp,
            };
        let pq_keypair = if suite.is_post_quantum() {
            match witness::inspect_witness_mldsa87_custody().map_err(|e| {
                StoreError::IntegrityFailed {
                    detail: format!("pg re-anchor: inspect ml-dsa-87 witness custody: {e:#}"),
                }
            })? {
                WitnessMlDsa87Custody::Absent => {
                    return Ok(ReAnchorOutcome::KeyUnloadable(format!(
                        "ml-dsa-87 witness custody absent for suite {} — enrol audit-witness.mldsa87.{{pub,priv}}",
                        suite.as_str()
                    )));
                }
                WitnessMlDsa87Custody::Unloadable(detail) => {
                    return Ok(ReAnchorOutcome::KeyUnloadable(detail));
                }
                WitnessMlDsa87Custody::Signer(kp) => Some(kp),
            }
        } else {
            None
        };

        // `#2217` — execute head read, anti-downgrade inspection, pre-countersign
        // audit verification, and checkpoint insertion inside ONE atomic
        // PostgreSQL transaction serialized via a dedicated transaction-scoped
        // advisory lock so concurrent re-anchor ceremonies cannot race past the
        // anti-downgrade check.
        const PG_REANCHOR_CEREMONY_LOCK_KEY: i64 = 0x5245_414E_4348_4F52; // "REANCHOR"
        let keyring = Self::resolve_default_audit_keyring(None)?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("pg re-anchor begin tx", e))?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(PG_REANCHOR_CEREMONY_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("pg re-anchor acquire ceremony lock", e))?;

        let head: Option<PgSignedEventWalkRow> = sqlx::query_as(
            "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                    timestamp, prev_hash, sequence, cause_hash, key_id, suite_id \
             FROM signed_events WHERE sequence IS NOT NULL \
             ORDER BY sequence DESC LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("pg re-anchor read signed_events head", e))?;

        let Some((
            id,
            agent,
            etype,
            ph,
            sig,
            attest,
            ts,
            prev_hash,
            head_seq,
            cause,
            key_id,
            suite_id,
        )) = head
        else {
            let _ = tx.rollback().await;
            return Ok(ReAnchorOutcome::SkippedEmptyChain);
        };
        if head_seq <= 0 {
            let _ = tx.rollback().await;
            return Ok(ReAnchorOutcome::SkippedEmptyChain);
        }

        // Anti-downgrade: inspect prior PG re-anchor checkpoints under the held lock.
        let prior_resolutions: Vec<String> = sqlx::query_scalar(
            "SELECT resolution FROM checkpoints \
             WHERE condition_type = $1 AND resolution IS NOT NULL",
        )
        .bind(ai_memory_core::models::ConditionType::ReAnchor.as_str())
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| to_store_err("pg re-anchor read prior checkpoints", e))?;
        let mut highest_prior: Option<SuiteId> = None;
        for res in prior_resolutions {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&res)
                && let Some(tag) = v.get("suite_id").and_then(serde_json::Value::as_u64)
                && let Some(prior) = SuiteId::from_tag(tag)
                && highest_prior.is_none_or(|cur| prior.security_rank() > cur.security_rank())
            {
                highest_prior = Some(prior);
            }
        }
        if let Some(prior) = highest_prior
            && verify_no_downgrade(prior, suite).is_err()
        {
            let _ = tx.rollback().await;
            return Ok(ReAnchorOutcome::RefusedSuiteDowngrade {
                current: prior.tag(),
                requested: suite.tag(),
            });
        }

        // Pre-countersign verify-before-sign inside the same transaction
        // (parity with SQLite #2242), pinned to `head_seq`.
        let report = match self
            .verify_audit_trail_in_tx(
                &mut tx,
                None,
                None,
                &keyring,
                super::audit_verify::PG_AUDIT_VERIFY_CHUNK_SIZE,
                Some(head_seq),
            )
            .await
        {
            Ok(report) => report,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
        if !report.is_clean() {
            let _ = tx.rollback().await;
            return Ok(ReAnchorOutcome::RefusedChainDirty(dirty_chain_summary(
                &report,
            )));
        }

        let event = SignedEvent {
            id,
            agent_id: agent,
            event_type: etype,
            payload_hash: ph,
            signature: sig,
            attest_level: attest,
            timestamp: ts.to_rfc3339(),
            prev_hash,
            sequence: head_seq,
            cause_hash: cause,
            key_id,
            suite_id,
        };
        let mut h = Sha256::new();
        if chain_hash_v2_enabled() {
            h.update(canonical_chain_bytes_v2(&event));
        } else {
            h.update(canonical_chain_bytes(&event));
        }
        let head_hash = h.finalize();
        let prior_head_sequence =
            u64::try_from(head_seq).map_err(|e| StoreError::IntegrityFailed {
                detail: format!("pg re-anchor: head sequence negative: {e}"),
            })?;
        let now_dt = chrono::Utc::now();
        let cp = witness::build_signed_reanchor_checkpoint_with_pqc(
            head_hash.as_slice(),
            prior_head_sequence,
            suite,
            &now_dt.to_rfc3339(),
            now_dt.timestamp(),
            &keypair,
            pq_keypair.as_deref(),
        )
        .map_err(|e| StoreError::IntegrityFailed {
            detail: format!("pg re-anchor build checkpoint: {e:#}"),
        })?;

        sqlx::query(
            "INSERT INTO checkpoints \
                (id, namespace, title, condition_type, condition, state, created_by, \
                 resolved_by, resolution, resolution_note, signature, resolver_pubkey, \
                 created_at, deadline_at, resolved_at, metadata) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
        )
        .bind(&cp.id)
        .bind(&cp.namespace)
        .bind(&cp.title)
        .bind(cp.condition_type.as_str())
        .bind(cp.condition.to_string())
        .bind(cp.state.as_str())
        .bind(&cp.created_by)
        .bind(&cp.resolved_by)
        .bind(&cp.resolution)
        .bind(&cp.resolution_note)
        .bind(&cp.signature)
        .bind(&cp.resolver_pubkey)
        .bind(cp.created_at)
        .bind(cp.deadline_at)
        .bind(cp.resolved_at)
        .bind(cp.metadata.to_string())
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("pg re-anchor insert checkpoint", e))?;

        tx.commit()
            .await
            .map_err(|e| to_store_err("pg re-anchor commit tx", e))?;

        Ok(ReAnchorOutcome::Anchored(Box::new(cp)))
    }

    /// `#2217` — reload a persisted checkpoint row by ID from PostgreSQL so
    /// `ai-memory audit re-anchor --store-url postgres://...` runs the exact
    /// same K1-pinned read-back verification against persisted PG state as the
    /// SQLite ceremony.
    ///
    /// # Errors
    /// Returns [`StoreError::BackendUnavailable`] on PostgreSQL query error.
    pub async fn pg_get_checkpoint_by_id(
        &self,
        id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::Checkpoint>> {
        let row = sqlx::query(row_mapping::PG_CHECKPOINT_SELECT_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("pg get checkpoint by id", e))?;
        row.as_ref()
            .map(row_mapping::pg_row_to_checkpoint)
            .transpose()
    }

    /// `#10830` (`STD5-P1-1`) — install a native async PostgreSQL
    /// deferred-audit drainer that writes `governance.refusal` rows into
    /// PostgreSQL `signed_events` instead of the local SQLite sidecar.
    #[must_use]
    pub fn install_deferred_audit_drainer(
        &self,
    ) -> (
        ai_memory_security::governance::deferred_audit::DeferredAuditQueue,
        ai_memory_security::governance::deferred_audit::DeferredAuditShutdown,
    ) {
        use ai_memory_security::governance::deferred_audit::{
            DeferredAuditQueue, DeferredAuditShutdown, DrainError, GOVERNANCE_REFUSAL_EVENT_TYPE,
            SUPERVISOR_MAX_RETRIES,
        };
        use std::sync::atomic::Ordering;

        let (queue, mut receiver) = DeferredAuditQueue::new();
        let metrics = queue.metrics();
        let pool = self.pool.clone();
        let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();

        let supervisor = tokio::spawn(async move {
            let mut shutdown = Some(close_rx);
            loop {
                let event = if let Some(shutdown_rx) = shutdown.as_mut() {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx => {
                            receiver.close();
                            shutdown = None;
                            receiver.recv().await
                        }
                        event = receiver.recv() => event,
                    }
                } else {
                    receiver.recv().await
                };
                let Some(event) = event else { break };

                let bytes = match event.canonical_bytes() {
                    Ok(b) => b,
                    Err(e) => {
                        metrics.append_failures.fetch_add(1, Ordering::Relaxed);
                        let err = DrainError::SinkUnresolved {
                            max_restarts: SUPERVISOR_MAX_RETRIES,
                            detail: format!("pg deferred-audit canonical_bytes: {e:#}"),
                        };
                        metrics.record_terminal_state(err.terminal_state());
                        return Err(err);
                    }
                };
                let hash = ai_memory_security::signed_events::payload_hash(&bytes);
                let (signature, attest_level) =
                    match ai_memory_security::governance::daemon_signer::sign(
                        ai_memory_security::governance::daemon_signer::DaemonDomain::Governance,
                        &hash,
                    ) {
                        Some((sig, level)) => (Some(sig), level.to_string()),
                        None => (
                            None,
                            ai_memory_core::models::AttestLevel::Unsigned
                                .as_str()
                                .to_string(),
                        ),
                    };
                let event_id = event
                    .occurrence_id
                    .clone()
                    .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

                let mut attempts = 0_u32;
                loop {
                    let existing: Result<Option<Vec<u8>>, sqlx::Error> = sqlx::query_scalar(
                        "SELECT payload_hash FROM signed_events \
                         WHERE event_type = $1 AND id = $2 LIMIT 1",
                    )
                    .bind(GOVERNANCE_REFUSAL_EVENT_TYPE)
                    .bind(&event_id)
                    .fetch_optional(&pool)
                    .await;
                    if let Ok(Some(prev_hash)) = existing
                        && prev_hash == hash
                    {
                        metrics.appended.fetch_add(1, Ordering::Relaxed);
                        metrics.completed.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    let res = pg_append_signed_event_with_chain(
                        &pool,
                        PgSignedEventInsert {
                            id: &event_id,
                            agent_id: &event.agent_id,
                            event_type: GOVERNANCE_REFUSAL_EVENT_TYPE,
                            payload_hash: &hash,
                            signature: signature.as_deref(),
                            attest_level: &attest_level,
                            timestamp: event.timestamp,
                            cause_hash: None,
                        },
                    )
                    .await;
                    match res {
                        Ok(()) => {
                            metrics.appended.fetch_add(1, Ordering::Relaxed);
                            metrics.completed.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        Err(e) => {
                            metrics.append_failures.fetch_add(1, Ordering::Relaxed);
                            if attempts == SUPERVISOR_MAX_RETRIES {
                                let err = DrainError::SinkUnresolved {
                                    max_restarts: SUPERVISOR_MAX_RETRIES,
                                    detail: format!("pg deferred-audit append failed: {e}"),
                                };
                                metrics.record_terminal_state(err.terminal_state());
                                tracing::error!(
                                    target: TRACE_TARGET,
                                    error = %err,
                                    "postgres deferred-audit drainer exhausted retries"
                                );
                                return Err(err);
                            }
                            attempts += 1;
                            tokio::time::sleep(std::time::Duration::from_millis(
                                50_u64.saturating_mul(u64::from(attempts)),
                            ))
                            .await;
                        }
                    }
                }
            }
            Ok(())
        });

        (
            queue,
            DeferredAuditShutdown::from_parts(Some(close_tx), supervisor),
        )
    }
}

/// v0.9.0 G5b (#1822) — read the pg `memory_revisions` chain head as
/// `(max_sequence, head_hash_hex)` for the dual-chain witness. `(0, hex(ZERO))`
/// on an empty table. Mirrors [`pg_append_revision_leaf_in_tx`]'s head read.
pub(super) async fn pg_read_revision_head_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(i64, String), sqlx::Error> {
    use ai_memory_security::revisions::{
        RevisionLeaf, canonical_revision_chain_bytes, canonical_revision_chain_bytes_v2,
    };
    use ai_memory_security::signed_events::{ZERO_HASH, chain_hash_v2_enabled};
    use sha2::{Digest, Sha256};
    type RevHeadRow = (
        String,
        String,
        String,
        Option<i64>,
        String,
        Option<String>,
        String,
        Option<Vec<u8>>,
        i64,
        Vec<u8>,
    );
    let head: Option<RevHeadRow> = sqlx::query_as(chain_append::SQL_MEMORY_REVISIONS_HEAD)
        .fetch_optional(&mut **tx)
        .await?;
    match head {
        None => Ok((0, ai_memory_security::signed_events::hex_lower(&ZERO_HASH))),
        Some((
            h_id,
            h_memory_id,
            h_kind,
            h_prior,
            h_namespace,
            h_agent,
            h_created_at,
            h_sig,
            h_seq,
            h_prev_hash,
        )) => {
            let h_kind = ai_memory_security::revisions::RecordKind::from_str_opt(&h_kind)
                .ok_or(sqlx::Error::Decode("memory_revisions: unknown kind".into()))?;
            let leaf = RevisionLeaf {
                id: h_id,
                memory_id: h_memory_id,
                kind: h_kind,
                prior_version: h_prior,
                namespace: h_namespace,
                agent_id: h_agent,
                created_at: h_created_at,
                signature: h_sig,
            };
            let canon = if chain_hash_v2_enabled() {
                canonical_revision_chain_bytes_v2(&leaf, h_seq, &h_prev_hash)
            } else {
                canonical_revision_chain_bytes(&leaf, h_seq)
            };
            let mut hasher = Sha256::new();
            hasher.update(&canon);
            Ok((
                h_seq,
                ai_memory_security::signed_events::hex_lower(hasher.finalize().as_slice()),
            ))
        }
    }
}

/// Row tuple for the postgres `verify_audit_trail` chain walk.
pub(super) type PgSignedEventWalkRow = (
    String,
    String,
    String,
    Vec<u8>,
    Option<Vec<u8>>,
    String,
    chrono::DateTime<chrono::Utc>,
    Vec<u8>,
    i64,
    Option<Vec<u8>>,
    Option<String>,
    i32,
);

/// S3-P0-1 (#10830) — postgres twin of `signed_events::recompute_signed_row_hashes_at`.
/// Recomputes BOTH `(v2_hex, v1_hex)` for the surviving `signed_events` row at
/// `sequence`, including `prev_hash` in the v2 transitive hash.
pub(super) async fn pg_recompute_signed_row_hashes_at(
    pool: &PgPool,
    sequence: i64,
) -> Option<(String, String)> {
    use ai_memory_security::signed_events::{
        SignedEvent, canonical_chain_bytes, canonical_chain_bytes_v2,
    };
    use sha2::{Digest, Sha256};
    let row: Option<PgSignedEventWalkRow> = sqlx::query_as(
        "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                timestamp, prev_hash, sequence, cause_hash, key_id, suite_id \
         FROM signed_events WHERE sequence = $1 LIMIT 1",
    )
    .bind(sequence)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    row.map(
        |(id, agent, etype, ph, sig, attest, ts, prev_hash, seq, cause, key_id, suite_id)| {
            let event = SignedEvent {
                id,
                agent_id: agent,
                event_type: etype,
                payload_hash: ph,
                signature: sig,
                attest_level: attest,
                timestamp: ts.to_rfc3339(),
                prev_hash,
                sequence: seq,
                cause_hash: cause,
                key_id,
                suite_id,
            };
            let mut h2 = Sha256::new();
            h2.update(canonical_chain_bytes_v2(&event));
            let v2_hex = ai_memory_security::signed_events::hex_lower(h2.finalize().as_slice());
            let mut h1 = Sha256::new();
            h1.update(canonical_chain_bytes(&event));
            let v1_hex = ai_memory_security::signed_events::hex_lower(h1.finalize().as_slice());
            (v2_hex, v1_hex)
        },
    )
}

/// S3-P0-1 (#10830) — postgres twin of `revisions::recompute_revision_row_hashes_at`.
/// Recomputes BOTH `(v2_hex, v1_hex)` for the surviving `memory_revisions` row at
/// `sequence`, including `prev_hash` in the v2 transitive hash.
pub(super) async fn pg_recompute_revision_row_hashes_at(
    pool: &PgPool,
    sequence: i64,
) -> Option<(String, String)> {
    use ai_memory_security::revisions::{
        RevisionLeaf, canonical_revision_chain_bytes, canonical_revision_chain_bytes_v2,
    };
    use sha2::{Digest, Sha256};
    type RevRow = (
        String,
        String,
        String,
        Option<i64>,
        String,
        Option<String>,
        String,
        Option<Vec<u8>>,
        Vec<u8>,
    );
    let row: Option<RevRow> = sqlx::query_as(
        "SELECT id, memory_id, kind, prior_version, namespace, agent_id, created_at, \
                signature, prev_hash \
         FROM memory_revisions WHERE sequence = $1 LIMIT 1",
    )
    .bind(sequence)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    row.and_then(
        |(id, memory_id, kind, prior, ns, agent, created_at, sig, prev_hash)| {
            let kind = ai_memory_security::revisions::RecordKind::from_str_opt(&kind)?;
            let leaf = RevisionLeaf {
                id,
                memory_id,
                kind,
                prior_version: prior,
                namespace: ns,
                agent_id: agent,
                created_at,
                signature: sig,
            };
            let mut h2 = Sha256::new();
            h2.update(canonical_revision_chain_bytes_v2(
                &leaf, sequence, &prev_hash,
            ));
            let v2_hex = ai_memory_security::signed_events::hex_lower(h2.finalize().as_slice());
            let mut h1 = Sha256::new();
            h1.update(canonical_revision_chain_bytes(&leaf, sequence));
            let v1_hex = ai_memory_security::signed_events::hex_lower(h1.finalize().as_slice());
            Some((v2_hex, v1_hex))
        },
    )
}

#[allow(clippy::needless_pass_by_value)]
pub(crate) fn to_store_err(what: &str, e: sqlx::Error) -> StoreError {
    // v1.0.0 #3520 — capture the backend's OWN machine-readable error code
    // BEFORE the error is rendered into an operator-facing string. This is the
    // ONE place a `sqlx::Error` becomes a `StoreError` on this adapter, so it
    // is also the one place the SQLSTATE can be preserved structurally; every
    // retry / triage decision downstream reads THIS field rather than
    // substring-matching `detail` (see [`tx_retry`]). `None` means the failure
    // was not a database error at all (a pool / connect / config fault).
    let sqlstate = e
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(std::borrow::Cow::into_owned);
    StoreError::BackendUnavailable {
        backend: "postgres".to_string(),
        sqlstate,
        // #1585 (SEC) — the #1579 A3 redaction covered the parse-url
        // site only; this shared helper wraps `pool.acquire` / `begin`
        // / per-statement errors, and `sqlx::Error::Configuration`
        // (and some connect-time variants) can interpolate the raw
        // connection URL — credentials included — into its Display.
        // Scrub any embedded URL's password before the detail leaves
        // the adapter, mirroring the A3 parse-url site.
        detail: format!("{what}: {e}"),
    }
}
