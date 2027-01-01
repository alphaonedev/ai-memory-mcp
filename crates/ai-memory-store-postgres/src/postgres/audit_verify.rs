// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #10830 (`NHI-P1-5`) — bounded chunk size for PostgreSQL `verify_audit_trail`
/// keyset pagination so verifying large ledgers stays O(1) in memory instead
/// of loading the entire `signed_events` table into RAM.
pub const PG_AUDIT_VERIFY_CHUNK_SIZE: i64 = 10_000;

impl PostgresStore {
    /// v0.9.0 G5b (#1822, item 10 / GATE K3) — POSTGRES `verify_audit_trail`
    /// TWIN. Surfaces IDENTICAL [`crate::signed_events::WitnessCheck`],
    /// [`crate::signed_events::CauseBinding`], and
    /// [`crate::signed_events::TruncationCheck`] verdicts to the sqlite
    /// [`crate::signed_events::verify_audit_trail`] by reusing the SAME shared
    /// verdict fns ([`crate::signed_events::compute_witness_verdict`] /
    /// [`crate::signed_events::compute_cause_binding_verdict`]) and the SAME
    /// off-table forensic watermark reader
    /// ([`crate::governance::audit::last_audit_watermark`]) — only the DB
    /// reads differ per backend, so BOTH backends surface identical audit
    /// verdicts.
    ///
    /// # Errors
    /// Propagates any pg query error (wrapped in [`StoreError`]) or a
    /// malformed `since` timestamp.
    /// Build the default [`AuditKeyRing`] used by [`Self::verify_audit_trail`]
    /// and [`Self::pg_emit_reanchor_ceremony`].
    pub(super) fn resolve_default_audit_keyring(
        audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
    ) -> StoreResult<ai_memory_security::signed_events::AuditKeyRing> {
        let in_process = ai_memory_security::governance::audit::resolve_daemon_verifying_key();
        let daemon_verifier: Option<&ed25519_dalek::VerifyingKey> =
            audit_pubkey.or(in_process.as_ref());
        let recorder_verifier =
            ai_memory_security::governance::audit::load_enrolled_recorder_pubkey().map_err(
                |e| StoreError::IntegrityFailed {
                    detail: format!("verify_audit_trail: load enrolled recorder pubkey: {e}"),
                },
            )?;
        let operator_verifier =
            ai_memory_security::governance::rules_store::resolve_operator_pubkey();
        let mut keyring = ai_memory_security::signed_events::AuditKeyRing::from_env(
            daemon_verifier,
            recorder_verifier.as_ref(),
            operator_verifier.as_ref(),
        )
        .map_err(|e| StoreError::IntegrityFailed {
            detail: format!("verify_audit_trail: load audit key ring: {e}"),
        })?;
        if let Some((anchor, host_ids)) =
            ai_memory_security::signed_events::resolve_local_audit_anchor(
                audit_pubkey,
                in_process.as_ref(),
            )
        {
            keyring = keyring.with_local_anchor(anchor, host_ids);
        }
        Ok(keyring)
    }

    pub async fn verify_audit_trail(
        &self,
        since: Option<&str>,
        audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
    ) -> StoreResult<ai_memory_security::signed_events::AuditTrailReport> {
        let keyring = Self::resolve_default_audit_keyring(audit_pubkey)?;
        self.verify_audit_trail_with_keyring(
            since,
            audit_pubkey,
            &keyring,
            PG_AUDIT_VERIFY_CHUNK_SIZE,
        )
        .await
    }

    /// #10830 (`NHI-P1-5`) — key-rotation-aware and bounded-chunk-paginated
    /// core of [`Self::verify_audit_trail`].
    ///
    /// # Errors
    /// Propagates any pg query error (wrapped in [`StoreError`]) or a
    /// malformed `since` timestamp.
    pub async fn verify_audit_trail_with_keyring(
        &self,
        since: Option<&str>,
        audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
        keyring: &ai_memory_security::signed_events::AuditKeyRing,
        chunk_size: i64,
    ) -> StoreResult<ai_memory_security::signed_events::AuditTrailReport> {
        // #10830 (`NHI-P1-5`) — execute the entire paginated `signed_events`
        // walk, head read, floor probe, cutoff resolution, and cause scan
        // inside ONE `REPEATABLE READ READ ONLY` snapshot transaction so
        // concurrent appends can never split pages or produce inconsistent
        // head/count/walk verdicts.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("verify_audit_trail.begin", e))?;
        sqlx::query(super::SQL_SET_TX_REPEATABLE_READ_ONLY)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("verify_audit_trail.snapshot", e))?;
        let report = self
            .verify_audit_trail_in_tx(&mut tx, since, audit_pubkey, keyring, chunk_size, None)
            .await?;
        // Read-only snapshot transaction complete; release cleanly.
        tx.rollback()
            .await
            .map_err(|e| to_store_err("verify_audit_trail.end", e))?;
        Ok(report)
    }

    /// `#2217` — transaction-scoped core of [`Self::verify_audit_trail_with_keyring`]
    /// so [`Self::pg_emit_reanchor_ceremony`] executes head-read, anti-downgrade
    /// check, pre-countersign chain verification, and checkpoint insertion inside
    /// one atomic PostgreSQL transaction.
    #[allow(clippy::too_many_lines)]
    pub(super) async fn verify_audit_trail_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        since: Option<&str>,
        audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
        keyring: &ai_memory_security::signed_events::AuditKeyRing,
        chunk_size: i64,
        pinned_head_sequence: Option<i64>,
    ) -> StoreResult<ai_memory_security::signed_events::AuditTrailReport> {
        use ai_memory_security::signed_events::{
            KeyLookup, SignedEvent, TruncationCheck, ZERO_HASH, canonical_chain_bytes,
            canonical_chain_bytes_v2,
        };
        use sha2::{Digest, Sha256};

        let page_limit = chunk_size.max(1);

        // S3-P0-2 (#10830) — reject any NULL or <= 0 sequence rows (parity with
        // SQLite verify_chain).
        let (bad_seq_count, bad_seq_sample): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), COALESCE(MIN(sequence), 0) \
             FROM signed_events \
             WHERE sequence IS NULL OR sequence <= 0",
        )
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| to_store_err("verify_audit_trail.invalid_seq", e))?;

        // Chain head (either caller-pinned for atomic re-anchor or whole table).
        let head_sequence: i64 = match pinned_head_sequence {
            Some(seq) => seq,
            None => sqlx::query_scalar(ai_memory_security::signed_events::CHAIN_HEAD_SQL)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| to_store_err("verify_audit_trail.head", e))?,
        };

        // v1.0.0 #2955 — this database's genesis-derived identity scopes the
        // SHARED on-host forensic watermark reads below, so a sibling DB sharing
        // the sink can never bleed its head into THIS db's verdict. Derived from
        // the SAME stable stored columns as the sqlite twin + the pg witness
        // emission (id/agent_id/payload_hash, never a TIMESTAMPTZ readback), so
        // both backends resolve the identical db_id (K3 parity). Resolved once
        // here and reused by BOTH check-side lanes — the forensic watermark
        // reader below AND the #1946 D rollback-evidence verdict (#2373 closed
        // in v1.0.0 batch-2; see that call site). `None` on an empty chain =
        // the conservative count-every-watermark posture.
        let watermark_db_id: Option<String> = {
            let genesis: Option<(String, String, Vec<u8>)> =
                sqlx::query_as(ai_memory_security::signed_events::GENESIS_ROW_SQL)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(|e| to_store_err("verify_audit_trail.genesis", e))?;
            genesis.map(|(gid, gagent, gpayload)| {
                ai_memory_security::signed_events::db_id_from_genesis_parts(
                    &gid, &gagent, &gpayload,
                )
            })
        };

        // v1.0.0 L7 (PR-4) — EXONERATION-authenticity gate (SHARED with the
        // sqlite twin; K3 parity). Enrollment-gated on the out-of-band
        // `AI_MEMORY_AUDIT_PUBKEY` pin: no pin → legacy trust-the-anchor;
        // pin enrolled → exonerate only on an authenticated forensic watermark.
        let exonerate_ok =
            ai_memory_security::governance::audit::audit_watermark_exoneration_authenticated(
                audit_pubkey,
                watermark_db_id.as_deref(),
            );

        // Off-table tail-truncation verdict — the SAME shared forensic reader
        // the sqlite path uses (item 7 wired the pg chokepoint to stamp it).
        let truncation = match ai_memory_security::governance::audit::last_audit_watermark(
            watermark_db_id.as_deref(),
        ) {
            Some((anchored_head, _)) => {
                if head_sequence < anchored_head {
                    // CONVICT on the raw (unauthenticated) anchor.
                    TruncationCheck::Detected {
                        anchored_head,
                        db_head: head_sequence,
                    }
                } else if exonerate_ok {
                    TruncationCheck::NotDetected
                } else {
                    // L7 — pin enrolled + anchor unauthenticated → WITHHOLD.
                    TruncationCheck::Unknown
                }
            }
            None => TruncationCheck::Unknown,
        };

        // Resolve the RFC3339 `since` to a sequence FLOOR (mirrors sqlite).
        let floor: i64 = match since {
            Some(ts) => {
                let dt = chrono::DateTime::parse_from_rfc3339(ts)
                    .map_err(|e| {
                        to_store_err(
                            "verify_audit_trail.since",
                            sqlx::Error::Decode(format!("bad --since {ts}: {e}").into()),
                        )
                    })?
                    .with_timezone(&chrono::Utc);
                sqlx::query_scalar(
                    "SELECT COALESCE(MAX(sequence), 0) FROM signed_events \
                     WHERE sequence IS NOT NULL AND timestamp < $1",
                )
                .bind(dt)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| to_store_err("verify_audit_trail.floor", e))?
            }
            None => 0,
        };

        let is_v2_daemon_sig = |ev: &SignedEvent| -> bool {
            match keyring.resolve_daemon_for_event(ev) {
                KeyLookup::Candidates(keys) => keys.iter().any(|vk| {
                    ai_memory_security::signed_events::is_v2_daemon_row_signature(vk, ev)
                }),
                KeyLookup::Unenrolled | KeyLookup::UnknownKeyId => false,
            }
        };

        // Expected prev_hash for the first in-window row: ZERO_HASH at floor 0,
        // else BOTH v2 and v1 canonical hashes of the row AT the floor.
        // S3-P0-2 (#10830): fail closed if `floor > 0` and the boundary row is missing.
        // S3-P0-1 (#10830): seed `seen_v2_link` from row `floor` so windowed
        // `--since` walks cannot hide a v2->v1 downgrade at `floor + 1`.
        let mut seen_v2_link = false;
        let (mut expected_prev_v2, mut expected_prev_v1): (Vec<u8>, Vec<u8>) = if floor == 0 {
            (ZERO_HASH.to_vec(), ZERO_HASH.to_vec())
        } else {
            let floor_row: Option<PgSignedEventWalkRow> = sqlx::query_as(
                "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                        timestamp, prev_hash, sequence, cause_hash, key_id, suite_id \
                 FROM signed_events WHERE sequence = $1",
            )
            .bind(floor)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| to_store_err("verify_audit_trail.floor_row", e))?;
            let Some((
                id,
                agent,
                etype,
                ph,
                sig,
                attest,
                ts,
                prev_hash,
                seq,
                cause,
                key_id,
                suite_id,
            )) = floor_row
            else {
                return Err(StoreError::IntegrityFailed {
                    detail: format!(
                        "verify_audit_trail: missing --since boundary row at sequence={floor}"
                    ),
                });
            };
            let ev = SignedEvent {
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
            if is_v2_daemon_sig(&ev) {
                seen_v2_link = true;
            }
            if !seen_v2_link && floor > 1 {
                let pre_row: Option<PgSignedEventWalkRow> = sqlx::query_as(
                    "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                            timestamp, prev_hash, sequence, cause_hash, key_id, suite_id \
                     FROM signed_events WHERE sequence = $1",
                )
                .bind(floor - 1)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| to_store_err("verify_audit_trail.pre_floor_row", e))?;
                if let Some((
                    pid,
                    pag,
                    pet,
                    pph,
                    psig,
                    pat,
                    pts,
                    pprev,
                    pseq,
                    pcause,
                    pkid,
                    psuite,
                )) = pre_row
                {
                    let prev_ev = SignedEvent {
                        id: pid,
                        agent_id: pag,
                        event_type: pet,
                        payload_hash: pph,
                        signature: psig,
                        attest_level: pat,
                        timestamp: pts.to_rfc3339(),
                        prev_hash: pprev,
                        sequence: pseq,
                        cause_hash: pcause,
                        key_id: pkid,
                        suite_id: psuite,
                    };
                    let mut ph2 = Sha256::new();
                    ph2.update(canonical_chain_bytes_v2(&prev_ev));
                    if ev.prev_hash.as_slice() == ph2.finalize().as_slice() {
                        seen_v2_link = true;
                    }
                }
            }
            let mut h2 = Sha256::new();
            h2.update(canonical_chain_bytes_v2(&ev));
            let mut h1 = Sha256::new();
            h1.update(canonical_chain_bytes(&ev));
            (h2.finalize().to_vec(), h1.finalize().to_vec())
        };

        // #10074 (S-2, S-7) + #10830 (`NHI-P1-5`) — resolve the whole-table
        // cutoff inside the SAME `REPEATABLE READ READ ONLY` snapshot using
        // `keyring` so daemon key rotations preserve pre-cutoff verification.
        let cutoff = legacy_cutoff_10074::resolve_pg_legacy_cutoff_in_tx(
            tx,
            keyring,
            watermark_db_id.as_deref(),
        )
        .await?;
        let mut signature_failures: Vec<i64> = Vec::new();
        let mut role_separation_failures: Vec<i64> = Vec::new();
        let mut rows_positively_verified: u64 = 0;
        let mut agent_signed_rows_not_verified: u64 = 0;

        // #10830 (`NHI-P1-5`) — walk `floor < sequence <= head_sequence` in
        // bounded keyset chunks inside the single REPEATABLE READ snapshot.
        let mut total_events: usize = 0;
        let mut chain_intact = bad_seq_count == 0;
        let mut first_break_sequence: Option<i64> = (bad_seq_count > 0).then_some(bad_seq_sample);
        let mut sequence_gaps: Vec<(i64, i64)> = Vec::new();
        let mut expected_seq = floor + 1;
        let mut cursor_seq = floor;
        while cursor_seq < head_sequence {
            let chunk: Vec<PgSignedEventWalkRow> = sqlx::query_as(
                "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                        timestamp, prev_hash, sequence, cause_hash, key_id, suite_id \
                 FROM signed_events \
                 WHERE sequence IS NOT NULL AND sequence > $1 AND sequence <= $2 \
                 ORDER BY sequence ASC \
                 LIMIT $3",
            )
            .bind(cursor_seq)
            .bind(head_sequence)
            .bind(page_limit)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| to_store_err("verify_audit_trail.walk", e))?;
            let chunk_len = chunk.len();
            if chunk_len == 0 {
                break;
            }
            for (id, agent, etype, ph, sig, attest, ts, prev_hash, seq, cause, key_id, suite_id) in
                chunk
            {
                cursor_seq = seq;
                total_events += 1;
                let step = ai_memory_core::trust_kernel::audit_chain::evaluate_audit_chain_step(
                    seq,
                    expected_seq,
                    floor,
                    prev_hash.len(),
                    prev_hash.as_slice() == ZERO_HASH.as_slice(),
                    prev_hash == expected_prev_v2,
                    prev_hash == expected_prev_v1,
                    seen_v2_link,
                );
                seen_v2_link = step.next_seen_v2_link;
                if !step.seq_ok {
                    if seq > expected_seq {
                        sequence_gaps.push((expected_seq, seq - 1));
                    }
                    chain_intact = false;
                    if first_break_sequence.is_none() {
                        first_break_sequence = Some(seq);
                    }
                }
                if !step.link_ok && first_break_sequence.is_none() {
                    chain_intact = false;
                    first_break_sequence = Some(seq);
                } else if !step.link_ok {
                    chain_intact = false;
                }
                let ev = SignedEvent {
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
                let rv =
                    ai_memory_security::signed_events::classify_row_signature_with_keyring_tracking(
                        &ev,
                        keyring,
                        &cutoff,
                        &mut seen_v2_link,
                    );
                if rv.is_verified() {
                    rows_positively_verified += 1;
                }
                if rv.signature_failure() {
                    signature_failures.push(seq);
                }
                if rv.role_separation_failure() {
                    role_separation_failures.push(seq);
                }
                // #10105 — K3 parity with the sqlite walk's agent-signed counter.
                if rv.is_agent_signed_skip() {
                    agent_signed_rows_not_verified += 1;
                }
                let mut h2 = Sha256::new();
                h2.update(canonical_chain_bytes_v2(&ev));
                expected_prev_v2 = h2.finalize().to_vec();
                let mut h1 = Sha256::new();
                h1.update(canonical_chain_bytes(&ev));
                expected_prev_v1 = h1.finalize().to_vec();
                expected_seq = seq + 1;
            }
            if i64::try_from(chunk_len).unwrap_or(i64::MAX) < page_limit {
                break;
            }
        }

        // Cause-binding coverage scan inside the same transaction.
        let rows_without_cause: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM signed_events \
             WHERE cause_hash IS NULL AND sequence IS NOT NULL AND sequence <= $1",
        )
        .bind(head_sequence)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| to_store_err("verify_audit_trail.cause_scan", e))?;

        // S3-P0-2 (#10830) — full `memory_revisions` hash-chain + signature walk
        // (parity with SQLite `verify_revisions_chain`).
        let revisions_chain = self.verify_revisions_chain(audit_pubkey).await?;
        let revisions_head = revisions_chain.head_sequence;

        // Latest audit-head witness checkpoint (newest by resolved_at).
        let witness_cp: Option<ai_memory_core::models::Checkpoint> = {
            let row_opt = sqlx::query(
                "SELECT id, namespace, title, condition_type, condition, state, created_by, \
                        resolved_by, resolution, resolution_note, signature, resolver_pubkey, \
                        created_at, deadline_at, resolved_at, metadata \
                 FROM checkpoints WHERE namespace = $1 AND condition_type = $2 \
                 ORDER BY resolved_at DESC NULLS LAST, created_at DESC LIMIT 1",
            )
            .bind(ai_memory_security::governance::audit::WITNESS_CHECKPOINT_NAMESPACE)
            .bind(ai_memory_core::models::ConditionType::AuditHeadWitness.as_str())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| to_store_err("verify_audit_trail.witness", e))?;
            match row_opt {
                Some(r) => Some(pg_row_to_checkpoint(&r)?),
                None => None,
            }
        };

        // SHARED verdict fns → IDENTICAL verdicts to sqlite (K3).
        let require_witness = ai_memory_security::governance::audit::require_witness_enabled();
        let require_cause = ai_memory_security::governance::audit::require_cause_binding_enabled();
        let enrolled = ai_memory_security::governance::audit::load_enrolled_witness_pubkey()
            .map_err(|e| StoreError::IntegrityFailed {
                detail: format!("verify_audit_trail: load enrolled witness pubkey: {e}"),
            })?;
        let witness = ai_memory_security::signed_events::compute_witness_verdict(
            witness_cp.as_ref(),
            enrolled.as_ref(),
            head_sequence,
            revisions_head,
            require_witness,
        );
        let cause_binding = ai_memory_security::signed_events::compute_cause_binding_verdict(
            rows_without_cause,
            require_cause,
        );

        // v0.9.0 G9 (#1826), C7 — role-separation verdict. Fetch the newest
        // judge verdict + stopper enforcement anchors (clones of the witness
        // fetch above) and feed the SHARED
        // [`crate::signed_events::compute_role_separation_verdict`] so the pg
        // twin surfaces IDENTICAL verdicts to sqlite (K3). The two new free-TEXT
        // condition types need NO migration (`checkpoint_create` stores them
        // unchanged).
        let verdict_cp = self
            .pg_read_latest_role_checkpoint(
                ai_memory_security::governance::audit::GOVERNANCE_VERDICT_NAMESPACE,
                ai_memory_core::models::ConditionType::GovernanceVerdict.as_str(),
            )
            .await?;
        let enforcement_cp = self
            .pg_read_latest_role_checkpoint(
                ai_memory_security::governance::audit::GOVERNANCE_ENFORCEMENT_NAMESPACE,
                ai_memory_core::models::ConditionType::GovernanceEnforcement.as_str(),
            )
            .await?;
        let require_role = ai_memory_security::governance::audit::require_role_separation_enabled();
        let enrolled_recorder =
            ai_memory_security::governance::audit::load_enrolled_recorder_pubkey().map_err(
                |e| StoreError::IntegrityFailed {
                    detail: format!("verify_audit_trail: load enrolled recorder pubkey: {e}"),
                },
            )?;
        let enrolled_judge = ai_memory_security::governance::audit::load_enrolled_judge_pubkey()
            .map_err(|e| StoreError::IntegrityFailed {
                detail: format!("verify_audit_trail: load enrolled judge pubkey: {e}"),
            })?;
        let enrolled_stopper =
            ai_memory_security::governance::audit::load_enrolled_stopper_pubkey().map_err(|e| {
                StoreError::IntegrityFailed {
                    detail: format!("verify_audit_trail: load enrolled stopper pubkey: {e}"),
                }
            })?;
        let role_separation = ai_memory_security::signed_events::compute_role_separation_verdict(
            verdict_cp.as_ref(),
            enforcement_cp.as_ref(),
            enrolled_recorder.as_ref(),
            enrolled_judge.as_ref(),
            enrolled_stopper.as_ref(),
            role_separation_failures.len(),
            require_role,
        );

        // v0.9.0 G13 (#1828) — identity-lineage verdict (postgres twin
        // of the sqlite `compute_identity_lineage_verdict`). Same
        // additive posture: an unreadable/absent `agent_lineage` table
        // degrades the agent LIST to empty → Unknown withhold; a
        // per-agent failure once lineage is known to exist fail-closes
        // to Forged. Shared `compute_lineage_check` → identical
        // verdicts to sqlite (K3 parity).
        let require_lineage =
            ai_memory_security::identity::lineage::require_identity_lineage_enabled();
        let lineage_agents: Vec<String> =
            sqlx::query_scalar("SELECT DISTINCT agent_id FROM agent_lineage ORDER BY agent_id")
                .fetch_all(&self.pool)
                .await
                .unwrap_or_default();
        let mut lineage_outcomes: Vec<ai_memory_security::identity::lineage::LineageWalkOutcome> =
            Vec::with_capacity(lineage_agents.len());
        for agent in lineage_agents {
            use ai_memory_security::identity::lineage::{CustodyClass, LineageWalkOutcome};
            let outcome = match self.verify_agent_lineage_pg(&agent).await {
                Ok(Ok(verified)) => LineageWalkOutcome {
                    agent_id: agent,
                    failure: None,
                    revoked_from_seq: verified.revoked_from_seq,
                    head_custody_class: verified.head_custody_class,
                },
                Ok(Err(walk_err)) => LineageWalkOutcome {
                    agent_id: agent,
                    failure: Some(walk_err.to_string()),
                    revoked_from_seq: None,
                    head_custody_class: CustodyClass::default(),
                },
                Err(read_err) => LineageWalkOutcome {
                    agent_id: agent,
                    failure: Some(format!("lineage read failed: {read_err}")),
                    revoked_from_seq: None,
                    head_custody_class: CustodyClass::default(),
                },
            };
            lineage_outcomes.push(outcome);
        }
        let lineage = ai_memory_security::identity::lineage::compute_lineage_check(
            &lineage_outcomes,
            require_lineage,
        );

        // v1.0.0 #1946 D — rollback-evidence verdict from the SHARED off-table
        // anchor reader (backend-agnostic file logic), so the pg twin surfaces
        // an IDENTICAL verdict to sqlite (K3 parity).
        //
        // #2373 CLOSED (v1.0.0 batch-2, cross-backend parity): the pg CHECK
        // side now scopes the verdict by THIS database's genesis-derived id,
        // exactly as the sqlite twin does (`crate::signed_events::
        // verify_audit_trail`, which passes `genesis_db_id(conn)`). The
        // deferral rationale ("threading an async genesis fetch into this SYNC
        // verdict fn") never actually applied: `watermark_db_id` is resolved by
        // an async fetch EARLIER IN THIS SAME async fn (see the #2955 block
        // above) and the verdict fn itself is a pure `Option<&str>` consumer.
        //
        // Passing `None` was NOT the conservative posture it claimed: with an
        // unscoped read, (a) `scan_head_anchor_log` can never apply its
        // foreign-line filter, so ANY sibling database sharing the witness
        // mount convicts THIS store (the exact #2370 false-positive class,
        // which sqlite fixed and pg did not), and (b) `restore_sanction_clears`
        // short-circuits on every db-bound sanction, so a legitimately restored
        // pg store could NEVER be exonerated. Scoping suppresses no evidence
        // about THIS store — a foreign anchor carries a different db_id by
        // construction — it only stops counting other databases' lines.
        let rollback = ai_memory_security::governance::audit::compute_rollback_verdict_for_report(
            head_sequence,
            watermark_db_id.as_deref(),
        );

        // v1.0.0 #1873 (CWE-354) — audit-head HASH-anchor check (postgres twin of
        // the sqlite `head_hash`, #2202). For every anchor that records a head hash
        // — the #1850 forensic watermark (signed_events) + the #1822 witness dual
        // anchor (signed_events AND memory_revisions) — recompute the canonical hash
        // of the SURVIVING ROW AT THE ANCHORED SEQUENCE and compare whenever
        // `anchored_seq <= db_head` (not only when it is still the head), so a
        // same-length whole-suffix rewrite spanning the anchored row is caught even
        // after the daemon appended past the watermark or the attacker appended one
        // linked row. The recompute reads the row back at the micro-precision the
        // #2203-normalized append-side anchor also hashes, so a CLEAN pg chain
        // matches → IDENTICAL verdict to sqlite via the SHARED
        // `compute_head_hash_verdict` + `fold_head_hash_verdicts` (K3). F3 (#2203):
        // the witness anchor is consumed ONLY THROUGH the K1 pin + signature gate
        // (`verified_witness_dual_head`).
        let head_hash = {
            let witness_dual = ai_memory_security::signed_events::verified_witness_dual_head(
                witness_cp.as_ref(),
                enrolled.as_ref(),
            );
            let mut verdicts: Vec<ai_memory_security::signed_events::HeadHashCheck> = Vec::new();
            // v1.0.0 L7 (PR-4) — CONVICT (Mismatch) on the raw anchor, EXONERATE
            // (NotDetected) only behind the authenticity gate (`exonerate_ok`).
            // SHARED pure gate with the sqlite twin (K3 parity).
            if let Some((anchored_head, anchored_hash)) =
                ai_memory_security::governance::audit::last_audit_watermark(
                    watermark_db_id.as_deref(),
                )
                && anchored_head > 0
                && anchored_head <= head_sequence
            {
                let recomputed = pg_recompute_signed_row_hashes_at(&self.pool, anchored_head).await;
                verdicts.push(
                    ai_memory_security::signed_events::exoneration_gated_head_hash(
                        ai_memory_security::signed_events::compute_head_hash_verdict_v2(
                            Some(&anchored_hash),
                            recomputed.as_ref().map(|(v2, _)| v2.as_str()),
                            recomputed.as_ref().map(|(_, v1)| v1.as_str()),
                            ai_memory_security::signed_events::CHAIN_SIGNED_EVENTS,
                        ),
                        exonerate_ok,
                    ),
                );
            }
            if let Some(dual) = witness_dual {
                if dual.signed_head_sequence > 0 && dual.signed_head_sequence <= head_sequence {
                    let recomputed =
                        pg_recompute_signed_row_hashes_at(&self.pool, dual.signed_head_sequence)
                            .await;
                    verdicts.push(
                        ai_memory_security::signed_events::compute_head_hash_verdict_v2(
                            Some(&dual.signed_head_hash),
                            recomputed.as_ref().map(|(v2, _)| v2.as_str()),
                            recomputed.as_ref().map(|(_, v1)| v1.as_str()),
                            ai_memory_security::signed_events::CHAIN_SIGNED_EVENTS,
                        ),
                    );
                }
                if dual.revisions_head_sequence > 0
                    && dual.revisions_head_sequence <= revisions_head
                {
                    let recomputed = pg_recompute_revision_row_hashes_at(
                        &self.pool,
                        dual.revisions_head_sequence,
                    )
                    .await;
                    verdicts.push(
                        ai_memory_security::signed_events::compute_head_hash_verdict_v2(
                            Some(&dual.revisions_head_hash),
                            recomputed.as_ref().map(|(v2, _)| v2.as_str()),
                            recomputed.as_ref().map(|(_, v1)| v1.as_str()),
                            ai_memory_security::signed_events::CHAIN_MEMORY_REVISIONS,
                        ),
                    );
                }
            }
            ai_memory_security::signed_events::fold_head_hash_verdicts(verdicts)
        };

        Ok(ai_memory_security::signed_events::AuditTrailReport {
            total_events,
            chain_intact,
            first_break_sequence,
            sequence_gaps,
            head_sequence,
            since: since.map(ToString::to_string),
            truncation,
            witness,
            head_hash,
            cause_binding,
            signature_failures,
            agent_signed_rows_not_verified,
            role_separation,
            lineage,
            rollback,
            // v1.0.0 L4 (PR-3) — SHARED fold (K3 parity with the sqlite twin).
            // `checked` = rows walked in-window (`total_events`); the pin is
            // enrolled iff `audit_pubkey` was threaded in.
            signature_check: ai_memory_security::signed_events::compute_signature_verdict(
                u64::try_from(total_events).unwrap_or(u64::MAX),
                rows_positively_verified,
                audit_pubkey.is_some(),
            ),
            revisions_chain,
        })
    }

    /// S3-P0-2 (#10830) — full PostgreSQL `memory_revisions` hash-chain +
    /// signature walk, sharing [`ai_memory_security::revisions::RevisionChainWalker`]
    /// with the SQLite verifier for K3 parity.
    ///
    /// # Errors
    /// Propagates any SQL query error wrapped in [`StoreError`].
    pub async fn verify_revisions_chain(
        &self,
        audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
    ) -> StoreResult<ai_memory_security::revisions::RevisionChainReport> {
        use ai_memory_security::revisions::{RevisionChainWalker, StoredRevisionRow};

        let (bad_count, bad_sample): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), COALESCE(MIN(sequence), 0) \
             FROM memory_revisions \
             WHERE sequence IS NULL OR sequence <= 0",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("verify_revisions_chain.invalid_seq", e))?;

        type PgRevWalkRow = (
            String,
            String,
            String,
            Option<i64>,
            String,
            Option<String>,
            String,
            Option<Vec<u8>>,
            Vec<u8>,
            i64,
        );
        let rows: Vec<PgRevWalkRow> = sqlx::query_as(
            "SELECT id, memory_id, kind, prior_version, namespace, agent_id, created_at, \
                    signature, prev_hash, sequence \
             FROM memory_revisions \
             WHERE sequence IS NOT NULL AND sequence > 0 \
             ORDER BY sequence ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("verify_revisions_chain.walk", e))?;

        let in_process = ai_memory_security::governance::audit::resolve_daemon_verifying_key();
        let verifier = audit_pubkey.or(in_process.as_ref());
        let local_anchor = ai_memory_security::signed_events::resolve_local_audit_anchor(
            audit_pubkey,
            in_process.as_ref(),
        );
        let mut walker = RevisionChainWalker::new(
            verifier,
            audit_pubkey.is_some(),
            (bad_count > 0).then_some(bad_sample),
        );
        if let Some((ref anchor, ref host_ids)) = local_anchor {
            walker = walker.with_local_anchor(anchor, host_ids.clone());
        }
        for (
            id,
            memory_id,
            kind_raw,
            prior_version,
            namespace,
            agent_id,
            created_at,
            signature,
            prev_hash,
            sequence,
        ) in rows
        {
            walker.feed(&StoredRevisionRow {
                id,
                memory_id,
                kind_raw,
                prior_version,
                namespace,
                agent_id,
                created_at,
                signature,
                prev_hash,
                sequence,
            });
        }
        Ok(walker.finish())
    }

    /// v0.9.0 G13 (#1828) — postgres twin of
    /// `crate::storage::verify_agent_lineage`: the full genesis→head
    /// walk for one agent against the stored records, the append-only
    /// witness set, and the bound flat key. Outer `Err` = infra read
    /// failure; inner `Err` = the chain does not verify.
    pub(super) async fn verify_agent_lineage_pg(
        &self,
        agent_id: &str,
    ) -> StoreResult<
        std::result::Result<
            ai_memory_security::identity::lineage::VerifiedLineage,
            ai_memory_security::identity::lineage::LineageError,
        >,
    > {
        let records = self.read_lineage(agent_id).await?;
        let witnesses = self.lineage_witness_hashes(agent_id).await?;
        let bound = self.agent_pubkey(agent_id).await?;
        // v1.0.0 #1831 (G17) — recovery-aware resolution (K3 parity with the
        // sqlite SSOT `crate::storage::verify_agent_lineage`): a head that
        // arrived via a valid M-of-N guardian quorum must verify. `None`
        // (no guardians enrolled) fail-closes any recovery record.
        let recovery_policy = ai_memory_security::identity::lineage::RecoveryPolicy::from_env();
        Ok(
            ai_memory_security::identity::lineage::verify_lineage_with_recovery(
                &records,
                &witnesses,
                bound.as_deref(),
                recovery_policy.as_ref(),
            ),
        )
    }

    /// v0.9.0 G9 (#1826) — read the NEWEST role-separation checkpoint in
    /// `namespace` (a clone of the pg witness fetch). `None` when none exists.
    pub(super) async fn pg_read_latest_role_checkpoint(
        &self,
        namespace: &str,
        condition_type: &str,
    ) -> StoreResult<Option<ai_memory_core::models::Checkpoint>> {
        let row_opt = sqlx::query(
            "SELECT id, namespace, title, condition_type, condition, state, created_by, \
                    resolved_by, resolution, resolution_note, signature, resolver_pubkey, \
                    created_at, deadline_at, resolved_at, metadata \
             FROM checkpoints WHERE namespace = $1 AND condition_type = $2 \
             ORDER BY resolved_at DESC NULLS LAST, created_at DESC LIMIT 1",
        )
        .bind(namespace)
        .bind(condition_type)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| to_store_err("verify_audit_trail.role_checkpoint", e))?;
        match row_opt {
            Some(r) => Ok(Some(pg_row_to_checkpoint(&r)?)),
            None => Ok(None),
        }
    }
}
