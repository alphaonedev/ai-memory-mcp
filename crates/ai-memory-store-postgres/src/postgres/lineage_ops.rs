// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    // ----- v0.9.0 G13 (#1828) — identity lineage (postgres twins) ------
    // Mirrors the sqlite SSOT (`crate::storage::append_lineage_record`
    // et al.) so both backends produce IDENTICAL verdicts (K3 parity):
    // same pre-flight refusals, same single-transaction C4 atom (body
    // INSERT + flat-pubkey sync + in-tx `signed_events` witness via
    // `pg_append_signed_event_with_chain_in_tx` — NEVER the deferred
    // drainer), same C5 composite-PK duplicate-epoch refusal.

    pub(super) async fn append_lineage_record_inner(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        record: &ai_memory_security::identity::lineage::LineageRecord,
        signature: &[u8],
    ) -> StoreResult<()> {
        self.gate_record_stop().await?;
        use ai_memory_core::models::AGENTS_NAMESPACE;
        use ai_memory_security::identity::lineage::{LineageReason, verify_succession};

        let invalid = |detail: String| StoreError::InvalidInput { detail };
        if record.agent_id != agent_id {
            return Err(invalid(format!(
                "lineage record agent_id '{}' does not match '{agent_id}'",
                record.agent_id
            )));
        }
        // v1.0.0 #1831 (G17) — recovery records ARE now mintable on postgres too
        // (K3 parity with the sqlite SSOT `crate::storage::append_lineage_record`):
        // authorized by an M-of-N guardian quorum (verified below via
        // `verify_recovery_record`) instead of a single predecessor signature.
        // v1.0.0 #1949 — CODE refuse-guard: the OSS build STRUCTURALLY
        // REFUSES to mint any non-`software-file` custody class
        // (fail-closed BEFORE any write). Identical to the sqlite SSOT.
        record
            .custody_class
            .ensure_oss_mintable()
            .map_err(|e| invalid(e.to_string()))?;
        let record_bytes = record
            .canonical_bytes()
            .map_err(|e| StoreError::IntegrityFailed {
                detail: format!("encode lineage record: {e:#}"),
            })?;
        let witness_hash =
            record
                .witness_payload_hash()
                .map_err(|e| StoreError::IntegrityFailed {
                    detail: format!("hash lineage witness payload: {e:#}"),
                })?;
        let title = ai_memory_core::models::agent_registration_title(agent_id);

        // C4 / #10141: open the transaction and acquire the per-agent
        // `_agents` FOR UPDATE row lock BEFORE reading the lineage head so
        // concurrent writers serialize cleanly and losers receive
        // `StoreError::InvalidInput` rather than a raw 23505 PK error.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("append_lineage_record begin tx", e))?;
        let existing: Option<(serde_json::Value, chrono::DateTime<Utc>)> = sqlx::query_as(
            "SELECT metadata, created_at FROM memories WHERE namespace = $1 AND title = $2 FOR UPDATE",
        )
        .bind(AGENTS_NAMESPACE)
        .bind(&title)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("read agent metadata for lineage append", e))?;

        // Chain-consistency, genesis self-anchoring, and monotonic `not_before`
        // pre-flight against the current head INSIDE `tx` (under the FOR UPDATE
        // row lock when registered).
        let prior_lineage = Self::read_lineage_on(&mut *tx, agent_id).await?;
        let head = prior_lineage.last().map(|(r, _)| r);
        ai_memory_sal::sal_attest::validate_lineage_record_against_head(agent_id, record, head)
            .map_err(invalid)?;
        let Some((mut meta, created_at)) = existing else {
            return Err(agent_not_registered_for_bind(agent_id));
        };
        let flat_pubkey = meta
            .get(field_names::AGENT_PUBKEY)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);

        // Never persist a record the walk would reject. Recovery (#1831 G17) is
        // authorized by the M-of-N guardian quorum; every other reason is a
        // single predecessor signature. Runs inside `tx` under FOR UPDATE.
        if record.reason == LineageReason::Recovery {
            let prior_witnesses = Self::lineage_witness_hashes_on(&mut *tx, agent_id).await?;
            let policy = ai_memory_security::identity::lineage::RecoveryPolicy::from_env()
                .ok_or_else(|| {
                    invalid(
                        "cannot mint a recovery record — no recovery guardians enrolled \
                     (set AI_MEMORY_RECOVERY_GUARDIAN_PUBKEYS)"
                            .to_string(),
                    )
                })?;
            // #10159 (S-F1): verify the entire prior chain into `VerifiedLineage`
            // before trusting any committed quorum from storage. Mirror the
            // SQLite SSOT (`storage::recovery_rebind`): after `revoke_agent_pubkey`
            // clears `metadata.agent_pubkey`, fall back to the latest closed
            // `agent_pubkey_history` row so the revoked head still verifies.
            let bound = match flat_pubkey.as_deref() {
                Some(active) => Some(active.to_string()),
                None => sqlx::query_scalar::<_, String>(
                    "SELECT pubkey_b64 FROM agent_pubkey_history \
                     WHERE agent_id = $1 AND superseded_at IS NOT NULL \
                     ORDER BY version DESC LIMIT 1",
                )
                .bind(agent_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| to_store_err("recovery prior closed pubkey", e))?,
            };
            let verified = ai_memory_security::identity::lineage::verify_lineage_with_recovery(
                &prior_lineage,
                &prior_witnesses,
                bound.as_deref(),
                Some(&policy),
            )
            .map_err(|e| {
                invalid(format!(
                    "refusing recovery on unverified lineage chain: {e}"
                ))
            })?;
            // #10112 R-2: prior verified lineage record's committed quorum rules.
            let (committed_gid, committed_thr) =
                ai_memory_sal::sal_attest::resolve_committed_quorum(&verified, &policy)
                    .map_err(|e| invalid(format!("{e:#}")))?;
            if record.guardian_set_id.as_deref() != Some(committed_gid.as_slice())
                || record.recovery_threshold != Some(committed_thr)
            {
                return Err(invalid(
                    ai_memory_sal::sal_attest::REFUSE_RECOVERY_QUORUM_DRIFT.to_string(),
                ));
            }
            ai_memory_security::identity::lineage::verify_recovery_record(
                record, signature, &policy,
            )
            .map_err(|e| {
                invalid(format!(
                    "refusing to persist unverifiable recovery record: {e}"
                ))
            })?;
            // #10112 (C-F2 / R-13): unarmed PG stores persist quorum-verified
            // `Recovery` records; armed PG stores refuse preflight with a
            // PG-accurate named refusal (zero writes).
            if self.pg_row_attestations_armed_on(&mut *tx).await? {
                return Err(StoreError::UnsupportedCapability {
                    capability: ai_memory_sal::sal_attest::REFUSE_PG_RECOVERY_ARMED_UNSUPPORTED
                        .to_string(),
                });
            }
        } else {
            let predecessor = ai_memory_security::identity::keypair::decode_public_base64(
                &record.predecessor_pubkey_b64,
            )
            .map_err(|e| invalid(format!("lineage predecessor pubkey: {e:#}")))?;
            verify_succession(record, signature, &predecessor).map_err(|e| {
                invalid(format!(
                    "refusing to persist unverifiable lineage record: {e}"
                ))
            })?;
        }

        // Stamp after serialization; history refuses backward/equal clocks.
        let now = Utc::now();
        let now_rfc = now.to_rfc3339();
        let created_at_rfc = created_at.to_rfc3339();
        let proof = if record.reason == LineageReason::Recovery {
            ai_memory_security::identity::pubkey_bind::PossessionProof::from_verified_guardian_recovery(
                agent_id,
                &record.predecessor_pubkey_b64,
                &record.successor_pubkey_b64,
            )
        } else {
            ai_memory_security::identity::pubkey_bind::PossessionProof::from_verified_lineage_succession(
                agent_id,
                &record.predecessor_pubkey_b64,
                &record.successor_pubkey_b64,
            )
        }
        .map_err(|e| invalid(format!("canonicalize lineage binding: {e}")))?;
        let successor_pubkey = ai_memory_security::identity::keypair::canonical_public_base64(
            &record.successor_pubkey_b64,
        )
        .map_err(|e| invalid(format!("canonicalize lineage successor: {e:#}")))?;
        let flat_bound_at = meta.get(META_PUBKEY_BOUND_AT).cloned();
        let key_sync = self
            .append_pubkey_version_tx(
                &mut tx,
                agent_id,
                &successor_pubkey,
                flat_pubkey.as_deref(),
                flat_bound_at.as_ref(),
                Some(created_at_rfc.as_str()),
                &proof,
                &now_rfc,
            )
            .await?;

        let epoch_i64 = i64::try_from(record.epoch)
            .map_err(|_| invalid("lineage epoch exceeds i64".to_string()))?;
        let from_seq_i64 = record
            .suspected_compromise_from_seq
            .map(|s| i64::try_from(s).unwrap_or(i64::MAX));
        // v1.0.0 #1831 (G17) — committed recovery trust anchor (NULL on
        // every non-recovery record).
        let recovery_threshold_i64 = record
            .recovery_threshold
            .map(|m| i64::try_from(m).unwrap_or(i64::MAX));
        let suite_i32 = i32::try_from(record.suite_id)
            .map_err(|_| invalid("lineage suite_id exceeds i32".to_string()))?;
        sqlx::query(
            "INSERT INTO agent_lineage \
                (agent_id, epoch, reason, predecessor_pubkey, successor_pubkey, \
                 recovery_pubkey, not_before, prev_record_hash, signature, \
                 record_bytes, created_at, custody_class, suspected_compromise_from_seq, \
                 guardian_set_id, recovery_threshold, suite_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
        )
        .bind(&record.agent_id)
        .bind(epoch_i64)
        .bind(record.reason.as_str())
        .bind(&record.predecessor_pubkey_b64)
        .bind(&record.successor_pubkey_b64)
        .bind(&record.recovery_pubkey_b64)
        .bind(&record.not_before)
        .bind(&record.prev_record_hash)
        .bind(signature)
        .bind(&record_bytes)
        .bind(&now_rfc)
        .bind(record.custody_class.as_str())
        .bind(from_seq_i64)
        .bind(&record.guardian_set_id)
        .bind(recovery_threshold_i64)
        .bind(suite_i32)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            to_store_err(
                "append_lineage_record insert body (duplicate epoch is refused by the C5 PK)",
                e,
            )
        })?;

        // NHI-P0-2 (#10830) — stamp `revoked_at` + `compromised_from` on the
        // predecessor's `agent_pubkey_history` row in the same atomic tx
        // (columns are ensured at connect time under the bootstrap advisory lock).
        let pg_ra_rt = self.row_attest_runtime();
        if record.reason == LineageReason::Revocation {
            let ra_old_pkh = if pg_ra_rt.is_some() {
                Self::mark_tx_row_attest_armed(&mut tx).await?;
                row_attest_pg_helpers::read_pg_rows_by_col_eq_in_tx(
                    &mut tx,
                    row_attest_pg_helpers::TABLE_AGENT_PUBKEY_HISTORY,
                    "agent_id",
                    agent_id,
                )
                .await?
            } else {
                Vec::new()
            };
            let pred_canon = ai_memory_security::identity::keypair::canonical_public_base64(
                &record.predecessor_pubkey_b64,
            )
            .map_err(|e| StoreError::IntegrityFailed {
                detail: format!("canonicalize revoked predecessor pubkey: {e}"),
            })?;
            sqlx::query(
                "UPDATE agent_pubkey_history \
                 SET revoked_at = COALESCE(revoked_at, $3), \
                     compromised_from = COALESCE(compromised_from, $4), \
                     superseded_at = COALESCE(superseded_at, $3) \
                 WHERE agent_id = $1 AND pubkey_b64 = $2",
            )
            .bind(agent_id)
            .bind(&pred_canon)
            .bind(&now_rfc)
            .bind(&record.not_before)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("stamp revoked_at on agent_pubkey_history", e))?;
            if let Some(ref rt) = pg_ra_rt {
                let new_pkh = row_attest_pg_helpers::read_pg_rows_by_col_eq_in_tx(
                    &mut tx,
                    row_attest_pg_helpers::TABLE_AGENT_PUBKEY_HISTORY,
                    "agent_id",
                    agent_id,
                )
                .await?;
                row_attest_pg_helpers::attest_pg_diff_in_tx(
                    rt,
                    &mut tx,
                    row_attest_pg_helpers::TABLE_AGENT_PUBKEY_HISTORY,
                    ra_old_pkh,
                    new_pkh,
                )
                .await?;
            }
        }

        // #10196/#10197: update the flat `_agents` row ONLY when the key
        // actually changed (`LineageKeySync::KeyWritten(cap)`). Same-key
        // genesis / self-succession (`KeyUnchanged`) records the lineage row
        // and leaves `_agents` (`write_signature`, `attest_level`, `updated_at`,
        // `pubkey_bound_at`) and `memory_revisions` untouched.
        match key_sync {
            ai_memory_security::identity::pubkey_bind::LineageKeySync::KeyWritten(_write_cap) => {
                if let Some(obj) = meta.as_object_mut() {
                    obj.insert(
                        field_names::AGENT_PUBKEY.to_string(),
                        serde_json::Value::String(successor_pubkey),
                    );
                    obj.insert(
                        META_PUBKEY_BOUND_AT.to_string(),
                        serde_json::Value::String(now_rfc.clone()),
                    );
                }
                ai_memory_sal::sal_types::downgrade_registration_attestation(&mut meta);
                let content =
                    serde_json::to_string(&meta).map_err(|e| StoreError::IntegrityFailed {
                        detail: format!("serialize agent metadata for lineage append: {e}"),
                    })?;

                let ra_old_mem = if pg_ra_rt.is_some() {
                    Self::mark_tx_row_attest_armed(&mut tx).await?;
                    row_attest_pg_helpers::read_pg_memory_by_ns_title_in_tx(
                        &mut tx,
                        AGENTS_NAMESPACE,
                        &title,
                    )
                    .await?
                } else {
                    None
                };
                // APPEND-ONLY-SANCTIONED (#1823 G6) — COW SUPERSEDE: the flat
                // agent_pubkey sync rewrites the registration row's content in
                // the SAME tx as the lineage body + witness (C4/C6 — the
                // untouched attest_write gate keeps reading this key).
                sqlx::query(
                    "UPDATE memories SET metadata = $3, content = $4, updated_at = $5::timestamptz,
                            -- #8907 — a rewritten document drops its old vector.
                            embedding = CASE WHEN content IS DISTINCT FROM $4 THEN NULL ELSE embedding END,
                            embedding_space = CASE WHEN content IS DISTINCT FROM $4 THEN NULL ELSE embedding_space END
                     WHERE namespace = $1 AND title = $2",
                )
                .bind(AGENTS_NAMESPACE)
                .bind(&title)
                .bind(&meta)
                .bind(&content)
                .bind(&now_rfc)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err(ai_memory_core::models::layer_consts::BIND_AGENT_PUBKEY_ACTION, e))?;
                if let Some(ref rt) = pg_ra_rt {
                    let new_mem = row_attest_pg_helpers::read_pg_memory_by_ns_title_in_tx(
                        &mut tx,
                        AGENTS_NAMESPACE,
                        &title,
                    )
                    .await?;
                    row_attest_pg_helpers::attest_pg_diff_in_tx(
                        rt,
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORIES,
                        ra_old_mem.into_iter().collect(),
                        new_mem.into_iter().collect(),
                    )
                    .await?;
                }
                if ai_memory_security::config::append_only_enabled() {
                    let (mid,): (String,) = sqlx::query_as(SQL_SELECT_ID_BY_NS_TITLE)
                        .bind(AGENTS_NAMESPACE)
                        .bind(&title)
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(|e| to_store_err(CTX_READ_AGENT_ID_FOR_LEAF, e))?;
                    pg_emit_revision_leaf_if_enabled(
                        &mut tx,
                        &mid,
                        ai_memory_security::revisions::RecordKind::Supersede,
                        None,
                        AGENTS_NAMESPACE,
                        None,
                        &now_rfc,
                    )
                    .await
                    .map_err(|e| to_store_err(CTX_APPEND_SUPERSEDE_LEAF, e))?;
                }
            }
            ai_memory_security::identity::pubkey_bind::LineageKeySync::KeyUnchanged(_) => {}
        }

        // C1/C3 witness — the IN-TX signed_events append (clone of the
        // capture_turn_idempotent contract; never the deferred drainer).
        let witness_id = uuid::Uuid::new_v4().to_string();
        let reason = record.reason;
        let event_type = match reason {
            LineageReason::Genesis => {
                ai_memory_security::signed_events::event_types::IDENTITY_LINEAGE_GENESIS
            }
            LineageReason::Rotation => {
                ai_memory_security::signed_events::event_types::IDENTITY_LINEAGE_SUCCESSION
            }
            LineageReason::Recovery => {
                ai_memory_security::signed_events::event_types::IDENTITY_LINEAGE_RECOVERY
            }
            LineageReason::Revocation => {
                ai_memory_security::signed_events::event_types::IDENTITY_LINEAGE_REVOCATION
            }
        };
        let anchor = pg_append_signed_event_with_chain_in_tx(
            &mut tx,
            PgSignedEventInsert {
                id: &witness_id,
                agent_id,
                event_type,
                payload_hash: &witness_hash,
                signature: Some(signature),
                attest_level: ai_memory_core::models::AttestLevel::LineageSigned.as_str(),
                timestamp: now,
                cause_hash: None,
            },
        )
        .await
        .map_err(|e| to_store_err("append_lineage_record witness", e))?;

        crate::postgres::pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("append_lineage_record commit tx", e))?;
        Ok(())
    }

    /// `#10830` (`NHI-P1-6`) — list signed `agent_lineage` records created at
    /// or after `since` (ordered `(agent_id ASC, epoch ASC)`).
    pub(super) async fn list_lineage_records_since_inner(
        &self,
        since: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<ai_memory_security::identity::lineage::WireLineageRecord>> {
        use ai_memory_security::identity::lineage::{
            CustodyClass, LineageReason, LineageRecord, WireLineageRecord,
        };
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows: Vec<(
            String,
            i64,
            String,
            String,
            String,
            Option<String>,
            String,
            Vec<u8>,
            Vec<u8>,
            Option<String>,
            Option<i64>,
            Option<Vec<u8>>,
            Option<i64>,
            Option<String>,
            i32,
        )> = sqlx::query_as(
            "SELECT agent_id, epoch, reason, predecessor_pubkey, successor_pubkey, \
                    recovery_pubkey, not_before, prev_record_hash, signature, \
                    custody_class, suspected_compromise_from_seq, \
                    guardian_set_id, recovery_threshold, created_at, COALESCE(suite_id, 0) \
             FROM agent_lineage \
             WHERE ($1::text IS NULL OR created_at >= $1) \
             ORDER BY agent_id ASC, epoch ASC \
             LIMIT $2",
        )
        .bind(since)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("list_lineage_records_since", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for (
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
        ) in rows
        {
            let reason =
                LineageReason::from_str(&reason).ok_or_else(|| StoreError::IntegrityFailed {
                    detail: format!("invalid stored lineage reason '{reason}' for agent '{aid}'"),
                })?;
            let epoch = u64::try_from(epoch).map_err(|_| StoreError::IntegrityFailed {
                detail: format!("negative lineage epoch for '{aid}'"),
            })?;
            let suite_id = u64::try_from(suite_id).map_err(|_| StoreError::IntegrityFailed {
                detail: format!("negative lineage suite_id for '{aid}'"),
            })?;
            let custody_class = CustodyClass::from_stored(custody.as_deref()).ok_or_else(|| {
                StoreError::IntegrityFailed {
                    detail: format!(
                        "invalid stored lineage custody_class '{}' for agent '{aid}'",
                        custody.as_deref().unwrap_or("")
                    ),
                }
            })?;
            let record = LineageRecord {
                agent_id: aid,
                epoch,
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
            out.push(WireLineageRecord::from_record(&record, &sig, created_at));
        }
        Ok(out)
    }

    /// `#10830` (`NHI-P1-6`) — verify and apply one federated signed
    /// `agent_lineage` record on Postgres (full parity with SQLite
    /// `apply_inbound_lineage_record`).
    pub(super) async fn apply_inbound_lineage_record_inner(
        &self,
        ctx: &CallerContext,
        wire: &ai_memory_security::identity::lineage::WireLineageRecord,
    ) -> StoreResult<ai_memory_security::identity::lineage::InboundLineageOutcome> {
        use ai_memory_core::models::AGENTS_NAMESPACE;
        use ai_memory_security::identity::lineage::{InboundLineageOutcome, LineageReason};

        self.gate_record_stop().await?;
        let (record, signature) = match wire.to_record() {
            Ok(v) => v,
            Err(e) => return Ok(InboundLineageOutcome::Rejected(e.to_string())),
        };
        if let Err(e) = ai_memory_core::validate::validate_agent_id(&record.agent_id) {
            return Ok(InboundLineageOutcome::Rejected(format!(
                "invalid lineage agent_id: {e}"
            )));
        }
        let existing = Self::read_lineage_on(&self.pool, &record.agent_id).await?;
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
        let title = ai_memory_core::models::agent_registration_title(&record.agent_id);
        let agent_row: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT metadata->>'agent_pubkey' FROM memories \
             WHERE namespace = $1 AND title = $2",
        )
        .bind(AGENTS_NAMESPACE)
        .bind(&title)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| to_store_err("apply_inbound_lineage_record probe _agents", e))?;
        let Some((bound_pubkey,)) = agent_row else {
            return Ok(InboundLineageOutcome::DeferredUnregistered);
        };
        if record.reason == LineageReason::Genesis {
            let succ_vk = match ai_memory_security::identity::keypair::decode_public_base64(
                &record.successor_pubkey_b64,
            ) {
                Ok(vk) => vk,
                Err(e) => {
                    return Ok(InboundLineageOutcome::Rejected(format!(
                        "invalid genesis successor pubkey: {e}"
                    )));
                }
            };
            let mut anchored = false;
            if let Some(bound_b64) = bound_pubkey.as_deref() {
                match ai_memory_security::identity::keypair::decode_public_base64(bound_b64) {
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
            if let Some(enrolled_vk) =
                ai_memory_security::identity::verify::lookup_peer_public_key(&record.agent_id)
            {
                if enrolled_vk.to_bytes() != succ_vk.to_bytes() {
                    return Ok(InboundLineageOutcome::Rejected(format!(
                        "federated genesis for '{}' does not match enrolled peer public key",
                        record.agent_id
                    )));
                }
                anchored = true;
            }
            // #10830 (`NHI-P1-6` / `#3464`) — fail closed on unanchored TOFU
            // genesis over federation.
            if !anchored {
                return Ok(InboundLineageOutcome::Rejected(format!(
                    "federated genesis for '{}' refused: no local trust anchor \
                     (neither bound agent_pubkey nor enrolled peer public key)",
                    record.agent_id
                )));
            }
        }
        match self
            .append_lineage_record_inner(ctx, &record.agent_id, &record, &signature)
            .await
        {
            Ok(()) => Ok(InboundLineageOutcome::Applied),
            Err(StoreError::InvalidInput { detail }) => Ok(InboundLineageOutcome::Rejected(detail)),
            Err(StoreError::UnsupportedCapability { capability }) => {
                Ok(InboundLineageOutcome::Rejected(capability))
            }
            Err(e) => Err(e),
        }
    }
}
