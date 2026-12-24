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

        // Chain-consistency pre-flight against the current head INSIDE `tx`
        // (under the FOR UPDATE row lock when registered).
        let prior_lineage = Self::read_lineage_on(&mut *tx, agent_id).await?;
        let head = prior_lineage.last();
        match (head, record.reason) {
            (None, LineageReason::Genesis) => {}
            (None, _) => {
                return Err(invalid(format!(
                    "no lineage enrolled for '{agent_id}' — enroll a genesis record first"
                )));
            }
            (Some(_), LineageReason::Genesis) => {
                return Err(invalid(format!(
                    "lineage for '{agent_id}' already has a genesis record — append a \
                     rotation instead"
                )));
            }
            (Some((head_rec, _)), _) => {
                let head_hash =
                    head_rec
                        .record_hash()
                        .map_err(|e| StoreError::IntegrityFailed {
                            detail: format!("hash lineage head: {e:#}"),
                        })?;
                if record.epoch != head_rec.epoch + 1
                    || record.predecessor_pubkey_b64 != head_rec.successor_pubkey_b64
                    || record.prev_record_hash != head_hash
                {
                    return Err(invalid(format!(
                        "lineage record does not chain onto the current head for '{agent_id}' \
                         (epoch/predecessor/prev_record_hash mismatch) — {}",
                        ai_memory_core::models::vocab::SUCCESSION_ERR_NOT_HEAD
                    )));
                }
            }
        }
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
        sqlx::query(
            "INSERT INTO agent_lineage \
                (agent_id, epoch, reason, predecessor_pubkey, successor_pubkey, \
                 recovery_pubkey, not_before, prev_record_hash, signature, \
                 record_bytes, created_at, custody_class, suspected_compromise_from_seq, \
                 guardian_set_id, recovery_threshold) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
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
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            to_store_err(
                "append_lineage_record insert body (duplicate epoch is refused by the C5 PK)",
                e,
            )
        })?;

        // NHI-P0-2 (#10830) — stamp `revoked_at` + `compromised_from` on the
        // predecessor's `agent_pubkey_history` row in the same atomic tx.
        if record.reason == LineageReason::Revocation {
            let pred_canon = ai_memory_security::identity::keypair::canonical_public_base64(
                &record.predecessor_pubkey_b64,
            )
            .map_err(|e| StoreError::IntegrityFailed {
                detail: format!("canonicalize revoked predecessor pubkey: {e}"),
            })?;
            sqlx::query(
                "ALTER TABLE agent_pubkey_history \
                 ADD COLUMN IF NOT EXISTS revoked_at TEXT, \
                 ADD COLUMN IF NOT EXISTS compromised_from TEXT",
            )
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("ensure pubkey history revocation columns", e))?;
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
}
