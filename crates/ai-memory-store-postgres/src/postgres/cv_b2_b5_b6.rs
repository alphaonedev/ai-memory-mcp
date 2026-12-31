// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `v112` (#10765, #10806) — PostgreSQL parity implementation for
//! `CV-B2` (`memory_payloads` 1:1 `BYTEA` sidecar + validation/orphan triggers
//! + `#10040` attestation fold), `CV-B5` (append-only
//! `sovereign_clearance_grants` + single-use `sovereign_clearance_consumptions`
//! + monotonic `sovereign_class` downgrade trigger), and `CV-B6` (forward-only
//! append rollback cloning `v1` → new `v3` row with `M-15` refusal).

use std::collections::{HashMap, HashSet};

use sqlx::Row as _;
use uuid::Uuid;

use ai_memory_core::models::payload_encoding::{
    MemoryPayload, PAYLOAD_DIGEST_LEN, PayloadEncoding, verify_payload_digest,
};
use ai_memory_core::models::sovereign_class::ClassificationLevel;
use ai_memory_core::models::verifier_kind::{QuorumProfile, VerifierKind};
use ai_memory_core::models::write_clock::WriteClock;
use ai_memory_sal::sal_v110::{
    COL_PAYLOAD_BLAKE3_DIGEST, COL_PAYLOAD_ENCODING, COL_SOVEREIGN_CLASS, COL_VERIFIER_KIND,
    COL_VERIFIER_MODEL_FAMILY, MemoryPayloadRecord, RollbackDecision, SkillEvolutionTarget,
    SkillOutcomeSample, SkillRollbackPersistence, build_memory_payload_record,
    compute_payload_attest_fold, evaluate_skill_rollback,
};
use ai_memory_sal::{StoreError, StoreResult};

/// Canonical PostgreSQL `v112` DDL twin (`migrations/postgres/0068_v112_cv_b2_b5_b6_storage.sql`).
pub const MIGRATION_V112_POSTGRES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0068_v112_cv_b2_b5_b6_storage.sql"
));

/// Canonical PostgreSQL `v113` DDL twin (`migrations/postgres/0069_v113_review_due_at.sql`).
pub const MIGRATION_V113_POSTGRES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/postgres/0069_v113_review_due_at.sql"
));

pub(super) const SQL_SELECT_MEMORY_OWNER_AGENT_ID: &str =
    "SELECT metadata->>'agent_id' FROM memories WHERE id = $1";

const ERR_READ_VERIFIER_KIND: &str = "read verifier_kind";

/// Apply schema migration `v112` on PostgreSQL (additive, idempotent).
///
/// # Errors
/// Propagates any `sqlx` transaction or DDL error.
pub(super) async fn migrate_v112(pool: &sqlx::PgPool) -> StoreResult<()> {
    debug_assert!(MIGRATION_V112_POSTGRES.contains(COL_PAYLOAD_ENCODING));
    debug_assert!(MIGRATION_V112_POSTGRES.contains(COL_PAYLOAD_BLAKE3_DIGEST));
    debug_assert!(MIGRATION_V112_POSTGRES.contains(COL_SOVEREIGN_CLASS));
    debug_assert!(MIGRATION_V112_POSTGRES.contains(COL_VERIFIER_KIND));
    debug_assert!(MIGRATION_V112_POSTGRES.contains(COL_VERIFIER_MODEL_FAMILY));

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| super::to_store_err("begin v112 cv_b2_b5_b6 migration tx", e))?;
    sqlx::raw_sql(MIGRATION_V112_POSTGRES)
        .execute(&mut *tx)
        .await
        .map_err(|e| super::to_store_err("apply v112 cv_b2_b5_b6 migration", e))?;
    super::record_schema_version(&mut tx, 112).await?;
    tx.commit()
        .await
        .map_err(|e| super::to_store_err("commit v112 migration", e))?;
    tracing::info!(
        target: super::TRACE_TARGET,
        "schema migration v112 applied (CV-B2 memory_payloads, CV-B5 sovereign_class trigger, CV-B6 skills/skill_outcomes)"
    );
    Ok(())
}

/// Apply schema migration `v113` on PostgreSQL (`#10817` `memories.review_due_at`
/// + partial index + lockstep sync triggers + `raw_f32_le` trigger update).
///
/// # Errors
/// Propagates any `sqlx` transaction or DDL error.
pub(super) async fn migrate_v113(pool: &sqlx::PgPool) -> StoreResult<()> {
    debug_assert!(MIGRATION_V113_POSTGRES.contains("review_due_at"));
    debug_assert!(MIGRATION_V113_POSTGRES.contains("idx_memories_review_due_at"));
    debug_assert!(MIGRATION_V113_POSTGRES.contains(PayloadEncoding::RawF32Le.as_str()));

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| super::to_store_err("begin v113 review_due_at migration tx", e))?;
    sqlx::raw_sql(MIGRATION_V113_POSTGRES)
        .execute(&mut *tx)
        .await
        .map_err(|e| super::to_store_err("apply v113 review_due_at migration", e))?;
    super::record_schema_version(&mut tx, 113).await?;
    tx.commit()
        .await
        .map_err(|e| super::to_store_err("commit v113 migration", e))?;
    tracing::info!(
        target: super::TRACE_TARGET,
        "schema migration v113 applied (#10817 memories.review_due_at + #10765 raw_f32_le)"
    );
    Ok(())
}

impl super::PostgresStore {
    /// Persist a typed [`MemoryPayload`] and its `v110` metadata onto PostgreSQL
    /// (`CV-B2`), returning the record including its `#10040` attestation fold.
    ///
    /// # Errors
    /// Propagates record-stop refusal, encoding, missing-row, trigger-validation,
    /// or `sqlx` errors.
    pub async fn store_memory_payload(
        &self,
        memory_id: &str,
        payload: &MemoryPayload,
        sovereign_class: ClassificationLevel,
        verifier_kind: Option<VerifierKind>,
        verifier_model_family: Option<&str>,
    ) -> StoreResult<MemoryPayloadRecord> {
        self.gate_record_stop().await?;
        let rec = build_memory_payload_record(
            memory_id,
            payload,
            sovereign_class,
            verifier_kind,
            verifier_model_family,
        )
        .map_err(|e| StoreError::InvalidInput {
            detail: e.to_string(),
        })?;
        let vk_i16 = rec.verifier_kind.map(|k| i16::from(k.as_byte()));

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| super::to_store_err("begin store_memory_payload tx", e))?;

        if rec.sidecar_bytes.is_none() {
            sqlx::query("DELETE FROM memory_payloads WHERE memory_id = $1")
                .bind(memory_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| super::to_store_err("clear stale memory_payloads row", e))?;
        }

        // APPEND-ONLY-SANCTIONED (#1823 G6 / #10765) — attaches typed
        // `memory_payloads` sidecar + projection columns to an existing row.
        let res = sqlx::query(
            "UPDATE memories SET \
                 content = $1, \
                 payload_encoding = $2, \
                 payload_blake3_digest = $3, \
                 sovereign_class = $4, \
                 verifier_kind = $5, \
                 verifier_model_family = $6 \
             WHERE id = $7",
        )
        .bind(&rec.content_projection)
        .bind(rec.payload_encoding.as_str())
        .bind(rec.payload_blake3_digest.as_slice())
        .bind(rec.sovereign_class.as_str())
        .bind(vk_i16)
        .bind(&rec.verifier_model_family)
        .bind(memory_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| super::to_store_err("update memories v110 payload columns", e))?;
        if res.rows_affected() == 0 {
            return Err(StoreError::NotFound {
                id: memory_id.to_string(),
            });
        }

        if let Some(ref bytes) = rec.sidecar_bytes {
            sqlx::query(
                "INSERT INTO memory_payloads (memory_id, payload_bytes) VALUES ($1, $2) \
                 ON CONFLICT(memory_id) DO UPDATE SET payload_bytes = EXCLUDED.payload_bytes",
            )
            .bind(memory_id)
            .bind(bytes.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(|e| super::to_store_err("upsert memory_payloads row", e))?;
        }

        tx.commit()
            .await
            .map_err(|e| super::to_store_err("commit store_memory_payload tx", e))?;
        Ok(rec)
    }

    /// Record an append-only, single-use dual-operator clearance grant in
    /// PostgreSQL (`CV-B5`).
    ///
    /// Requires two distinct enrolled operator Ed25519 `verify_strict`
    /// signatures over the canonical `(grant_id, memory_id, target_class,
    /// audit_event_id)` preimage (`W2R2-S3`).
    ///
    /// # Errors
    /// Fails closed on record-stop, blank fields, duplicate/unenrolled keys, or
    /// invalid Ed25519 signatures.
    pub async fn record_clearance_grant(
        &self,
        grant_id: &str,
        memory_id: &str,
        target_class: ClassificationLevel,
        audit_event_id: &str,
        auth: &ai_memory_sal::sal_v110::ClearanceGrantAuthorization<'_>,
    ) -> StoreResult<()> {
        self.gate_record_stop().await?;
        ai_memory_sal::sal_v110::verify_clearance_grant_signatures(
            grant_id,
            memory_id,
            target_class,
            audit_event_id,
            auth,
        )
        .map_err(|msg| StoreError::InvalidInput {
            detail: msg.to_string(),
        })?;
        let now = WriteClock::now()
            .map_err(|e| StoreError::InvalidInput {
                detail: e.to_string(),
            })?
            .canonical();
        sqlx::query(
            "INSERT INTO sovereign_clearance_grants \
                 (id, memory_id, target_class, op1_pubkey, op2_pubkey, audit_event_id, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(grant_id)
        .bind(memory_id)
        .bind(target_class.as_str())
        .bind(auth.op1_pubkey)
        .bind(auth.op2_pubkey)
        .bind(audit_event_id.trim())
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| super::to_store_err("insert sovereign_clearance_grants row", e))?;
        Ok(())
    }

    /// Append a `D7` outcome row into PostgreSQL `skill_outcomes` (`CV-B6`).
    ///
    /// # Errors
    /// Propagates record-stop refusal or `sqlx` constraint/foreign-key errors.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_skill_outcome(
        &self,
        outcome_id: &str,
        skill_id: &str,
        skill_version: i64,
        sample: &SkillOutcomeSample,
        metric_ref: &str,
        model_generation: &str,
        suite_tag: i64,
        signature: Option<&[u8]>,
    ) -> StoreResult<()> {
        self.record_skill_outcome_at(
            outcome_id,
            skill_id,
            skill_version,
            sample,
            metric_ref,
            model_generation,
            suite_tag,
            signature,
            None,
        )
        .await
    }

    /// Append a `D7` outcome row with an explicit signed `created_at` RFC3339 timestamp (`W3-S1/C1`).
    ///
    /// # Errors
    /// Propagates record-stop refusal or `sqlx` constraint/foreign-key errors.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_skill_outcome_at(
        &self,
        outcome_id: &str,
        skill_id: &str,
        skill_version: i64,
        sample: &SkillOutcomeSample,
        metric_ref: &str,
        model_generation: &str,
        suite_tag: i64,
        signature: Option<&[u8]>,
        created_at: Option<&str>,
    ) -> StoreResult<()> {
        self.gate_record_stop().await?;
        let now = match created_at {
            Some(ts) => ts.to_string(),
            None => WriteClock::now()
                .map_err(|e| StoreError::InvalidInput {
                    detail: e.to_string(),
                })?
                .canonical(),
        };
        sqlx::query(
            "INSERT INTO skill_outcomes \
                 (id, skill_id, skill_version, verifier_kind, pass, metric_ref, \
                  score_delta_fixed, model_family, family_attested, verifier_pubkey, \
                  model_generation, suite_tag, signature, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        )
        .bind(outcome_id)
        .bind(skill_id)
        .bind(skill_version)
        .bind(i16::from(sample.verifier_kind.as_byte()))
        .bind(i16::from(sample.pass))
        .bind(metric_ref)
        .bind(sample.score_delta_fixed)
        .bind(sample.model_family.as_deref())
        .bind(i16::from(sample.family_attested))
        .bind(sample.verifier_pubkey.as_slice())
        .bind(model_generation)
        .bind(suite_tag)
        .bind(signature)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| super::to_store_err("insert skill_outcomes row", e))?;
        Ok(())
    }

    /// Forward-only append rollback cloning `v1` → new `v3` row on PostgreSQL (`CV-B6`).
    ///
    /// # Errors
    /// Propagates record-stop refusal or `sqlx` transaction/integrity errors.
    pub async fn append_skill_rollback_v3(
        &self,
        namespace: &str,
        name: &str,
        profile: QuorumProfile,
        now_epoch_secs: u64,
        cooldown_secs: u64,
        clamp_abs_fixed: i64,
    ) -> StoreResult<SkillRollbackPersistence> {
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| super::to_store_err("begin append_skill_rollback_v3 tx", e))?;
        super::skills_http_2804::pg_acquire_skill_lifecycle_lock(&mut tx, namespace, name).await?;

        let head = sqlx::query(
            "SELECT id, operator_signed, quarantined_until \
             FROM skills \
             WHERE namespace = $1 AND name = $2 AND superseded_by IS NULL \
             ORDER BY created_at DESC, id DESC \
             LIMIT 1 FOR UPDATE",
        )
        .bind(namespace)
        .bind(name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| super::to_store_err("select current skill head", e))?;

        let Some(h) = head else {
            return Ok(SkillRollbackPersistence::Refused(
                RollbackDecision::NoRollbackTarget,
            ));
        };
        let head_id: String = h
            .try_get(0)
            .map_err(|e| super::to_store_err("read head id", e))?;
        let operator_signed: bool = h
            .try_get::<i16, _>(1)
            .map_err(|e| super::to_store_err("read operator_signed", e))?
            != 0;
        let quarantined_until: Option<u64> = h
            .try_get::<Option<i64>, _>(2)
            .map_err(|e| super::to_store_err("read quarantined_until", e))?
            .and_then(|v| u64::try_from(v).ok());

        let mut visited = HashSet::new();
        visited.insert(head_id.clone());
        let mut cursor = head_id.clone();
        let rollback_target_id = loop {
            let prev_opt: Option<(String, Option<String>)> = sqlx::query_as(
                "SELECT id, rollback_of FROM skills \
                 WHERE superseded_by = $1 \
                 ORDER BY created_at DESC, id DESC \
                 LIMIT 1",
            )
            .bind(&cursor)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| super::to_store_err("select skill predecessor", e))?;
            let Some((prev_id, rollback_of)) = prev_opt else {
                break None;
            };
            if !visited.insert(prev_id.clone()) {
                break None;
            }
            if rollback_of.is_none() {
                break Some(prev_id);
            }
            cursor = prev_id;
        };

        let outcome_rows = sqlx::query(
            "SELECT verifier_kind, model_family, verifier_pubkey, family_attested, \
                    pass, score_delta_fixed \
             FROM skill_outcomes \
             WHERE skill_id = $1 \
             ORDER BY created_at ASC, id ASC",
        )
        .bind(&head_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| super::to_store_err("select skill_outcomes", e))?;

        let mut samples = Vec::with_capacity(outcome_rows.len());
        for row in outcome_rows {
            let vk_i16: i16 = row
                .try_get(0)
                .map_err(|e| super::to_store_err(ERR_READ_VERIFIER_KIND, e))?;
            let vk_byte = u8::try_from(vk_i16).map_err(|_| StoreError::IntegrityFailed {
                detail: format!("skill_outcomes.verifier_kind out of range: {vk_i16}"),
            })?;
            let verifier_kind =
                VerifierKind::from_byte(vk_byte).map_err(|e| StoreError::IntegrityFailed {
                    detail: e.to_string(),
                })?;
            samples.push(SkillOutcomeSample {
                verifier_kind,
                model_family: row
                    .try_get(1)
                    .map_err(|e| super::to_store_err("read model_family", e))?,
                verifier_pubkey: row
                    .try_get(2)
                    .map_err(|e| super::to_store_err("read verifier_pubkey", e))?,
                family_attested: row
                    .try_get::<i16, _>(3)
                    .map_err(|e| super::to_store_err("read family_attested", e))?
                    != 0,
                pass: row
                    .try_get::<i16, _>(4)
                    .map_err(|e| super::to_store_err("read pass", e))?
                    != 0,
                score_delta_fixed: row
                    .try_get(5)
                    .map_err(|e| super::to_store_err("read score_delta_fixed", e))?,
            });
        }

        let decision = evaluate_skill_rollback(
            &SkillEvolutionTarget {
                current_skill_id: head_id.clone(),
                rollback_target_id,
                operator_signed,
                quarantined_until_epoch_secs: quarantined_until,
            },
            &samples,
            profile,
            now_epoch_secs,
            cooldown_secs,
            clamp_abs_fixed,
        );

        let RollbackDecision::EligibleForwardAppend {
            rollback_of,
            independent_count,
            negative_count,
            net_delta_fixed,
            quarantine_until_epoch_secs,
            ..
        } = decision
        else {
            return Ok(SkillRollbackPersistence::Refused(decision));
        };

        let new_id = Uuid::new_v4().to_string();
        let created_at = i64::try_from(now_epoch_secs).unwrap_or(i64::MAX);
        let q_until = i64::try_from(quarantine_until_epoch_secs).unwrap_or(i64::MAX);

        let inserted = sqlx::query(
            "INSERT INTO skills \
                 (id, namespace, name, description, license, compatibility, \
                  allowed_tools, metadata, body_blob, digest, signature, \
                  signing_agent, created_at, superseded_by, rollback_of, \
                  operator_signed, quarantined_until) \
             SELECT $1, namespace, name, description, license, compatibility, \
                    allowed_tools, metadata, body_blob, digest, signature, \
                    signing_agent, $2, NULL, id, operator_signed, $3 \
             FROM skills WHERE id = $4",
        )
        .bind(&new_id)
        .bind(created_at)
        .bind(q_until)
        .bind(&rollback_of)
        .execute(&mut *tx)
        .await
        .map_err(|e| super::to_store_err("insert rollback skill v3 row", e))?;
        if inserted.rows_affected() == 0 {
            return Err(StoreError::NotFound { id: rollback_of });
        }

        sqlx::query(
            "INSERT INTO skill_resources \
                 (skill_id, resource_path, resource_kind, content_blob, digest, signature) \
             SELECT $1, resource_path, resource_kind, content_blob, digest, signature \
             FROM skill_resources WHERE skill_id = $2",
        )
        .bind(&new_id)
        .bind(&rollback_of)
        .execute(&mut *tx)
        .await
        .map_err(|e| super::to_store_err("copy skill_resources to v3", e))?;

        sqlx::query("UPDATE skills SET superseded_by = $1 WHERE id = $2")
            .bind(&new_id)
            .bind(&head_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| super::to_store_err("advance v2 superseded_by to v3", e))?;

        tx.commit()
            .await
            .map_err(|e| super::to_store_err("commit append_skill_rollback_v3 tx", e))?;

        Ok(SkillRollbackPersistence::RolledBack {
            new_skill_id: new_id,
            rollback_of,
            prior_head_id: head_id,
            independent_count,
            negative_count,
            net_delta_fixed,
            quarantine_until_epoch_secs,
        })
    }

    /// Load and BLAKE3-verify a typed [`MemoryPayload`] via this store handle.
    ///
    /// # Errors
    /// Propagates `sqlx`, decode, non-canonical classification, or digest-verification errors.
    pub async fn load_memory_payload_pg(
        &self,
        memory_id: &str,
    ) -> StoreResult<Option<(MemoryPayload, MemoryPayloadRecord)>> {
        load_memory_payload(&self.pool, memory_id).await
    }

    /// Look up persisted `(sovereign_class, persisted_explicit)` for `memory_id` (`CV-B5`).
    ///
    /// # Errors
    /// Propagates `sqlx` query errors.
    pub async fn memory_sovereign_classification(
        &self,
        memory_id: &str,
    ) -> StoreResult<(ClassificationLevel, bool)> {
        let row: Option<(String, bool)> = sqlx::query_as(
            "SELECT sovereign_class, payload_blake3_digest IS NOT NULL \
             FROM memories WHERE id = $1",
        )
        .bind(memory_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| super::to_store_err("select memory sovereign_class", e))?;
        let Some((raw_class, has_digest)) = row else {
            return Ok((ClassificationLevel::Restricted, false));
        };
        let class = ClassificationLevel::from_str_fail_closed(&raw_class);
        let explicit = has_digest || class != ClassificationLevel::Restricted;
        Ok((class, explicit))
    }

    /// Batch lookup of persisted `(sovereign_class, persisted_explicit)` for a
    /// slice of memory IDs (`CV-B5`) in ONE single `WHERE id = ANY($1)` query.
    ///
    /// Short-circuits to an empty map without touching PostgreSQL when `ids` is
    /// empty. Missing IDs are absent from the returned map; callers treat absent
    /// keys as `(ClassificationLevel::Restricted, false)` matching
    /// [`Self::memory_sovereign_classification`].
    ///
    /// # Errors
    /// Propagates `sqlx` query errors.
    pub async fn memory_sovereign_classifications_batch(
        &self,
        ids: &[String],
    ) -> StoreResult<HashMap<String, (ClassificationLevel, bool)>> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows: Vec<(String, String, bool)> = sqlx::query_as(
            "SELECT id, sovereign_class, payload_blake3_digest IS NOT NULL \
             FROM memories WHERE id = ANY($1)",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| super::to_store_err("batch select memory sovereign_class", e))?;
        let mut out = HashMap::with_capacity(rows.len());
        for (id, raw_class, has_digest) in rows {
            let class = ClassificationLevel::from_str_fail_closed(&raw_class);
            let explicit = has_digest || class != ClassificationLevel::Restricted;
            out.insert(id, (class, explicit));
        }
        Ok(out)
    }

    /// Look up `metadata->>'agent_id'` for fail-closed `CV-B2` owner checks.
    /// Returns `Ok(None)` when the memory row does not exist.
    ///
    /// # Errors
    /// Propagates `sqlx` query errors.
    pub async fn memory_owner_agent_id(
        &self,
        memory_id: &str,
    ) -> StoreResult<Option<Option<String>>> {
        let row: Option<(Option<String>,)> = sqlx::query_as(SQL_SELECT_MEMORY_OWNER_AGENT_ID)
            .bind(memory_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| super::to_store_err("select memory owner agent_id", e))?;
        Ok(row.map(|(owner,)| owner))
    }

    /// Look up `memories.lifecycle_state` on PostgreSQL (`W3-R2-C-M1`).
    ///
    /// # Errors
    /// Propagates `sqlx` query errors.
    pub async fn memory_lifecycle_state(&self, memory_id: &str) -> StoreResult<Option<String>> {
        sqlx::query_scalar(super::merge_barrier_9147::SQL_LIFECYCLE_BY_ID)
            .bind(memory_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| super::to_store_err("select memory lifecycle_state", e))
    }

    /// Check server-side `model_attestations` for `model_family` (`W3-S1/C1`).
    ///
    /// # Errors
    /// Propagates database probe errors.
    pub async fn model_family_is_attested(&self, model_family: &str) -> StoreResult<bool> {
        self.pg_model_family_row_exists(model_family)
            .await
            .map_err(|e| StoreError::BackendUnavailable {
                backend: "postgres".to_string(),
                detail: e.to_string(),
                sqlstate: None,
            })
    }

    /// Verify that `skill_id` belongs to `(namespace, name)` before rollback (`W3-S1/C1`).
    ///
    /// # Errors
    /// Propagates `sqlx` query errors.
    pub async fn skill_matches_lineage(
        &self,
        skill_id: &str,
        namespace: &str,
        name: &str,
    ) -> StoreResult<bool> {
        let found: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM skills WHERE id = $1 AND namespace = $2 AND name = $3 LIMIT 1",
        )
        .bind(skill_id)
        .bind(namespace)
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| super::to_store_err("check skill lineage match", e))?;
        Ok(found.is_some())
    }
}

/// Load and BLAKE3-verify a typed [`MemoryPayload`] from PostgreSQL (`CV-B2`).
///
/// # Errors
/// Propagates `sqlx`, decode, non-canonical classification, or digest-verification errors.
pub async fn load_memory_payload(
    pool: &sqlx::PgPool,
    memory_id: &str,
) -> StoreResult<Option<(MemoryPayload, MemoryPayloadRecord)>> {
    let row = sqlx::query(
        "SELECT m.content, m.payload_encoding, m.payload_blake3_digest, \
                m.sovereign_class, m.verifier_kind, m.verifier_model_family, \
                p.payload_bytes \
         FROM memories m \
         LEFT JOIN memory_payloads p ON p.memory_id = m.id \
         WHERE m.id = $1",
    )
    .bind(memory_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| super::to_store_err("load v110 memory payload", e))?;

    let Some(r) = row else {
        return Ok(None);
    };

    let content: String = r
        .try_get(0)
        .map_err(|e| super::to_store_err("read payload content", e))?;
    let enc_raw: String = r
        .try_get(1)
        .map_err(|e| super::to_store_err("read payload_encoding", e))?;
    let digest_opt: Option<Vec<u8>> = r
        .try_get(2)
        .map_err(|e| super::to_store_err("read payload_blake3_digest", e))?;
    let class_raw: String = r
        .try_get(3)
        .map_err(|e| super::to_store_err("read sovereign_class", e))?;
    let vk_opt: Option<i16> = r
        .try_get(4)
        .map_err(|e| super::to_store_err(ERR_READ_VERIFIER_KIND, e))?;
    let family_opt: Option<String> = r
        .try_get(5)
        .map_err(|e| super::to_store_err("read verifier_model_family", e))?;
    let sidecar_opt: Option<Vec<u8>> = r
        .try_get(6)
        .map_err(|e| super::to_store_err("read payload_bytes", e))?;

    let encoding =
        PayloadEncoding::from_str_strict(&enc_raw).map_err(|e| StoreError::IntegrityFailed {
            detail: e.to_string(),
        })?;
    let sovereign_class = ClassificationLevel::from_str_canonical(&class_raw).map_err(|e| {
        StoreError::IntegrityFailed {
            detail: e.to_string(),
        }
    })?;
    let verifier_kind = match vk_opt {
        None => None,
        Some(v) => {
            let b = u8::try_from(v).map_err(|_| StoreError::IntegrityFailed {
                detail: format!("verifier_kind out of u8 range: {v}"),
            })?;
            Some(
                VerifierKind::from_byte(b).map_err(|e| StoreError::IntegrityFailed {
                    detail: e.to_string(),
                })?,
            )
        }
    };

    let payload = match encoding {
        PayloadEncoding::Utf8Text => MemoryPayload::Text(content.clone()),
        PayloadEncoding::TypedJson => {
            let bytes = sidecar_opt
                .clone()
                .ok_or_else(|| StoreError::IntegrityFailed {
                    detail: ai_memory_sal::sal_v110::missing_sidecar_error(memory_id),
                })?;
            let val: serde_json::Value =
                serde_json::from_slice(&bytes).map_err(|e| StoreError::IntegrityFailed {
                    detail: format!("invalid typed_json sidecar: {e}"),
                })?;
            MemoryPayload::TypedJson(val)
        }
        PayloadEncoding::StructuredCbor => {
            let bytes = sidecar_opt
                .clone()
                .ok_or_else(|| StoreError::IntegrityFailed {
                    detail: ai_memory_sal::sal_v110::missing_sidecar_error(memory_id),
                })?;
            MemoryPayload::StructuredCbor(bytes)
        }
        PayloadEncoding::BinaryBlob => {
            let bytes = sidecar_opt
                .clone()
                .ok_or_else(|| StoreError::IntegrityFailed {
                    detail: ai_memory_sal::sal_v110::missing_sidecar_error(memory_id),
                })?;
            MemoryPayload::BinaryBlob(bytes)
        }
        other if other.is_tensor_encoding() => {
            let bytes = sidecar_opt
                .clone()
                .ok_or_else(|| StoreError::IntegrityFailed {
                    detail: ai_memory_sal::sal_v110::missing_sidecar_error(memory_id),
                })?;
            MemoryPayload::from_tensor_bytes(other, bytes).map_err(|e| {
                StoreError::IntegrityFailed {
                    detail: e.to_string(),
                }
            })?
        }
        other => {
            return Err(StoreError::IntegrityFailed {
                detail: format!("unsupported sidecar payload encoding: {}", other.as_str()),
            });
        }
    };

    let digest: [u8; PAYLOAD_DIGEST_LEN] = match digest_opt {
        Some(bytes) => {
            let arr: [u8; PAYLOAD_DIGEST_LEN] =
                bytes.try_into().map_err(|_| StoreError::IntegrityFailed {
                    detail: "stored payload_blake3_digest is not 32 bytes".to_string(),
                })?;
            verify_payload_digest(&payload, &arr).map_err(|e| StoreError::IntegrityFailed {
                detail: e.to_string(),
            })?;
            arr
        }
        None => payload
            .blake3_digest()
            .map_err(|e| StoreError::IntegrityFailed {
                detail: e.to_string(),
            })?,
    };
    let attestation_fold = compute_payload_attest_fold(encoding, &digest);
    Ok(Some((
        payload,
        MemoryPayloadRecord {
            memory_id: memory_id.to_string(),
            payload_encoding: encoding,
            payload_blake3_digest: digest,
            attestation_fold,
            sovereign_class,
            verifier_kind,
            verifier_model_family: family_opt,
            content_projection: content,
            sidecar_bytes: sidecar_opt,
        },
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pg_v112_sql_has_full_sqlite_parity_invariants() {
        let sql = MIGRATION_V112_POSTGRES;
        // CV-B2 additive columns & 1:1 BYTEA sidecar (no content rewrite).
        for needle in [
            "ADD COLUMN IF NOT EXISTS payload_encoding TEXT NOT NULL DEFAULT 'utf8_text'",
            "ADD COLUMN IF NOT EXISTS payload_blake3_digest BYTEA",
            "ADD COLUMN IF NOT EXISTS sovereign_class TEXT NOT NULL DEFAULT 'restricted'",
            "ADD COLUMN IF NOT EXISTS verifier_kind SMALLINT",
            "ADD COLUMN IF NOT EXISTS verifier_model_family TEXT",
            "CREATE TABLE IF NOT EXISTS memory_payloads",
            "payload_bytes BYTEA NOT NULL",
            "ON DELETE CASCADE",
            "memories_v112_validate_insert",
            "memories_v112_validate_update",
            "memories_payload_encoding_no_sidecar_orphan_v112",
            "memory_payloads_v112_validate_insert",
            "memory_payloads_v112_validate_update",
            // CV-B5 monotonic trigger + append-only/single-use clearance grant.
            "CREATE TABLE IF NOT EXISTS sovereign_clearance_grants",
            "sovereign_clearance_grants_no_update_v112",
            "sovereign_clearance_grants_no_delete_v112",
            "CREATE TABLE IF NOT EXISTS sovereign_clearance_consumptions",
            "sovereign_clearance_consumptions_no_update_v112",
            "sovereign_clearance_consumptions_no_delete_v112",
            "memories_sovereign_class_consume_grant_v112",
            "CHECK (length(trim(audit_event_id)) > 0)",
            "CHECK (op1_pubkey <> op2_pubkey)",
            "memories_sovereign_class_monotonic_v112",
            "sovereign_class downgrade refused without dual-operator clearance grant",
            // CV-B6 parity skills (incl. v82 retire columns) + append-only skill_outcomes.
            "CREATE TABLE IF NOT EXISTS skills",
            "rollback_of",
            "operator_signed",
            "quarantined_until",
            "retired_at",
            "retired_by",
            "retire_reason",
            "CREATE TABLE IF NOT EXISTS skill_outcomes",
            "REFERENCES skills(id) ON DELETE RESTRICT",
            "score_delta_fixed BIGINT NOT NULL",
            "skill_outcomes_no_update_v112",
            "skill_outcomes_no_delete_v112",
        ] {
            assert!(sql.contains(needle), "missing PG v112 parity DDL: {needle}");
        }
        // Must NEVER drop or alter `memories.content`.
        assert!(!sql.contains("ALTER COLUMN content"));
        assert!(!sql.contains("DROP COLUMN content"));
    }

    #[test]
    fn pg_and_sqlite_share_identical_v112_schema_version_and_evaluator() {
        assert_eq!(super::super::CURRENT_SCHEMA_VERSION, 113);
        let locked = SkillEvolutionTarget {
            current_skill_id: "sk-v2".to_string(),
            rollback_target_id: Some("sk-v1".to_string()),
            operator_signed: true,
            quarantined_until_epoch_secs: None,
        };
        assert_eq!(
            evaluate_skill_rollback(
                &locked,
                &[],
                QuorumProfile::HardEnforced,
                1_000,
                3_600,
                10_000
            ),
            RollbackDecision::ProtectedConstitutional
        );
    }
}
