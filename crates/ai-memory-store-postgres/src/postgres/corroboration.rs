// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10646` `G-03b` — PostgreSQL transactional twin of
//! [`crate::corroboration::corroborate_sqlite`].
//!
//! Lives in its own submodule so `src/store/postgres.rs` remains within its
//! `qual_10_module_size_ceiling` budget.
//!
//! # Parity contract with SQLite
//!
//! * Record-stop gated at brace depth 1 (`self.gate_record_stop().await?`, B7 &
//!   B9 compliant).
//! * Target row locked with `SELECT lifecycle_state, metadata FROM memories
//!   WHERE id = $1 FOR UPDATE` so concurrent corroborators serialize without
//!   lost updates (TOCTOU-free).
//! * Atomic `jsonb_set` preserves all unrelated metadata keys.
//! * Optional `source_memory_id` validates existence and upserts a `related_to`
//!   link (`ON CONFLICT DO NOTHING`) inside the same transaction.
//! * Appends one signed `memory.corroborated` audit row with the byte-identical
//!   canonical pre-image as SQLite via [`pg_append_signed_event_with_chain_in_tx`]
//!   and emits the pending audit anchor ONLY after COMMIT (`pg_commit_and_emit`,
//!   `#7241`).

use super::{
    PgSignedEventInsert, PostgresStore, pg_append_signed_event_with_chain_in_tx, pg_commit_and_emit,
};
use ai_memory_core::models::{AttestLevel, LifecycleState, MemoryLinkRelation};
use ai_memory_sal::sal_signals::{
    CorroborateInput, CorroborationError, CorroborationKeyBindings, CorroborationOutcome,
    CorroborationRecord, CorroborationSourceContext, ResolvedCorroborationConfig,
    collect_corroboration_author_identities, corroboration_audit_payload,
    corroboration_content_sha256, corroboration_now, extract_source_digests,
    lifecycle_allows_corroboration, normalize_model_family, pubkey_b64_sha256,
    validate_corroborate_input,
};
use serde_json::{Value, json};
use sqlx::Row as _;

impl PostgresStore {
    /// Atomically corroborate a memory on PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns a typed [`CorroborationError`] matching the SQLite twin
    /// verbatim.
    pub(super) async fn corroborate_memory_pg(
        &self,
        input: &CorroborateInput,
        policy: ResolvedCorroborationConfig,
    ) -> Result<CorroborationOutcome, CorroborationError> {
        self.gate_record_stop().await?;

        let (_validated_claimed_model, evidence) = validate_corroborate_input(input)?;
        let writer_id = input.writer_id.trim().to_string();
        let source_memory_id = input
            .source_memory_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let now_dt = corroboration_now();
        let now = now_dt.to_rfc3339();

        let mut tx = self
            .pool()
            .begin()
            .await
            .map_err(|e| CorroborationError::Storage(e.to_string()))?;

        let row = sqlx::query(
            "SELECT namespace, lifecycle_state, metadata, title, content, valid_from, valid_until, version, source_uri, citations \
             FROM memories WHERE id = $1 FOR UPDATE",
        )
        .bind(&input.memory_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| CorroborationError::Storage(e.to_string()))?;

        let Some(row) = row else {
            return Err(CorroborationError::MemoryNotFound);
        };

        let namespace: String = row.try_get(0).unwrap_or_default();
        let state_raw: String = row
            .try_get(1)
            .unwrap_or_else(|_| LifecycleState::Open.as_str().to_string());
        let meta_val: Value = row
            .try_get::<Option<Value>, _>(2)
            .ok()
            .flatten()
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({}));
        let title: String = row.try_get(3).unwrap_or_default();
        let content: String = row.try_get(4).unwrap_or_default();
        let valid_from: Option<String> = row.try_get(5).ok().flatten();
        let valid_until: Option<String> = row.try_get(6).ok().flatten();
        let version: i64 = row.try_get(7).unwrap_or(1);
        let target_source_uri: Option<String> = row.try_get(8).ok().flatten();
        let target_citations_raw: Option<String> = row.try_get(9).ok().flatten();

        // Enforce caller visibility BEFORE lifecycle or corroboration checks
        // so non-readable/private rows return 404 MemoryNotFound with zero
        // existence or lifecycle-state oracle.
        if !ai_memory_sal::sal_signals::caller_can_read_for_corroboration(
            &input.memory_id,
            &namespace,
            &meta_val,
            &writer_id,
            input.operator_endorsed,
        ) {
            return Err(CorroborationError::MemoryNotFound);
        }

        let state = LifecycleState::from_str(&state_raw).unwrap_or(LifecycleState::Open);
        if !lifecycle_allows_corroboration(state) {
            return Err(CorroborationError::MemoryNotCorroboratable { state });
        }

        let mut src_mem_source_uri: Option<String> = None;
        let mut src_mem_citations: Option<Vec<Value>> = None;
        if let Some(ref src_id) = source_memory_id {
            let src_row = sqlx::query(
                "SELECT namespace, metadata, source_uri, citations FROM memories WHERE id = $1",
            )
            .bind(src_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| CorroborationError::Storage(e.to_string()))?;
            let Some(src_row) = src_row else {
                return Err(CorroborationError::SourceMemoryNotFound);
            };
            let src_ns: String = src_row.try_get(0).unwrap_or_default();
            let src_meta: Value = src_row
                .try_get::<Option<Value>, _>(1)
                .ok()
                .flatten()
                .filter(Value::is_object)
                .unwrap_or_else(|| json!({}));
            if !ai_memory_sal::sal_signals::caller_can_read_for_corroboration(
                src_id,
                &src_ns,
                &src_meta,
                &writer_id,
                input.operator_endorsed,
            ) {
                return Err(CorroborationError::SourceMemoryNotFound);
            }
            src_mem_source_uri = src_row.try_get(2).ok().flatten();
            src_mem_citations = src_row
                .try_get::<Option<String>, _>(3)
                .ok()
                .flatten()
                .as_deref()
                .and_then(|raw| serde_json::from_str::<Vec<Value>>(raw).ok());
        }

        let author_id = meta_val
            .get(ai_memory_core::META_KEY_AGENT_ID)
            .and_then(Value::as_str)
            .map(str::to_string);
        let provenance_authors = collect_corroboration_author_identities(&meta_val);

        // #10830 (`STD2-NHI-P0-1`) — derive BOTH author and corroborator model
        // families strictly from per-agent `model_attestations` rows (never
        // trusting caller-supplied `input.model_family`, unattested
        // `metadata.model_family`, or a global `model_family` fallback).
        let attested_author_model: Option<String> = if let Some(aid) = author_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            sqlx::query_scalar::<_, String>(
                "SELECT model_family FROM model_attestations \
                 WHERE LOWER(agent_id) = LOWER($1) AND agent_id <> '' \
                 ORDER BY created_at DESC, id DESC LIMIT 1",
            )
            .bind(aid)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| CorroborationError::Storage(e.to_string()))?
            .as_deref()
            .and_then(normalize_model_family)
        } else {
            None
        };

        let attested_writer_model: Option<String> = sqlx::query_scalar::<_, String>(
            "SELECT model_family FROM model_attestations \
             WHERE LOWER(agent_id) = LOWER($1) AND agent_id <> '' \
             ORDER BY created_at DESC, id DESC LIMIT 1",
        )
        .bind(&writer_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| CorroborationError::Storage(e.to_string()))?
        .as_deref()
        .and_then(normalize_model_family);

        // #10830 (`STD2-NHI-P0-1`) — resolve active Ed25519 pubkey hashes for
        // writer, author/provenance authors, and prior corroborators inside
        // the `FOR UPDATE` transaction so two `agent_id`s sharing one key
        // cannot self- or duplicate-corroborate.
        let writer_pubkeys = resolve_agent_pubkey_hashes_pg(&mut tx, &writer_id).await?;
        let mut author_pubkeys = Vec::new();
        if let Some(aid) = author_id.as_deref() {
            extend_unique_hashes_pg(
                &mut author_pubkeys,
                resolve_agent_pubkey_hashes_pg(&mut tx, aid).await?,
            );
        }
        for pa in &provenance_authors {
            extend_unique_hashes_pg(
                &mut author_pubkeys,
                resolve_agent_pubkey_hashes_pg(&mut tx, pa).await?,
            );
        }

        let has_unresolved_contradictions: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                SELECT 1 \
                FROM memory_links ml \
                JOIN memories other \
                  ON other.id = CASE WHEN ml.source_id = $1 THEN ml.target_id ELSE ml.source_id END \
                WHERE (ml.source_id = $1 OR ml.target_id = $1) \
                  AND ml.relation = $2 \
                  AND (ml.valid_until IS NULL OR ml.valid_until > $3) \
                  AND other.lifecycle_state NOT IN ('tombstoned', 'quarantined', 'contaminated') \
            )",
        )
        .bind(&input.memory_id)
        .bind(MemoryLinkRelation::Contradicts.as_str())
        .bind(now_dt)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| CorroborationError::Storage(e.to_string()))?;

        let current_sha = corroboration_content_sha256(
            &title,
            &content,
            valid_from.as_deref(),
            valid_until.as_deref(),
        );
        let next_version = version.saturating_add(1);

        let target_citations = target_citations_raw
            .as_deref()
            .and_then(|raw| serde_json::from_str::<Vec<Value>>(raw).ok());
        let (_target_uri, author_source_digests) = extract_source_digests(
            target_source_uri.as_deref(),
            target_citations.as_deref(),
            None,
        );
        let (corrob_primary_uri, corrob_source_digests) = extract_source_digests(
            src_mem_source_uri.as_deref(),
            src_mem_citations.as_deref(),
            evidence.as_deref(),
        );
        let source_ctx = CorroborationSourceContext {
            source_uri: corrob_primary_uri,
            source_digests: corrob_source_digests,
        };

        let mut record = CorroborationRecord::from_metadata_bound_with_sources(
            &meta_val,
            policy,
            attested_author_model.as_deref(),
            Some(&current_sha),
            has_unresolved_contradictions,
            &author_source_digests,
        );
        let mut prior_writer_pubkeys = Vec::new();
        for prior_w in &record.distinct_writers {
            if author_id
                .as_deref()
                .is_some_and(|a| a.trim().eq_ignore_ascii_case(prior_w.trim()))
            {
                continue;
            }
            extend_unique_hashes_pg(
                &mut prior_writer_pubkeys,
                resolve_agent_pubkey_hashes_pg(&mut tx, prior_w).await?,
            );
        }
        let key_bindings = CorroborationKeyBindings {
            writer_pubkeys: &writer_pubkeys,
            author_pubkeys: &author_pubkeys,
            prior_writer_pubkeys: &prior_writer_pubkeys,
        };
        let (previous_status, new_status) = record.apply_with_sources(
            author_id.as_deref(),
            &provenance_authors,
            key_bindings,
            &writer_id,
            attested_writer_model.clone(),
            evidence,
            source_memory_id.clone(),
            input.operator_endorsed,
            now.clone(),
            has_unresolved_contradictions,
            Some(current_sha),
            Some(next_version),
            &source_ctx,
        )?;

        let record_val = serde_json::to_value(&record)
            .map_err(|e| CorroborationError::Storage(e.to_string()))?;

        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_mem = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx)
                .await
                .map_err(|e| CorroborationError::Storage(e.to_string()))?;
            super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[&input.memory_id],
            )
            .await
            .map_err(|e| CorroborationError::Storage(e.to_string()))?
        } else {
            None
        };
        let updated = sqlx::query(
            "UPDATE memories SET \
             metadata = jsonb_set(\
               CASE WHEN jsonb_typeof(metadata) = 'object' \
                    THEN metadata ELSE '{}'::jsonb END, \
               '{corroboration}', $1::jsonb, true\
             ), \
             updated_at = $2, \
             version = version + 1 \
             WHERE id = $3",
        )
        .bind(&record_val)
        .bind(now_dt)
        .bind(&input.memory_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| CorroborationError::Storage(e.to_string()))?
        .rows_affected();

        if updated == 0 {
            return Err(CorroborationError::MemoryNotFound);
        }
        if let Some(ref rt) = pg_ra_rt {
            super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_mem,
                &[&input.memory_id],
            )
            .await
            .map_err(|e| CorroborationError::Storage(e.to_string()))?;
        }

        if let Some(ref src_id) = source_memory_id {
            let link_ins = sqlx::query(
                "INSERT INTO memory_links \
                 (source_id, target_id, relation, created_at, observed_by, attest_level, valid_from) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (source_id, target_id, relation) DO NOTHING",
            )
            .bind(src_id)
            .bind(&input.memory_id)
            .bind(MemoryLinkRelation::RelatedTo.as_str())
            .bind(now_dt)
            .bind(&writer_id)
            .bind(AttestLevel::Unsigned.as_str())
            .bind(now_dt)
            .execute(&mut *tx)
            .await
            .map_err(|e| CorroborationError::Storage(e.to_string()))?
            .rows_affected();
            if link_ins > 0
                && let Some(ref rt) = pg_ra_rt
            {
                super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
                    None,
                    &[
                        src_id.as_str(),
                        input.memory_id.as_str(),
                        MemoryLinkRelation::RelatedTo.as_str(),
                    ],
                )
                .await
                .map_err(|e| CorroborationError::Storage(e.to_string()))?;
            }
        }

        let payload = corroboration_audit_payload(
            &input.memory_id,
            &writer_id,
            previous_status,
            &record,
            attested_writer_model.as_deref(),
            source_memory_id.as_deref(),
            input.operator_endorsed,
            &now,
        )?;
        let kind = ai_memory_security::signed_events::event_types::MEMORY_CORROBORATED;
        let cause = ai_memory_security::signed_events::compute_cause_hash(
            &writer_id,
            kind,
            &input.memory_id,
            &writer_id,
        );
        let event = ai_memory_security::signed_events::with_daemon_signature(
            ai_memory_security::signed_events::payload_hash(&payload),
            writer_id,
            kind.to_string(),
            now,
            Some(&cause),
        );
        let anchor = pg_append_signed_event_with_chain_in_tx(
            &mut tx,
            PgSignedEventInsert {
                id: &event.id,
                agent_id: &event.agent_id,
                event_type: &event.event_type,
                payload_hash: &event.payload_hash,
                signature: event.signature.as_deref(),
                attest_level: &event.attest_level,
                timestamp: now_dt,
                cause_hash: event.cause_hash.as_deref(),
            },
        )
        .await
        .map_err(|e| CorroborationError::Storage(e.to_string()))?;

        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| CorroborationError::Storage(e.to_string()))?;

        Ok(CorroborationOutcome {
            memory_id: input.memory_id.clone(),
            previous_status,
            status: new_status,
            promoted: new_status > previous_status,
            record,
        })
    }
}

fn extend_unique_hashes_pg(dst: &mut Vec<String>, src: Vec<String>) {
    for h in src {
        if !h.is_empty() && !dst.iter().any(|existing| existing.eq_ignore_ascii_case(&h)) {
            dst.push(h);
        }
    }
}

/// Resolve SHA-256 hashes of all currently active Ed25519 public keys bound to
/// `agent_id` on PostgreSQL across `agent_pubkey_history` (open versions) and
/// the `_agents` registration row (`metadata.agent_pubkey`).
async fn resolve_agent_pubkey_hashes_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    agent_id: &str,
) -> Result<Vec<String>, CorroborationError> {
    let trimmed = agent_id.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut hashes = Vec::new();
    let mut push_pubkey = |raw: &str| {
        let canonical = ai_memory_security::identity::keypair::canonical_public_base64(raw)
            .unwrap_or_else(|_| raw.trim().to_string());
        if !canonical.is_empty() {
            let h = pubkey_b64_sha256(&canonical);
            if !hashes.iter().any(|e: &String| e.eq_ignore_ascii_case(&h)) {
                hashes.push(h);
            }
        }
    };

    let hist_keys: Vec<String> = sqlx::query_scalar(
        "SELECT pubkey_b64 FROM agent_pubkey_history \
         WHERE LOWER(agent_id) = LOWER($1)",
    )
    .bind(trimmed)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| CorroborationError::Storage(e.to_string()))?;
    for pk in hist_keys {
        push_pubkey(&pk);
    }

    let reg_title = ai_memory_core::models::agent_registration_title(trimmed);
    let flat_meta: Option<Value> = sqlx::query_scalar(
        "SELECT metadata FROM memories \
         WHERE namespace = $1 AND LOWER(title) = LOWER($2) LIMIT 1",
    )
    .bind(ai_memory_core::models::AGENTS_NAMESPACE)
    .bind(&reg_title)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| CorroborationError::Storage(e.to_string()))?;
    if let Some(meta) = flat_meta
        && let Some(pk) = meta
            .get(ai_memory_core::models::field_names::AGENT_PUBKEY)
            .and_then(Value::as_str)
    {
        push_pubkey(pk);
    }

    Ok(hashes)
}
