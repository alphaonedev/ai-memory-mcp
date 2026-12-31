// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9946 — PostgreSQL full-row paged reader and idempotent writer for
//! `archived_memories` migration.

use chrono::{DateTime, Utc};
use sqlx::Row;

use super::{PostgresStore, seal_content_for_insert, serialize_err, to_store_err};
use ai_memory_core::models::embedding_contract::{decode_embedding_blob, encode_embedding_blob};
use ai_memory_core::models::{Tier, field_names};
use ai_memory_sal::sal_portability::dto_pure::ArchivedMemoryRow;
use ai_memory_sal::{ArchiveImportOutcome, StoreError, StoreResult};

fn parse_rfc3339_utc(field: &str, id: &str, value: &str) -> StoreResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| StoreError::InvalidInput {
            detail: format!("archived memory {id}: invalid {field} RFC3339 '{value}': {e}"),
        })
}

fn parse_opt_rfc3339_utc(
    field: &str,
    id: &str,
    value: Option<&str>,
) -> StoreResult<Option<DateTime<Utc>>> {
    value.map(|s| parse_rfc3339_utc(field, id, s)).transpose()
}

/// Read one deterministic page of `archived_memories` ordered by
/// `(archived_at ASC, id ASC)`, optionally restricted to a single `namespace`.
pub(super) async fn export_archived_page_pg(
    store: &PostgresStore,
    namespace: Option<&str>,
    limit: usize,
    offset: usize,
) -> StoreResult<Vec<ArchivedMemoryRow>> {
    let limit_i = i64::try_from(limit).unwrap_or(i64::MAX);
    let offset_i = i64::try_from(offset).unwrap_or(i64::MAX);

    let rows = if let Some(ns) = namespace {
        sqlx::query(
            "SELECT * FROM archived_memories \
             WHERE namespace = $1 \
             ORDER BY archived_at ASC, id ASC \
             LIMIT $2 OFFSET $3",
        )
        .bind(ns)
        .bind(limit_i)
        .bind(offset_i)
        .fetch_all(&store.pool)
        .await
        .map_err(|e| to_store_err("export_archived_page (filtered)", e))?
    } else {
        sqlx::query(
            "SELECT * FROM archived_memories \
             ORDER BY archived_at ASC, id ASC \
             LIMIT $1 OFFSET $2",
        )
        .bind(limit_i)
        .bind(offset_i)
        .fetch_all(&store.pool)
        .await
        .map_err(|e| to_store_err("export_archived_page", e))?
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let memory = PostgresStore::row_to_memory(row)?;
        let archived_at: DateTime<Utc> = row
            .try_get(field_names::ARCHIVED_AT)
            .map_err(|e| to_store_err("export_archived_page archived_at", e))?;
        let archive_reason: String = row
            .try_get(field_names::ARCHIVE_REASON)
            .map_err(|e| to_store_err("export_archived_page archive_reason", e))?;
        let original_tier = row
            .try_get::<Option<String>, _>(
                ai_memory_sal::sal_portability::dto_pure::COL_ORIGINAL_TIER,
            )
            .unwrap_or(None)
            .and_then(|s| Tier::from_str(&s));
        let original_expires_at: Option<DateTime<Utc>> = row
            .try_get(ai_memory_sal::sal_portability::dto_pure::COL_ORIGINAL_EXPIRES_AT)
            .map_err(|e| to_store_err("export_archived_page original_expires_at", e))?;
        let emb_pg: Option<pgvector::Vector> = row
            .try_get("embedding")
            .map_err(|e| to_store_err("export_archived_page embedding", e))?;
        let embedding = emb_pg.map(|v| encode_embedding_blob(v.as_slice()));
        let embedding_dim: Option<i32> = row.try_get(field_names::EMBEDDING_DIM).unwrap_or(None);
        let embedding_space: Option<String> =
            row.try_get(field_names::EMBEDDING_SPACE).unwrap_or(None);
        let atomised_into: Option<i64> = row
            .try_get::<Option<i32>, _>(field_names::ATOMISED_INTO)
            .unwrap_or(None)
            .map(i64::from);
        let atom_of: Option<String> = row.try_get(field_names::ATOM_OF).unwrap_or(None);
        let mentioned_entity_id: Option<String> = row
            .try_get(field_names::MENTIONED_ENTITY_ID)
            .unwrap_or(None);
        let kind_provenance: Option<String> = row
            .try_get(ai_memory_core::models::memory::METADATA_KIND_PROVENANCE_KEY)
            .unwrap_or(None);

        out.push(ArchivedMemoryRow {
            memory,
            archived_at: ai_memory_core::validate::render_canonical_utc(archived_at),
            archive_reason,
            original_tier,
            original_expires_at: original_expires_at
                .map(ai_memory_core::validate::render_canonical_utc),
            embedding,
            embedding_dim,
            embedding_space,
            atomised_into,
            atom_of,
            mentioned_entity_id,
            kind_provenance,
        });
    }
    Ok(out)
}

/// Idempotently insert a batch of `ArchivedMemoryRow` into PostgreSQL
/// `archived_memories` inside a single transaction using `ON CONFLICT (id) DO
/// NOTHING`.
pub(super) async fn import_archived_pg(
    store: &PostgresStore,
    rows: &[ArchivedMemoryRow],
) -> StoreResult<ArchiveImportOutcome> {
    store.gate_record_stop().await?;
    if rows.is_empty() {
        return Ok(ArchiveImportOutcome::default());
    }

    let mut tx = store
        .pool
        .begin()
        .await
        .map_err(|e| to_store_err("begin import_archived tx", e))?;
    let pg_ra_rt = store.row_attest_runtime();
    if pg_ra_rt.is_some() {
        PostgresStore::mark_tx_row_attest_armed(&mut tx).await?;
    }
    let mut written = 0usize;
    let mut skipped = 0usize;

    for row in rows {
        let mem = &row.memory;
        let (content_to_store, encrypted_envelope) = seal_content_for_insert(&mut tx, mem).await?;

        let created_at = parse_rfc3339_utc(field_names::CREATED_AT, &mem.id, &mem.created_at)?;
        let updated_at = parse_rfc3339_utc(field_names::UPDATED_AT, &mem.id, &mem.updated_at)?;
        let last_accessed_at =
            parse_opt_rfc3339_utc("last_accessed_at", &mem.id, mem.last_accessed_at.as_deref())?;
        let expires_at =
            parse_opt_rfc3339_utc(field_names::EXPIRES_AT, &mem.id, mem.expires_at.as_deref())?;
        let archived_at = parse_rfc3339_utc(field_names::ARCHIVED_AT, &mem.id, &row.archived_at)?;
        let original_expires_at = parse_opt_rfc3339_utc(
            ai_memory_sal::sal_portability::dto_pure::COL_ORIGINAL_EXPIRES_AT,
            &mem.id,
            row.original_expires_at.as_deref(),
        )?;

        let (emb_pg, emb_dim): (Option<pgvector::Vector>, Option<i32>) = if let Some(bytes) =
            row.embedding.as_deref()
        {
            let floats = decode_embedding_blob(bytes).map_err(|e| StoreError::IntegrityFailed {
                detail: format!("archived memory {}: corrupt embedding blob: {e}", mem.id),
            })?;
            if floats.is_empty() {
                (None, row.embedding_dim)
            } else {
                let dim = row
                    .embedding_dim
                    .or_else(|| i32::try_from(floats.len()).ok());
                (Some(pgvector::Vector::from(floats)), dim)
            }
        } else {
            (None, row.embedding_dim)
        };

        let embedding_space = row
            .embedding_space
            .as_deref()
            .filter(|s| !s.trim().is_empty());

        let tags_json = serde_json::to_value(&mem.tags).map_err(|e| StoreError::InvalidInput {
            detail: format!("archived memory {}: serialize tags: {e}", mem.id),
        })?;
        let citations_json =
            serde_json::to_string(&mem.citations).map_err(|e| StoreError::InvalidInput {
                detail: format!("archived memory {}: serialize citations: {e}", mem.id),
            })?;
        let source_span_json = mem
            .source_span
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| StoreError::InvalidInput {
                detail: format!("archived memory {}: serialize source_span: {e}", mem.id),
            })?;
        let confidence_signals_json = mem
            .confidence_signals
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| StoreError::InvalidInput {
                detail: format!(
                    "archived memory {}: serialize confidence_signals: {e}",
                    mem.id
                ),
            })?;
        let atomised_into_i32 = row
            .atomised_into
            .map(|v| {
                i32::try_from(v).map_err(|e| StoreError::InvalidInput {
                    detail: format!(
                        "archived memory {}: atomised_into out of i32 range: {e}",
                        mem.id
                    ),
                })
            })
            .transpose()?;

        let res = sqlx::query(
            "INSERT INTO archived_memories (
                id, tier, namespace, title, content, tags, priority, confidence,
                source, access_count, created_at, updated_at, last_accessed_at,
                expires_at, archived_at, archive_reason, metadata,
                embedding, embedding_dim, embedding_space, original_tier,
                original_expires_at, reflection_depth, atomised_into, atom_of,
                memory_kind, entity_id, persona_version, citations, source_uri,
                source_span, confidence_source, confidence_signals,
                confidence_decayed_at, mentioned_entity_id, version,
                lifecycle_state, encrypted_envelope, kind_provenance,
                valid_from, valid_until, cid, authority_origin, falsifiers, review_due_at
            ) VALUES (
                $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,
                $18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,
                $33,$34,$35,$36,$37,$38,$39,$40,$41,$42,$43,$44,$45
            ) ON CONFLICT (id) DO NOTHING",
        )
        .bind(&mem.id)
        .bind(mem.tier.as_str())
        .bind(&mem.namespace)
        .bind(&mem.title)
        .bind(&content_to_store)
        .bind(&tags_json)
        .bind(mem.priority)
        .bind(mem.confidence)
        .bind(&mem.source)
        .bind(mem.access_count)
        .bind(created_at)
        .bind(updated_at)
        .bind(last_accessed_at)
        .bind(expires_at)
        .bind(archived_at)
        .bind(&row.archive_reason)
        .bind(&mem.metadata)
        .bind(emb_pg)
        .bind(emb_dim)
        .bind(embedding_space)
        .bind(row.original_tier.as_ref().map(Tier::as_str))
        .bind(original_expires_at)
        .bind(mem.reflection_depth)
        .bind(atomised_into_i32)
        .bind(&row.atom_of)
        .bind(mem.memory_kind.as_str())
        .bind(&mem.entity_id)
        .bind(mem.persona_version)
        .bind(&citations_json)
        .bind(&mem.source_uri)
        .bind(&source_span_json)
        .bind(mem.confidence_source.as_str())
        .bind(&confidence_signals_json)
        .bind(&mem.confidence_decayed_at)
        .bind(&row.mentioned_entity_id)
        .bind(mem.version)
        .bind(mem.lifecycle_state.as_str())
        .bind(&encrypted_envelope)
        .bind(&row.kind_provenance)
        .bind(&mem.valid_from)
        .bind(&mem.valid_until)
        .bind(&mem.cid)
        .bind(mem.authority_origin.as_str())
        .bind(
            serde_json::to_string(&mem.falsifiers).map_err(|e| StoreError::IntegrityFailed {
                detail: serialize_err(field_names::FALSIFIERS, e),
            })?,
        )
        .bind(ai_memory_core::models::review_due::read_review_due_at(
            &mem.metadata,
        ))
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err(&format!("import archived memory {}", mem.id), e))?;

        let affected = usize::try_from(res.rows_affected()).unwrap_or(0);
        if affected == 0 {
            skipped += 1;
        } else {
            if let Some(ref rt) = pg_ra_rt {
                super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_ARCHIVED_MEMORIES,
                    None,
                    &[&mem.id],
                )
                .await?;
            }
            written += affected;
        }
    }

    tx.commit()
        .await
        .map_err(|e| to_store_err("commit import_archived tx", e))?;
    Ok(ArchiveImportOutcome { written, skipped })
}

/// `#10392` / `#10639` — Read one deterministic page of PostgreSQL
/// `archived_memory_links` ordered by `(archived_at ASC, source_id ASC,
/// target_id ASC, relation ASC)`.
pub(super) async fn export_archived_links_page_pg(
    store: &PostgresStore,
    namespace: Option<&str>,
    limit: usize,
    offset: usize,
) -> StoreResult<Vec<ai_memory_sal::ArchivedMemoryLinkRow>> {
    let limit_i = i64::try_from(limit).unwrap_or(i64::MAX);
    let offset_i = i64::try_from(offset).unwrap_or(i64::MAX);

    let rows = if let Some(ns) = namespace {
        sqlx::query(
            "SELECT aml.source_id, aml.target_id, aml.relation, aml.created_at, \
                    aml.valid_from, aml.valid_until, aml.observed_by, aml.signature, \
                    aml.attest_level, aml.archived_at, aml.source_cid, aml.target_cid \
             FROM archived_memory_links aml \
             WHERE EXISTS ( \
                 SELECT 1 FROM archived_memories am \
                 WHERE (am.id = aml.source_id OR am.id = aml.target_id) AND am.namespace = $1 \
             ) OR EXISTS ( \
                 SELECT 1 FROM memories m \
                 WHERE (m.id = aml.source_id OR m.id = aml.target_id) AND m.namespace = $1 \
             ) \
             ORDER BY aml.archived_at ASC, aml.source_id ASC, aml.target_id ASC, aml.relation ASC \
             LIMIT $2 OFFSET $3",
        )
        .bind(ns)
        .bind(limit_i)
        .bind(offset_i)
        .fetch_all(&store.pool)
        .await
        .map_err(|e| to_store_err("export_archived_links_page (filtered)", e))?
    } else {
        sqlx::query(
            "SELECT source_id, target_id, relation, created_at, \
                    valid_from, valid_until, observed_by, signature, \
                    attest_level, archived_at, source_cid, target_cid \
             FROM archived_memory_links \
             ORDER BY archived_at ASC, source_id ASC, target_id ASC, relation ASC \
             LIMIT $1 OFFSET $2",
        )
        .bind(limit_i)
        .bind(offset_i)
        .fetch_all(&store.pool)
        .await
        .map_err(|e| to_store_err("export_archived_links_page", e))?
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let created_at: DateTime<Utc> = row
            .try_get(field_names::CREATED_AT)
            .map_err(|e| to_store_err("export_archived_links created_at", e))?;
        let valid_from: Option<DateTime<Utc>> = row
            .try_get(field_names::VALID_FROM)
            .map_err(|e| to_store_err("export_archived_links valid_from", e))?;
        let valid_until: Option<DateTime<Utc>> = row
            .try_get(field_names::VALID_UNTIL)
            .map_err(|e| to_store_err("export_archived_links valid_until", e))?;
        let archived_at: DateTime<Utc> = row
            .try_get(field_names::ARCHIVED_AT)
            .map_err(|e| to_store_err("export_archived_links archived_at", e))?;
        out.push(ai_memory_sal::ArchivedMemoryLinkRow {
            source_id: row
                .try_get("source_id")
                .map_err(|e| to_store_err("export_archived_links source_id", e))?,
            target_id: row
                .try_get("target_id")
                .map_err(|e| to_store_err("export_archived_links target_id", e))?,
            relation: row
                .try_get("relation")
                .map_err(|e| to_store_err("export_archived_links relation", e))?,
            created_at: created_at.to_rfc3339(),
            valid_from: valid_from.map(|dt| dt.to_rfc3339()),
            valid_until: valid_until.map(|dt| dt.to_rfc3339()),
            observed_by: row
                .try_get(field_names::OBSERVED_BY)
                .map_err(|e| to_store_err("export_archived_links observed_by", e))?,
            signature: row
                .try_get("signature")
                .map_err(|e| to_store_err("export_archived_links signature", e))?,
            attest_level: row
                .try_get(field_names::ATTEST_LEVEL)
                .map_err(|e| to_store_err("export_archived_links attest_level", e))?,
            archived_at: ai_memory_core::validate::render_canonical_utc(archived_at),
            source_cid: row
                .try_get(field_names::SOURCE_CID)
                .map_err(|e| to_store_err("export_archived_links source_cid", e))?,
            target_cid: row
                .try_get(field_names::TARGET_CID)
                .map_err(|e| to_store_err("export_archived_links target_cid", e))?,
        });
    }
    Ok(out)
}

/// `#10392` / `#10639` — Idempotently insert a batch of `ArchivedMemoryLinkRow`
/// into PostgreSQL `archived_memory_links` with row attestation (`#10040`).
pub(super) async fn import_archived_links_pg(
    store: &PostgresStore,
    rows: &[ai_memory_sal::ArchivedMemoryLinkRow],
) -> StoreResult<ArchiveImportOutcome> {
    store.gate_record_stop().await?;
    if rows.is_empty() {
        return Ok(ArchiveImportOutcome::default());
    }
    let mut tx = store
        .pool
        .begin()
        .await
        .map_err(|e| to_store_err("begin import_archived_links tx", e))?;
    let pg_ra_rt = store.row_attest_runtime();
    if pg_ra_rt.is_some() {
        PostgresStore::mark_tx_row_attest_armed(&mut tx).await?;
    }
    let mut written = 0usize;
    let mut skipped = 0usize;
    for row in rows {
        let key_desc = format!("{}->{}:{}", row.source_id, row.target_id, row.relation);
        let created_at = parse_rfc3339_utc(field_names::CREATED_AT, &key_desc, &row.created_at)?;
        let valid_from = parse_opt_rfc3339_utc(
            field_names::VALID_FROM,
            &key_desc,
            row.valid_from.as_deref(),
        )?;
        let valid_until = parse_opt_rfc3339_utc(
            field_names::VALID_UNTIL,
            &key_desc,
            row.valid_until.as_deref(),
        )?;
        let archived_at = parse_rfc3339_utc(field_names::ARCHIVED_AT, &key_desc, &row.archived_at)?;
        let res = sqlx::query(
            "INSERT INTO archived_memory_links ( \
                source_id, target_id, relation, created_at, \
                valid_from, valid_until, observed_by, signature, \
                attest_level, archived_at, source_cid, target_cid \
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
            ON CONFLICT (source_id, target_id, relation) DO NOTHING",
        )
        .bind(&row.source_id)
        .bind(&row.target_id)
        .bind(&row.relation)
        .bind(created_at)
        .bind(valid_from)
        .bind(valid_until)
        .bind(&row.observed_by)
        .bind(&row.signature)
        .bind(&row.attest_level)
        .bind(archived_at)
        .bind(&row.source_cid)
        .bind(&row.target_cid)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err(&format!("import archived link {key_desc}"), e))?;
        let affected = usize::try_from(res.rows_affected()).unwrap_or(0);
        if affected == 0 {
            skipped += 1;
        } else {
            if let Some(ref rt) = pg_ra_rt {
                super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    rt,
                    &mut tx,
                    super::row_attest_pg_helpers::TABLE_ARCHIVED_MEMORY_LINKS,
                    None,
                    &[&row.source_id, &row.target_id, &row.relation],
                )
                .await?;
            }
            written += affected;
        }
    }
    tx.commit()
        .await
        .map_err(|e| to_store_err("commit import_archived_links tx", e))?;
    Ok(ArchiveImportOutcome { written, skipped })
}
