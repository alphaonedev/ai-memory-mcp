// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL [`MemoryStoreOffload`] implementation backed by existing PG
//! `offloaded_blobs` (migration `0016_v07_offloaded_blobs.sql`, `#10830`
//! `ARCH-03` & `ARCH-02`).

use std::io::Read as _;

use ai_memory_sal::{OffloadDerefResult, OffloadPutRequest, OffloadPutResult};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};

use super::*;

const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
const OFFLOAD_PAYLOAD_V2_DST: &str = "ai-memory/context-offload/v2";

fn zstd_decompress_bounded(blob: &[u8]) -> StoreResult<Vec<u8>> {
    let decoder =
        zstd::stream::read::Decoder::new(blob).map_err(|e| StoreError::IntegrityFailed {
            detail: format!("offload zstd init failed: {e}"),
        })?;
    let mut out = Vec::new();
    let cap = (MAX_DECOMPRESSED_BYTES as u64).saturating_add(1);
    decoder
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|e| StoreError::IntegrityFailed {
            detail: format!("offload zstd decode failed: {e}"),
        })?;
    if out.len() > MAX_DECOMPRESSED_BYTES {
        return Err(StoreError::IntegrityFailed {
            detail: format!(
                "offloaded blob exceeded decompressed limit ({MAX_DECOMPRESSED_BYTES} bytes)"
            ),
        });
    }
    Ok(out)
}

fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

fn canonical_payload_v2(
    ref_id: &str,
    content_sha256: &str,
    stored_at: i64,
    namespace: &str,
    agent_id: &str,
    ttl_seconds: Option<i64>,
) -> StoreResult<Vec<u8>> {
    const FIELD_TTL_SECONDS: &str = "ttl_seconds";
    let mut map = std::collections::BTreeMap::<&str, ciborium::Value>::new();
    map.insert(
        "_dst",
        ciborium::Value::Text(OFFLOAD_PAYLOAD_V2_DST.to_string()),
    );
    map.insert("agent_id", ciborium::Value::Text(agent_id.to_string()));
    map.insert(
        ai_memory_core::models::field_names::CONTENT_SHA256,
        ciborium::Value::Text(content_sha256.to_string()),
    );
    map.insert("namespace", ciborium::Value::Text(namespace.to_string()));
    map.insert("ref_id", ciborium::Value::Text(ref_id.to_string()));
    map.insert("stored_at", ciborium::Value::Integer(stored_at.into()));
    map.insert(
        FIELD_TTL_SECONDS,
        match ttl_seconds {
            Some(t) => ciborium::Value::Integer(t.into()),
            None => ciborium::Value::Null,
        },
    );
    let mut buf = Vec::new();
    ciborium::into_writer(&map, &mut buf).map_err(|e| StoreError::IntegrityFailed {
        detail: format!("offload v2 CBOR encode failed: {e}"),
    })?;
    Ok(buf)
}

fn canonical_payload_v1(
    ref_id: &str,
    content_sha256: &str,
    stored_at: i64,
    namespace: &str,
) -> StoreResult<Vec<u8>> {
    let mut map = std::collections::BTreeMap::<&str, ciborium::Value>::new();
    map.insert(
        ai_memory_core::models::field_names::CONTENT_SHA256,
        ciborium::Value::Text(content_sha256.to_string()),
    );
    map.insert("namespace", ciborium::Value::Text(namespace.to_string()));
    map.insert("ref_id", ciborium::Value::Text(ref_id.to_string()));
    map.insert("stored_at", ciborium::Value::Integer(stored_at.into()));
    let mut buf = Vec::new();
    ciborium::into_writer(&map, &mut buf).map_err(|e| StoreError::IntegrityFailed {
        detail: format!("offload v1 CBOR encode failed: {e}"),
    })?;
    Ok(buf)
}

impl PostgresStore {
    pub(super) async fn offload_put_inner(
        &self,
        req: &OffloadPutRequest,
    ) -> StoreResult<OffloadPutResult> {
        self.gate_record_stop().await?;
        let byte_len = req.content.len();
        if byte_len > req.max_blob_bytes as usize {
            return Err(StoreError::InvalidInput {
                detail: format!(
                    "offload content size ({byte_len} bytes) exceeds max ({})",
                    req.max_blob_bytes
                ),
            });
        }
        let ttl_i64: Option<i64> = match req.ttl_seconds {
            Some(t) => Some(i64::try_from(t).map_err(|_| StoreError::InvalidInput {
                detail: format!("offload ttl_seconds ({t}) exceeds i64::MAX"),
            })?),
            None => None,
        };
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("offload_put begin", e))?;
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_blob = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_OFFLOADED_BLOBS,
                &[&req.ref_id],
            )
            .await?
        } else {
            None
        };
        sqlx::query(
            "INSERT INTO offloaded_blobs \
             (ref_id, namespace, content_zstd, content_sha256, stored_at, ttl_seconds, agent_id, signature_b64) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (agent_id, namespace, ref_id) DO UPDATE SET \
               content_zstd = EXCLUDED.content_zstd, \
               content_sha256 = EXCLUDED.content_sha256, \
               stored_at = EXCLUDED.stored_at, \
               ttl_seconds = EXCLUDED.ttl_seconds, \
               signature_b64 = EXCLUDED.signature_b64",
        )
        .bind(&req.ref_id)
        .bind(&req.namespace)
        .bind(&req.content_zstd)
        .bind(&req.content_sha256)
        .bind(req.stored_at)
        .bind(ttl_i64)
        .bind(&req.agent_id)
        .bind(&req.signature_b64)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("offload_put insert", e))?;
        if let Some(ref rt) = pg_ra_rt {
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                row_attest_pg_helpers::TABLE_OFFLOADED_BLOBS,
                ra_old_blob,
                &[&req.ref_id],
            )
            .await?;
        }

        let now = chrono::Utc::now();
        let now_str = now.to_rfc3339();
        let payload_hash = ai_memory_security::signed_events::payload_hash(&req.audit_payload);
        let event = ai_memory_security::signed_events::with_daemon_signature(
            payload_hash,
            req.agent_id.clone(),
            ai_memory_security::signed_events::event_types::CONTEXT_OFFLOADED.to_string(),
            now_str,
            None,
        );
        let decoded_sig = if req.signature_b64.is_empty() {
            None
        } else {
            URL_SAFE_NO_PAD.decode(req.signature_b64.as_bytes()).ok()
        };
        let sig_ref = decoded_sig.as_deref().or(event.signature.as_deref());
        let attest_level = if req.signature_b64.is_empty() {
            event.attest_level.as_str()
        } else {
            ai_memory_core::models::AttestLevel::SelfSigned.as_str()
        };
        let anchor = pg_append_signed_event_with_chain_in_tx(
            &mut tx,
            PgSignedEventInsert {
                id: &event.id,
                agent_id: &event.agent_id,
                event_type: &event.event_type,
                payload_hash: &event.payload_hash,
                signature: sig_ref,
                attest_level,
                timestamp: now,
                cause_hash: None,
            },
        )
        .await
        .map_err(|e| to_store_err("offload_put audit append", e))?;

        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("offload_put commit", e))?;

        Ok(OffloadPutResult {
            ref_id: req.ref_id.clone(),
            content_sha256: req.content_sha256.clone(),
            stored_at: req.stored_at,
        })
    }

    pub(super) async fn offload_deref_inner(
        &self,
        ref_id: &str,
        namespace: &str,
        agent_id: &str,
        verify_keys: &[ed25519_dalek::VerifyingKey],
    ) -> StoreResult<OffloadDerefResult> {
        let row: Option<(Vec<u8>, String, i64, Option<i64>, String, String, String)> =
            sqlx::query_as(
                "SELECT content_zstd, content_sha256, stored_at, ttl_seconds, \
                        agent_id, namespace, signature_b64 \
                 FROM offloaded_blobs \
                 WHERE ref_id = $1 AND namespace = $2 AND agent_id = $3",
            )
            .bind(ref_id)
            .bind(namespace)
            .bind(agent_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("offload_deref query", e))?;
        let Some((
            blob,
            stored_sha,
            stored_at,
            ttl_seconds,
            stored_agent,
            stored_ns,
            signature_b64,
        )) = row
        else {
            return Err(StoreError::NotFound {
                id: ref_id.to_string(),
            });
        };

        let payload_v2 = canonical_payload_v2(
            ref_id,
            &stored_sha,
            stored_at,
            &stored_ns,
            &stored_agent,
            ttl_seconds,
        )?;
        if !verify_keys.is_empty() {
            if signature_b64.is_empty() {
                return Err(StoreError::IntegrityFailed {
                    detail: format!("offload signature missing for {ref_id}"),
                });
            }
            let sig_bytes = URL_SAFE_NO_PAD
                .decode(signature_b64.as_bytes())
                .map_err(|_| StoreError::IntegrityFailed {
                    detail: format!("offload signature base64 decode failed for {ref_id}"),
                })?;
            let v2_ok = ai_memory_security::identity::verify::verify_strict_with_any_key(
                verify_keys,
                &payload_v2,
                &sig_bytes,
            )
            .is_some();
            let verified = if v2_ok {
                true
            } else {
                let payload_v1 = canonical_payload_v1(ref_id, &stored_sha, stored_at, &stored_ns)?;
                ai_memory_security::identity::verify::verify_strict_with_any_key(
                    verify_keys,
                    &payload_v1,
                    &sig_bytes,
                )
                .is_some()
            };
            if !verified {
                return Err(StoreError::IntegrityFailed {
                    detail: format!("offload signature verification failed for {ref_id}"),
                });
            }
        }

        let bytes = zstd_decompress_bounded(&blob)?;
        let content = String::from_utf8(bytes).map_err(|_| StoreError::IntegrityFailed {
            detail: format!("offloaded blob {ref_id} is not valid UTF-8"),
        })?;
        let recomputed = sha256_hex(content.as_bytes());
        if recomputed != stored_sha {
            return Err(StoreError::IntegrityFailed {
                detail: format!("offload SHA-256 mismatch for {ref_id}"),
            });
        }

        if self.gate_record_stop().await.is_ok() {
            let now = chrono::Utc::now();
            let now_str = now.to_rfc3339();
            let payload_hash = ai_memory_security::signed_events::payload_hash(&payload_v2);
            let event = ai_memory_security::signed_events::with_daemon_signature(
                payload_hash,
                stored_agent.clone(),
                ai_memory_security::signed_events::event_types::CONTEXT_DEREFERENCED.to_string(),
                now_str,
                None,
            );
            let decoded_sig = if signature_b64.is_empty() {
                None
            } else {
                URL_SAFE_NO_PAD.decode(signature_b64.as_bytes()).ok()
            };
            let sig_ref = decoded_sig.as_deref().or(event.signature.as_deref());
            let attest_level = if signature_b64.is_empty() {
                event.attest_level.as_str()
            } else {
                ai_memory_core::models::AttestLevel::SelfSigned.as_str()
            };
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("offload_deref audit begin", e))?;
            let anchor = pg_append_signed_event_with_chain_in_tx(
                &mut tx,
                PgSignedEventInsert {
                    id: &event.id,
                    agent_id: &event.agent_id,
                    event_type: &event.event_type,
                    payload_hash: &event.payload_hash,
                    signature: sig_ref,
                    attest_level,
                    timestamp: now,
                    cause_hash: None,
                },
            )
            .await
            .map_err(|e| to_store_err("offload_deref audit append", e))?;
            pg_commit_and_emit(tx, anchor)
                .await
                .map_err(|e| to_store_err("offload_deref audit commit", e))?;
        }

        Ok(OffloadDerefResult {
            content,
            stored_at,
            sha256: stored_sha,
            agent_id: stored_agent,
            namespace: stored_ns,
            signature_b64,
            ttl_seconds,
        })
    }

    pub(super) async fn offload_sweep_expired_inner(
        &self,
        now: i64,
        orphan_max_age_secs: i64,
    ) -> StoreResult<usize> {
        self.gate_record_stop().await?;
        let orphan_cutoff = now.saturating_sub(orphan_max_age_secs.max(0));
        if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("offload_sweep_expired begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let before = row_attest_pg_helpers::read_pg_all_rows_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_OFFLOADED_BLOBS,
            )
            .await?;
            let res = sqlx::query(
                "DELETE FROM offloaded_blobs \
                 WHERE (ttl_seconds IS NOT NULL AND (stored_at::numeric + ttl_seconds::numeric) <= $1::numeric) \
                    OR (ttl_seconds IS NULL AND stored_at <= $2)",
            )
            .bind(now)
            .bind(orphan_cutoff)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("offload_sweep_expired", e))?;
            if res.rows_affected() > 0 {
                let after = row_attest_pg_helpers::read_pg_all_rows_in_tx(
                    &mut tx,
                    row_attest_pg_helpers::TABLE_OFFLOADED_BLOBS,
                )
                .await?;
                row_attest_pg_helpers::attest_pg_diff_in_tx(
                    &rt,
                    &mut tx,
                    row_attest_pg_helpers::TABLE_OFFLOADED_BLOBS,
                    before,
                    after,
                )
                .await?;
            }
            tx.commit()
                .await
                .map_err(|e| to_store_err("offload_sweep_expired commit", e))?;
            return Ok(usize::try_from(res.rows_affected()).unwrap_or(usize::MAX));
        }
        let res = sqlx::query(
            "DELETE FROM offloaded_blobs \
             WHERE (ttl_seconds IS NOT NULL AND (stored_at::numeric + ttl_seconds::numeric) <= $1::numeric) \
                OR (ttl_seconds IS NULL AND stored_at <= $2)",
        )
        .bind(now)
        .bind(orphan_cutoff)
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err("offload_sweep_expired", e))?;
        Ok(usize::try_from(res.rows_affected()).unwrap_or(usize::MAX))
    }
}
