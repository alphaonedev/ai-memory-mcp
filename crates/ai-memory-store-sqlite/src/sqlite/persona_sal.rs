// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10830 (`NHI-P1-4`) — SQLite SAL implementation of persona lookup,
//! reflection-pool loading (excluding contradicted sources and prioritizing
//! `agent_attested` / `established`), and atomic persona persistence.

use rusqlite::OptionalExtension as _;
use sha2::{Digest, Sha256};

use super::SqliteStore;
use super::errors::box_err;
use crate::db;
use crate::models::{Memory, MemoryLinkRelation};
use crate::store::{CallerContext, StoreResult};

impl SqliteStore {
    pub(super) async fn get_latest_persona_memory_impl(
        &self,
        ctx: &CallerContext,
        entity_id: &str,
        namespace: &str,
    ) -> StoreResult<Option<Memory>> {
        let entity = entity_id.to_string();
        let ns = namespace.to_string();
        let caller = if ctx.bypass_visibility {
            None
        } else {
            Some(ctx.effective_principal().to_string())
        };
        self.with_read(move |conn| {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT *
                     FROM memories
                     WHERE memory_kind = 'persona'
                       AND entity_id = ?1
                       AND namespace = ?2
                       {lifecycle_vis}
                     ORDER BY COALESCE(persona_version, 0) DESC, created_at DESC
                     LIMIT 1",
                    lifecycle_vis = crate::models::lifecycle_visible_clause(""),
                ))
                .map_err(box_err)?;
            let row = stmt
                .query_row(rusqlite::params![entity, ns], crate::storage::row_to_memory)
                .optional()
                .map_err(box_err)?;
            Ok(row.filter(|mem| {
                mem.lifecycle_state.is_recall_visible()
                    && (caller.is_none()
                        || crate::visibility::is_readable_on_query(
                            mem,
                            caller.as_deref(),
                            Some(mem.namespace.as_str()),
                        ))
            }))
        })
        .await
    }

    pub(super) async fn next_persona_version_impl(
        &self,
        entity_id: &str,
        namespace: &str,
    ) -> StoreResult<i32> {
        let entity = entity_id.to_string();
        let ns = namespace.to_string();
        self.with_read(move |conn| {
            match conn.query_row(
                "SELECT COALESCE(MAX(persona_version), 0)
                 FROM memories
                 WHERE memory_kind = 'persona'
                   AND entity_id = ?1
                   AND namespace = ?2",
                rusqlite::params![entity, ns],
                |r| r.get::<_, i32>(0),
            ) {
                Ok(n) => Ok(n + 1),
                Err(rusqlite::Error::QueryReturnedNoRows) => Ok(1),
                Err(e) => Err(box_err(e)),
            }
        })
        .await
    }

    pub(super) async fn load_reflections_for_entity_impl(
        &self,
        entity_id: &str,
        namespace: Option<&str>,
        limit: usize,
        reader: Option<&str>,
    ) -> StoreResult<Vec<Memory>> {
        let entity = entity_id.to_string();
        let ns = namespace.map(str::to_string);
        let reader_owned = reader.map(str::to_string);
        self.with_read(move |conn| {
            let sql_cap = match reader_owned {
                None => i64::try_from(limit).unwrap_or(i64::MAX),
                Some(_) => i64::MAX,
            };
            let lifecycle_vis = crate::models::lifecycle_visible_clause("");
            let valid_time_fn = crate::storage::connection::SQL_FN_RFC3339_EPOCH_MICROS;
            let now_micros = chrono::Utc::now().timestamp_micros();
            let rows: Vec<Memory> = if let Some(ns_str) = ns {
                let mut stmt = conn
                    .prepare(&format!(
                        "SELECT *
                         FROM memories
                         WHERE namespace = ?1
                           AND memory_kind = 'reflection'
                           AND mentioned_entity_id = ?2
                           {lifecycle_vis}
                           AND NOT EXISTS (
                               SELECT 1
                               FROM memory_links ml
                               JOIN memories other
                                 ON other.id = CASE WHEN ml.source_id = memories.id THEN ml.target_id ELSE ml.source_id END
                               WHERE (ml.source_id = memories.id OR ml.target_id = memories.id)
                                 AND ml.relation = 'contradicts'
                                 AND (ml.valid_until IS NULL OR {valid_time_fn}(ml.valid_until) > ?3)
                                 AND other.lifecycle_state NOT IN ('tombstoned', 'quarantined', 'contaminated')
                           )
                         ORDER BY
                           CASE WHEN json_extract(metadata, '$.attest_level') = 'agent_attested' THEN 1 ELSE 0 END DESC,
                           CASE WHEN json_extract(metadata, '$.corroboration.status') = 'established' THEN 1 ELSE 0 END DESC,
                           priority DESC,
                           created_at DESC
                         LIMIT ?4"
                    ))
                    .map_err(box_err)?;
                let iter = stmt
                    .query_map(
                        rusqlite::params![ns_str, entity, now_micros, sql_cap],
                        crate::storage::row_to_memory,
                    )
                    .map_err(box_err)?;
                collect_admitted_sqlite(iter, limit, reader_owned.as_deref())?
            } else {
                let mut stmt = conn
                    .prepare(&format!(
                        "SELECT *
                         FROM memories
                         WHERE memory_kind = 'reflection'
                           AND mentioned_entity_id = ?1
                           {lifecycle_vis}
                           AND NOT EXISTS (
                               SELECT 1
                               FROM memory_links ml
                               JOIN memories other
                                 ON other.id = CASE WHEN ml.source_id = memories.id THEN ml.target_id ELSE ml.source_id END
                               WHERE (ml.source_id = memories.id OR ml.target_id = memories.id)
                                 AND ml.relation = 'contradicts'
                                 AND (ml.valid_until IS NULL OR {valid_time_fn}(ml.valid_until) > ?2)
                                 AND other.lifecycle_state NOT IN ('tombstoned', 'quarantined', 'contaminated')
                           )
                         ORDER BY
                           CASE WHEN json_extract(metadata, '$.attest_level') = 'agent_attested' THEN 1 ELSE 0 END DESC,
                           CASE WHEN json_extract(metadata, '$.corroboration.status') = 'established' THEN 1 ELSE 0 END DESC,
                           priority DESC,
                           created_at DESC
                         LIMIT ?3"
                    ))
                    .map_err(box_err)?;
                let iter = stmt
                    .query_map(
                        rusqlite::params![entity, now_micros, sql_cap],
                        crate::storage::row_to_memory,
                    )
                    .map_err(box_err)?;
                collect_admitted_sqlite(iter, limit, reader_owned.as_deref())?
            };
            Ok(rows)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn persist_persona_atomic_impl(
        &self,
        persona_mem: &Memory,
        source_ids: &[String],
        agent_id: &str,
        signature: Option<&[u8]>,
        attest_level: &str,
        signer: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<String> {
        let mut mem = persona_mem.clone();
        let sources = source_ids.to_vec();
        let actor = agent_id.to_string();
        let sig_owned = signature.map(<[u8]>::to_vec);
        let attest_owned = attest_level.to_string();
        let signer_owned = signer.cloned();
        self.with_write(move |conn| {
            let write_txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            let tx_res = (|| -> anyhow::Result<String> {
                crate::storage::stamp_substrate_why_trace(&mut mem.metadata);
                let persona_id = db::insert(conn, &mem)?;
                for src_id in &sources {
                    db::create_link_signed(
                        conn,
                        &persona_id,
                        src_id,
                        MemoryLinkRelation::DerivedFrom.as_str(),
                        signer_owned.as_ref(),
                    )?;
                }
                let mut hasher = Sha256::new();
                hasher.update(persona_id.as_bytes());
                hasher.update(b"\x1f");
                for src in &sources {
                    hasher.update(src.as_bytes());
                    hasher.update(b"\x1f");
                }
                let event = crate::signed_events::SignedEvent {
                    id: uuid::Uuid::new_v4().to_string(),
                    agent_id: actor.clone(),
                    event_type: crate::signed_events::event_types::PERSONA_GENERATED.to_string(),
                    payload_hash: hasher.finalize().to_vec(),
                    signature: sig_owned.clone(),
                    attest_level: attest_owned.clone(),
                    timestamp: mem.created_at.clone(),
                    ..crate::signed_events::SignedEvent::default()
                };
                let anchor = crate::signed_events::append_signed_event_no_tx(conn, &event)?;
                crate::storage::escalation_deferral::defer_audit_anchor(conn, anchor);
                Ok(persona_id)
            })();
            match tx_res {
                Ok(id) => {
                    write_txn.commit().map_err(box_err)?;
                    Ok(id)
                }
                Err(e) => {
                    write_txn.rollback();
                    Err(box_err(e))
                }
            }
        })
        .await
    }
}

fn collect_admitted_sqlite(
    rows: impl Iterator<Item = rusqlite::Result<Memory>>,
    limit: usize,
    reader: Option<&str>,
) -> StoreResult<Vec<Memory>> {
    let mut out = Vec::new();
    for row in rows {
        if out.len() >= limit {
            break;
        }
        let mem = row.map_err(box_err)?;
        if crate::visibility::admit_derived_source(
            &mem,
            reader,
            crate::visibility::DerivedSourceUse::Read,
        )
        .is_ok()
        {
            out.push(mem);
        }
    }
    Ok(out)
}
