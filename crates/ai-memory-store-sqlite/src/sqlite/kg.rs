// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `SqliteStore` kg domain implementation.

use rusqlite::OptionalExtension;

use crate::db;
use crate::models::MemoryLink;
use crate::store::{
    CallerContext, ReplayTranscriptEntry, StoreError, StoreResult, VerifyFilter, VerifyLinkReport,
};

use super::errors::{box_anyhow_ref, box_err, owner_refusal_or_backend, write_funnel_err};
use super::owner_gate::delete_link_metadata;
use super::{SqliteStore, owner_gate_test_hook};

impl SqliteStore {
    pub(super) async fn link_impl(
        &self,
        _ctx: &CallerContext,
        link: &MemoryLink,
    ) -> StoreResult<()> {
        let link = link.clone();
        self.with_write(move |conn| {
            let link = &link;
            // #3178 — thread the record's temporal claim
            // (`created_at`/`valid_from`/`valid_until`) into the funnel. Pre-fix
            // this passed ONLY the triple, so a federation replay or any caller
            // supplying explicit stamps had them silently overwritten with
            // wall-clock `now` while the postgres twin (`link_internal`) honoured
            // them — the same `MemoryStore::link(link)` produced different durable
            // rows per backend.
            db::create_link_signed_with_window(
                conn,
                &link.source_id,
                &link.target_id,
                link.relation.as_str(),
                None,
                crate::storage::LinkClaimWindow::from_link(link),
            )
            .map(|_| ())
            .map_err(write_funnel_err)
        })
        .await
    }

    pub(super) async fn restore_link_impl(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        gates: crate::store::LinkRestoreGates,
        tally: &mut crate::store::LinkAdmission,
        warnings: &mut Vec<String>,
    ) -> StoreResult<crate::store::LinkRestoreOutcome> {
        // #10393 — the gates `link` runs (record stop in the gated fn), then
        // the ONE SQLite link write at the level this destination proves.
        // #10414 N-2: the link gates check the caller's principal.
        let link = link.clone();
        let principal = ctx.effective_principal().to_string();
        let mut tally_owned = std::mem::take(tally);
        let mut warnings_owned = std::mem::take(warnings);
        let (outcome, tally_back, warnings_back) = self
            .with_write(move |conn| {
                let res = crate::storage::portability_link_restore_sqlite::restore_live_link_gated(
                    conn,
                    &link,
                    &principal,
                    gates,
                    &mut tally_owned,
                    &mut warnings_owned,
                )
                .map_err(box_err);
                Ok((res, tally_owned, warnings_owned))
            })
            .await?;
        *tally = tally_back;
        *warnings = warnings_back;
        outcome
    }

    pub(super) async fn lineage_ancestors_impl(
        &self,
        id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<crate::models::LineageNode>> {
        // v0.9.0 G13-mem (#1859) — route the SAL trait's lineage-ancestors
        // surface through SQLite's recursive-CTE `db::lineage_ancestors`.
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            db::lineage_ancestors(conn, id, max_depth).map_err(box_err)
        })
        .await
    }

    pub(super) async fn lineage_descendants_impl(
        &self,
        id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<crate::models::LineageNode>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            db::lineage_descendants(conn, id, max_depth).map_err(box_err)
        })
        .await
    }

    pub(super) async fn list_dependents_of_invalidated_impl(
        &self,
        memory_id: &str,
    ) -> StoreResult<Vec<crate::store::InvalidationDependent>> {
        let memory_id = memory_id.to_string();
        self.with_read(move |conn| {
            let memory_id = memory_id.as_str();
            crate::storage::sqlite_kg_bridges::list_dependents_of_invalidated(conn, memory_id)
                .map(|rows| {
                    rows.into_iter()
                        .map(|d| crate::store::InvalidationDependent {
                            id: d.id,
                            namespace: d.namespace,
                        })
                        .collect()
                })
                .map_err(box_err)
        })
        .await
    }

    pub(super) async fn list_outbound_reflects_on_impl(
        &self,
        memory_id: &str,
    ) -> StoreResult<Vec<crate::store::OutboundReflectsOn>> {
        // Twin of `mcp::tools::export_reflection::collect_outbound_reflects_on`.
        let memory_id = memory_id.to_string();
        self.with_read(move |conn| {
            let memory_id = memory_id.as_str();
            let mut stmt = conn
                .prepare(
                    "SELECT target_id, COALESCE(attest_level, ?3), created_at \
                     FROM memory_links \
                     WHERE source_id = ?1 AND relation = ?2 \
                     ORDER BY created_at ASC",
                )
                .map_err(box_err)?;
            let rows = stmt
                .query_map(
                    rusqlite::params![
                        memory_id,
                        crate::models::MemoryLinkRelation::ReflectsOn.as_str(),
                        crate::models::AttestLevel::Unsigned.as_str(),
                    ],
                    |row| {
                        Ok(crate::store::OutboundReflectsOn {
                            target_id: row.get(0)?,
                            attest_level: row.get(1)?,
                            created_at: row.get(2)?,
                        })
                    },
                )
                .map_err(box_err)?;
            rows.collect::<rusqlite::Result<Vec<_>>>().map_err(box_err)
        })
        .await
    }

    pub(super) async fn load_reflection_for_export_impl(
        &self,
        ctx: &CallerContext,
        memory_id: &str,
    ) -> StoreResult<crate::store::ReflectionExportBundle> {
        let ctx = ctx.clone();
        let memory_id = memory_id.to_string();
        self.with_read(move |conn| {
            let ctx = &ctx;
            let memory_id = memory_id.as_str();
            let read_caller = (!ctx.bypass_visibility).then(|| ctx.effective_principal());
            match crate::storage::sqlite_reflection_export::load_reflection_bundle_sqlite(
                conn,
                memory_id,
                read_caller,
            ) {
                Ok((reflection, edges)) => Ok(crate::store::ReflectionExportBundle {
                    reflection,
                    edges: edges
                        .into_iter()
                        .map(|e| crate::store::OutboundReflectsOn {
                            target_id: e.target_id,
                            attest_level: e.attest_level,
                            created_at: e.created_at,
                        })
                        .collect(),
                }),
                Err(e) => {
                    if let Some(refused) =
                        e.downcast_ref::<crate::export_sealed::SealedExportRefused>()
                    {
                        return Err(StoreError::SealedExportRefused(refused.clone()));
                    }
                    if e.downcast_ref::<crate::errors::ReflectionNotFound>()
                        .is_some()
                    {
                        return Err(StoreError::NotFound {
                            id: memory_id.to_string(),
                        });
                    }
                    if let Some(own) = e.downcast_ref::<crate::errors::OwnText>() {
                        return Err(StoreError::InvalidInput {
                            detail: own.to_string(),
                        });
                    }
                    Err(box_err(e))
                }
            }
        })
        .await
    }

    pub(super) async fn replay_transcript_union_impl(
        &self,
        memory_id: &str,
        depth: Option<u32>,
    ) -> StoreResult<Vec<ReplayTranscriptEntry>> {
        let memory_id = memory_id.to_string();
        self.with_read(move |conn| {
            let memory_id = memory_id.as_str();
            crate::storage::sqlite_transcripts::replay_transcript_union(conn, memory_id, depth)
                .map(|entries| {
                    entries
                        .into_iter()
                        .map(|e| ReplayTranscriptEntry {
                            memory_id: e.memory_id,
                            transcript_id: e.meta.id,
                            namespace: e.meta.namespace,
                            created_at: e.meta.created_at,
                            compressed_size: e.meta.compressed_size,
                            original_size: e.meta.original_size,
                            span_start: e.link.span_start,
                            span_end: e.link.span_end,
                        })
                        .collect()
                })
                .map_err(box_err)
        })
        .await
    }

    pub(super) async fn fetch_transcript_content_impl(
        &self,
        transcript_id: &str,
    ) -> StoreResult<Option<String>> {
        let transcript_id = transcript_id.to_string();
        self.with_read(move |conn| {
            let transcript_id = transcript_id.as_str();
            crate::storage::sqlite_transcript_fetch::fetch(conn, transcript_id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn store_transcript_impl(
        &self,
        namespace: &str,
        content: &str,
    ) -> StoreResult<crate::store::Transcript> {
        let namespace = namespace.to_string();
        let content = content.to_string();
        self.with_write(move |conn| {
            let namespace = namespace.as_str();
            let content = content.as_str();
            crate::storage::sqlite_transcripts::store(conn, namespace, content, None)
                .map_err(box_err)
        })
        .await
    }

    pub(super) async fn link_memory_transcript_impl(
        &self,
        memory_id: &str,
        transcript_id: &str,
        span_start: Option<i64>,
        span_end: Option<i64>,
    ) -> StoreResult<()> {
        let memory_id = memory_id.to_string();
        let transcript_id = transcript_id.to_string();
        self.with_write(move |conn| {
            let memory_id = memory_id.as_str();
            let transcript_id = transcript_id.as_str();
            crate::storage::sqlite_transcripts::link_transcript(
                conn,
                memory_id,
                transcript_id,
                span_start,
                span_end,
            )
            .map_err(box_err)
        })
        .await
    }

    pub(super) async fn link_signed_impl(
        &self,
        _ctx: &CallerContext,
        link: &MemoryLink,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        // F6 Gap 3 (v0.7.0) — route the SAL trait's signed-link surface
        // through SQLite's existing `db::create_link_signed`. Resolves
        // the same `attest_level` literal the Postgres adapter returns
        // so the caller-observable wire shape is byte-identical across
        // backends.
        let link = link.clone();
        let keypair = keypair.cloned();
        self.with_write(move |conn| {
            let link = &link;
            let keypair = keypair.as_ref();
            // #3178 — sign and persist the window the CALLER supplied. Pre-fix the
            // adapter dropped `created_at`/`valid_from`/`valid_until` on the floor
            // and the funnel signed `valid_from = now, valid_until = None`, so a
            // link signed on sqlite could not verify on postgres (and vice versa)
            // and every caller-supplied claim window was lost.
            db::create_link_signed_with_window(
                conn,
                &link.source_id,
                &link.target_id,
                link.relation.as_str(),
                keypair,
                crate::storage::LinkClaimWindow::from_link(link),
            )
            .map_err(write_funnel_err)
        })
        .await
    }

    /// v0.7.0 ARCH-2 followup (FX-C2) — per-anchor edge probe. Thin
    /// delegate to the legacy `db::get_links` free-function so the
    /// behaviour is byte-identical to the pre-trait sqlite path
    /// (`src/handlers/links.rs:894`, `src/handlers/power.rs:280`).
    /// Mirrors the Postgres adapter's sqlx-native impl over the same
    /// `memory_links` table; cross-backend parity is pinned by
    /// `sqlite_postgres_parity` tests in this file.
    pub(super) async fn get_links_for_anchor_impl(
        &self,
        anchor_id: &str,
    ) -> StoreResult<Vec<MemoryLink>> {
        let anchor_id = anchor_id.to_string();
        self.with_read(move |conn| {
            let anchor_id = anchor_id.as_str();
            db::get_links(conn, anchor_id).map_err(box_err)
        })
        .await
    }

    /// FBL-08 (v1.0.0) — thin delegate to the legacy `db::delete_link`
    /// free-function so the sqlite backend behaviour is byte-identical to
    /// the pre-trait `DELETE /api/v1/links` handler. The Postgres adapter
    /// mirrors this over the same `memory_links` table (+ best-effort AGE
    /// edge unprojection).
    pub(super) async fn delete_link_impl(
        &self,
        ctx: &CallerContext,
        source_id: &str,
        target_id: &str,
    ) -> StoreResult<bool> {
        let ctx = ctx.clone();
        let source_id = source_id.to_string();
        let target_id = target_id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let source_id = source_id.as_str();
            let target_id = target_id.as_str();
            // v1.0.0 #3275 — SAL-side caller-owns gate (defense-in-depth with the
            // #939 HTTP `delete_link` gate; closes the latent owner-blind funnel a
            // future SAL caller could reach). Pre-fix this discarded `_ctx` and
            // let any caller sever any edge in the graph. A non-owner gets
            // `Ok(false)` — the same "no edge removed" a truly-absent edge gives,
            // so there is no existence oracle. Endpoint owners are read UNFILTERED
            // (`db::get_any`) so a tombstoned endpoint is still owner-checked.
            // Operator lanes (`ctx.bypass_visibility`) skip the gate.
            // #9466 — the gate reads each endpoint as Absent / present-with-its-
            // stamps (`delete_link_gate`, the ONE shared predicate): an absent row
            // is a refusal, never an unstamped row; a failed read is returned as
            // the store error and deletes nothing. The reads and the DELETE run in
            // ONE `BEGIN IMMEDIATE` transaction (D-6), so no writer can re-stamp
            // or remove an endpoint between the decision and the delete.
            let txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            if !ctx.bypass_visibility {
                let source =
                    delete_link_metadata(conn, source_id, crate::store::DELETE_LINK_SOURCE_LOOKUP)?;
                let target =
                    delete_link_metadata(conn, target_id, crate::store::DELETE_LINK_TARGET_LOOKUP)?;
                if !crate::store::delete_link_gate(
                    crate::store::LinkEndpoint::of_stored(source.as_ref().map(Option::as_ref)),
                    crate::store::LinkEndpoint::of_stored(target.as_ref().map(Option::as_ref)),
                    source_id,
                    ctx.effective_principal(),
                    crate::identity::owner_stamp::MutationSite::sqlite(
                        crate::identity::owner_stamp::funnel::UNLINK,
                    ),
                )? {
                    // Nothing was written; the guard's drop rolls back.
                    return Ok(false);
                }
            }
            owner_gate_test_hook(source_id);
            let removed = db::delete_link(conn, source_id, target_id).map_err(box_err)?;
            txn.commit().map_err(box_err)?;
            Ok(removed)
        })
        .await
    }

    pub(super) async fn list_links_impl(
        &self,
        namespace: Option<&str>,
    ) -> StoreResult<Vec<MemoryLink>> {
        // F6 Gap 2 (v0.7.0) — surface `memory_links` to the migrate
        // runner. The namespace filter, when set, matches the source
        // memory's namespace (links live with their source — same
        // affinity SQLite uses for memories on migrate). Ordering by
        // `(source_id, target_id, relation)` is the SAL contract:
        // deterministic across calls and matches the unique key.
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_deref();
            let mut stmt = conn
                .prepare(
                    "SELECT ml.source_id, ml.target_id, ml.relation, ml.created_at,
                            ml.valid_from, ml.valid_until, ml.observed_by, ml.signature,
                            ml.attest_level, ml.source_cid, ml.target_cid
                     FROM memory_links ml
                     WHERE ?1 IS NULL
                        OR EXISTS (SELECT 1 FROM memories m
                                   WHERE m.id = ml.source_id AND m.namespace = ?1)
                     ORDER BY ml.source_id, ml.target_id, ml.relation",
                )
                .map_err(box_err)?;
            let rows = stmt
                .query_map(rusqlite::params![namespace], |row| {
                    let relation_str: String = row.get(2)?;
                    Ok(MemoryLink {
                        source_id: row.get(0)?,
                        target_id: row.get(1)?,
                        // v0.7.0 fix campaign R1-M4 — parse closed-set
                        // relation. Unknown values fall back to the default
                        // (`related_to`) so the read path never errors; the
                        // SQL CHECK on the write side prevents new bad rows.
                        relation: crate::models::MemoryLinkRelation::from_str(&relation_str)
                            .unwrap_or_default(),
                        created_at: row.get(3)?,
                        valid_from: row.get::<_, Option<String>>(4)?,
                        valid_until: row.get::<_, Option<String>>(5)?,
                        observed_by: row.get::<_, Option<String>>(6)?,
                        signature: row.get::<_, Option<Vec<u8>>>(7)?,
                        // #10414 F3 — the stored claim and the lineage cid
                        // mirror, as the PostgreSQL projection already
                        // returns (#860): migrate hands the claim to the ONE
                        // restore rule, which stores only what the destination
                        // proves, and the cids land verbatim. Before #10414
                        // this projection returned `None` for all three, so a
                        // migrated signed link always landed `unsigned` and its
                        // cids were dropped.
                        attest_level: row.get::<_, Option<String>>(8)?,
                        source_cid: row.get::<_, Option<String>>(9)?,
                        target_cid: row.get::<_, Option<String>>(10)?,
                    })
                })
                .map_err(box_err)?;
            rows.collect::<rusqlite::Result<Vec<_>>>().map_err(box_err)
        })
        .await
    }

    /// PR-C pg-parity (5-agent vote `4d3ea1c5`) — delegate to the sqlite
    /// SSOT decorator free-fn, which already resolves the strongest
    /// incident-edge attestation per id in one batched query. Wrapping it
    /// on the trait gives the postgres verbose-recall branch a
    /// backend-blind method to call for the same wire field.
    pub(super) async fn latest_link_attest_levels_impl(
        &self,
        ids: &[&str],
    ) -> StoreResult<std::collections::HashMap<String, String>> {
        let ids: Vec<String> = ids.iter().map(|s| (*s).to_string()).collect();
        self.with_read(move |conn| {
            let ids_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
            let ids = ids_refs.as_slice();
            Ok(crate::storage::sqlite_kg_bridges::latest_link_attest_level_many(conn, ids))
        })
        .await
    }

    pub(super) async fn raise_link_attestation_impl(
        &self,
        _ctx: &CallerContext,
        req: &crate::storage::RaiseLinkAttestRequest,
    ) -> StoreResult<crate::storage::RaiseLinkAttestOutcome> {
        let req = req.clone();
        self.with_write(move |conn| {
            let req = &req;
            db::raise_link_attestation(conn, req).map_err(|e| match e {
                crate::storage::RaiseLinkAttestError::NotFound => StoreError::NotFound {
                    id: format!("{}|{}|{}", req.source_id, req.target_id, req.relation),
                },
                crate::storage::RaiseLinkAttestError::Conflict(detail) => {
                    StoreError::Conflict { id: detail }
                }
                crate::storage::RaiseLinkAttestError::InvalidInput(detail) => {
                    StoreError::InvalidInput { detail }
                }
                crate::storage::RaiseLinkAttestError::Database(detail) => {
                    StoreError::BackendUnavailable {
                        backend: "sqlite".to_string(),
                        detail,
                        sqlstate: None,
                    }
                }
            })
        })
        .await
    }

    pub(super) async fn verify_link_impl(
        &self,
        filter: VerifyFilter,
    ) -> StoreResult<VerifyLinkReport> {
        // Filter shape: at least one of `(source_id, target_id)` OR
        // `link_id` must be set. `link_id` on the SQLite path is the
        // canonical `source_id|target_id|relation` triple — SQLite has
        // no separate rowid surface for links (composite PK). Postgres
        // honors the same convention so the wire shape is stable.
        if filter.source_id.is_none() && filter.link_id.is_none() {
            return Err(StoreError::InvalidInput {
                detail: crate::errors::msg::VERIFY_LINK_ARGS_REQUIRED.to_string(),
            });
        }

        // Resolve the (source, target, relation) triple from either
        // axis. `link_id` of form "src|tgt|rel" wins; otherwise read
        // (source, target?) and resolve the first outbound link from
        // source when target is unset.
        let (source_id, target_id, relation_filter) = if let Some(link_id) =
            filter.link_id.as_deref()
        {
            let parts: Vec<&str> = link_id.split('|').collect();
            if parts.len() != 3 {
                return Err(StoreError::InvalidInput {
                    detail: format!(
                        "link_id must be canonical source_id|target_id|relation triple, got {link_id}"
                    ),
                });
            }
            (
                parts[0].to_string(),
                Some(parts[1].to_string()),
                Some(parts[2].to_string()),
            )
        } else {
            (filter.source_id.unwrap_or_default(), filter.target_id, None)
        };

        self.with_read(move |conn| {

            // Build the WHERE clause for resolving the first matching row.
            let row: Option<(
                String,
                String,
                String,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<Vec<u8>>,
                Option<String>,
                Option<String>,
                Option<String>,
            )> = match (target_id.as_deref(), relation_filter.as_deref()) {
                (Some(t), Some(r)) => conn
                    .query_row(
                        "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                                observed_by, signature, attest_level, source_cid, target_cid
                         FROM memory_links \
                         WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3 \
                         LIMIT 1",
                        rusqlite::params![source_id, t, r],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, Option<String>>(3)?,
                                r.get::<_, Option<String>>(4)?,
                                r.get::<_, Option<String>>(5)?,
                                r.get::<_, Option<String>>(6)?,
                                r.get::<_, Option<Vec<u8>>>(7)?,
                                r.get::<_, Option<String>>(8)?,
                                r.get::<_, Option<String>>(9)?,
                                r.get::<_, Option<String>>(10)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(box_err)?,
                (Some(t), None) => conn
                    .query_row(
                        "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                                observed_by, signature, attest_level, source_cid, target_cid
                         FROM memory_links \
                         WHERE source_id = ?1 AND target_id = ?2 \
                         ORDER BY created_at ASC LIMIT 1",
                        rusqlite::params![source_id, t],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, Option<String>>(3)?,
                                r.get::<_, Option<String>>(4)?,
                                r.get::<_, Option<String>>(5)?,
                                r.get::<_, Option<String>>(6)?,
                                r.get::<_, Option<Vec<u8>>>(7)?,
                                r.get::<_, Option<String>>(8)?,
                                r.get::<_, Option<String>>(9)?,
                                r.get::<_, Option<String>>(10)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(box_err)?,
                (None, _) => conn
                    .query_row(
                        "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                                observed_by, signature, attest_level, source_cid, target_cid
                         FROM memory_links \
                         WHERE source_id = ?1 \
                         ORDER BY created_at ASC LIMIT 1",
                        rusqlite::params![source_id],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, Option<String>>(3)?,
                                r.get::<_, Option<String>>(4)?,
                                r.get::<_, Option<String>>(5)?,
                                r.get::<_, Option<String>>(6)?,
                                r.get::<_, Option<Vec<u8>>>(7)?,
                                r.get::<_, Option<String>>(8)?,
                                r.get::<_, Option<String>>(9)?,
                                r.get::<_, Option<String>>(10)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(box_err)?,
            };

            let Some((src, tgt, rel, ca, vf, vu, obs, sig, attest, src_cid, tgt_cid)) = row else {
                return Err(StoreError::NotFound {
                    id: format!(
                        "link {source_id} -> {} {}",
                        target_id.as_deref().unwrap_or("?"),
                        relation_filter.as_deref().unwrap_or("?")
                    ),
                });
            };

            let attest_level =
                attest.unwrap_or_else(|| crate::models::AttestLevel::Unsigned.as_str().to_string());
            let signature_present = sig.is_some();
            let mut findings: Vec<String> = Vec::new();

            // Cryptographic verify path: when a signature blob is present,
            // try to look up the enrolled peer key and re-verify the
            // canonical CBOR. Failure to look up the key is a finding (not
            // an error) — the row stays `verified=true` if the structural
            // check passed, with a finding noting the gap. This matches
            // `sync_push`'s defensive accept-and-flag posture.
            let verified = if signature_present {
                let observed = obs.as_deref().unwrap_or("");
                let at_ts = ca
                    .as_deref()
                    .and_then(crate::identity::verify::parse_rfc3339_unix_secs);
                let keys = crate::storage::lookup_verifying_keys_at_sqlite(conn, observed, at_ts)
                    .map_err(|e| StoreError::IntegrityFailed {
                        detail: format!("verify_link: resolve verifying keys for {observed}: {e}"),
                    })?;
                if keys.is_empty() {
                    findings.push(format!(
                        "signature present but no enrolled public key for observed_by={observed}"
                    ));
                    // Without a key we cannot verify — surface false
                    // here so callers don't treat the row as trusted.
                    false
                } else {
                    let signable_v2 = crate::identity::sign::SignableLinkV2 {
                        v1: crate::identity::sign::SignableLink {
                            src_id: &src,
                            dst_id: &tgt,
                            relation: &rel,
                            observed_by: obs.as_deref(),
                            created_at: ca.as_deref(),
                            valid_from: vf.as_deref(),
                            valid_until: vu.as_deref(),
                        },
                        source_cid: src_cid.as_deref(),
                        target_cid: tgt_cid.as_deref(),
                    };
                    let sig_bytes = sig.as_deref().unwrap_or(&[]);
                    match crate::identity::verify::verify_link_v2_with_any_key(
                        &keys,
                        &signable_v2,
                        sig_bytes,
                    ) {
                        Ok(_) => true,
                        Err(e) => {
                            findings.push(crate::errors::msg::signature_verify_failed(e));
                            false
                        }
                    }
                }
            } else {
                // Unsigned link: structurally-valid rows pass verify with
                // `signature_verified=false`. The cert harness reads
                // `attest_level=unsigned` to decide whether to trust.
                true
            };

            Ok(VerifyLinkReport {
                source_id: src,
                target_id: tgt,
                relation: rel,
                verified,
                attest_level,
                signature_present,
                observed_by: obs,
                signed_at: if verified && signature_present {
                    vf
                } else {
                    None
                },
                findings,
            })
        })
        .await
    }

    pub(super) async fn find_paths_impl(
        &self,
        ctx: &CallerContext,
        source_id: &str,
        target_id: &str,
        max_depth: Option<usize>,
        max_results: Option<usize>,
    ) -> StoreResult<Vec<Vec<String>>> {
        // #3196 / #10749 — run the read-heavy traversal on the bounded WAL
        // read-only pool via `with_read` (`spawn_blocking`) so bounded walks
        // never contend the writer mutex or block Tokio worker threads.
        let source_id = source_id.to_string();
        let target_id = target_id.to_string();
        let caller = (!ctx.bypass_visibility).then(|| ctx.effective_principal().to_string());
        self.with_read(move |conn| {
            let paths = db::find_paths(conn, &source_id, &target_id, max_depth, max_results, false)
                .map_err(|e| {
                    e.downcast_ref::<crate::storage::StorageError>()
                        .filter(|se| {
                            matches!(se, crate::storage::StorageError::TraversalBudgetExceeded)
                        })
                        .map_or_else(
                            || box_anyhow_ref(&e),
                            |_| StoreError::TraversalBudgetExceeded {
                                detail: crate::storage::find_paths_budget_exceeded_message(),
                            },
                        )
                })?;
            // #910 SAL-level scope=private gate (path-traversal flavour) —
            // any path that walks through a memory the caller cannot see is
            // dropped. Fail-closed on missing nodes.
            let mut visible_cache: std::collections::HashMap<String, bool> =
                std::collections::HashMap::new();
            let mut filtered: Vec<Vec<String>> = Vec::with_capacity(paths.len());
            'outer: for path in paths {
                for node in &path {
                    let entry = visible_cache.entry(node.clone()).or_insert_with(|| {
                        match db::get(conn, node) {
                            Ok(Some(mem)) => crate::visibility::is_readable_on_query(
                                &mem,
                                caller.as_deref(),
                                (node == &source_id || node == &target_id)
                                    .then_some(mem.namespace.as_str()),
                            ),
                            // Fail-closed: missing node ⇒ drop the path.
                            Ok(None) | Err(_) => false,
                        }
                    });
                    if !*entry {
                        continue 'outer;
                    }
                }
                filtered.push(path);
            }
            Ok(filtered)
        })
        .await
    }

    // ----- v0.7.0 ARCH-2 followup (FX-C2-batch3) read-only impls --------
    //
    // Thin delegates over the legacy `db::*` free-functions; the SAL
    // adapter's job here is only to expose the routing surface, not to
    // re-implement the query. Postgres parity tests pin byte-equal
    // wire shapes across backends.

    pub(super) async fn entity_get_by_alias_impl(
        &self,
        alias: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Option<crate::models::EntityRecord>> {
        let alias = alias.to_string();
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let alias = alias.as_str();
            let namespace = namespace.as_deref();
            db::entity_get_by_alias(conn, alias, namespace).map_err(box_err)
        })
        .await
    }

    pub(super) async fn invalidate_link_impl(
        &self,
        source_id: &str,
        target_id: &str,
        relation: &str,
        valid_until: Option<&str>,
        actor: Option<&str>,
    ) -> StoreResult<crate::store::KgInvalidateRow> {
        let source_id = source_id.to_string();
        let target_id = target_id.to_string();
        let relation = relation.to_string();
        let valid_until = valid_until.map(str::to_string);
        let actor = actor.map(str::to_string);
        self.with_write(move |conn| {
            let source_id = source_id.as_str();
            let target_id = target_id.as_str();
            let relation = relation.as_str();
            let valid_until = valid_until.as_deref();
            let actor = actor.as_deref();
            // #3203 — carry the ACTING principal into the audit leaf.
            match db::invalidate_link(conn, source_id, target_id, relation, valid_until, actor)
                .map_err(box_err)?
            {
                Some(res) => Ok(crate::store::KgInvalidateRow {
                    found: true,
                    valid_until: res.valid_until,
                    previous_valid_until: res.previous_valid_until,
                }),
                None => Ok(crate::store::KgInvalidateRow {
                    found: false,
                    valid_until: String::new(),
                    previous_valid_until: None,
                }),
            }
        })
        .await
    }

    /// FX-C2-batch5 — outbound knowledge-graph traversal. Thin
    /// delegate to `db::kg_query`; projects the per-hop SQLite
    /// `KgQueryNode` rows into the SAL `KgQueryRow` shape.
    pub(super) async fn kg_query_impl(
        &self,
        source_id: &str,
        max_depth: usize,
        include_invalidated: bool,
    ) -> StoreResult<Vec<crate::store::KgQueryRow>> {
        let source_id = source_id.to_string();
        self.with_read(move |conn| {
            let source_id = source_id.as_str();
            let nodes = db::kg_query(
                conn,
                source_id,
                max_depth,
                None,
                None,
                None,
                include_invalidated,
            )
            .map_err(box_err)?;
            Ok(nodes
                .into_iter()
                .map(|n| crate::store::KgQueryRow {
                    target_id: n.target_id,
                    relation: n.relation,
                    depth: n.depth,
                    path: n.path,
                    // #3424 — carry the five display fields the sqlite row ALREADY
                    // has. They were dropped here, which is half of why the two
                    // backends projected different wire shapes.
                    title: n.title,
                    target_namespace: n.target_namespace,
                    valid_from: n.valid_from,
                    valid_until: n.valid_until,
                    observed_by: n.observed_by,
                })
                .collect())
        })
        .await
    }

    /// FX-C2-batch5 — knowledge-graph timeline scan. Thin delegate to
    /// `db::kg_timeline`; projects the per-event SQLite
    /// `KgTimelineEvent` rows into the SAL `KgTimelineRow` shape.
    pub(super) async fn kg_timeline_impl(
        &self,
        source_id: &str,
        since: Option<&str>,
        until: Option<&str>,
        limit: Option<usize>,
    ) -> StoreResult<Vec<crate::store::KgTimelineRow>> {
        let source_id = source_id.to_string();
        let since = since.map(str::to_string);
        let until = until.map(str::to_string);
        self.with_read(move |conn| {
            let source_id = source_id.as_str();
            let since = since.as_deref();
            let until = until.as_deref();
            let events = db::kg_timeline(conn, source_id, since, until, limit).map_err(box_err)?;
            Ok(events
                .into_iter()
                .map(|e| crate::store::KgTimelineRow {
                    target_id: e.target_id,
                    relation: e.relation,
                    valid_from: e.valid_from,
                    valid_until: e.valid_until,
                    observed_by: e.observed_by,
                    title: e.title,
                    target_namespace: e.target_namespace,
                })
                .collect())
        })
        .await
    }

    /// FX-C2-batch5 — register a knowledge-graph entity. Thin delegate
    /// to `db::entity_register`; idempotent on
    /// `(canonical_name, namespace)`.
    pub(super) async fn entity_register_impl(
        &self,
        ctx: &CallerContext,
        canonical_name: &str,
        namespace: &str,
        aliases: &[String],
        extra_metadata: &serde_json::Value,
        agent_id: Option<&str>,
    ) -> StoreResult<crate::models::EntityRegistration> {
        // #8497 - owner = the caller context's verified principal, the same
        // shared rule the postgres twin applies.
        let owner = crate::identity::entity_owner::trait_entity_owner(
            &ctx.agent_id,
            agent_id,
            extra_metadata,
            namespace,
            canonical_name,
        )
        .map_err(|m| StoreError::PermissionDenied {
            action: crate::identity::entity_owner::OP_ENTITY_REGISTER.to_string(),
            target: format!("{namespace}/{canonical_name}"),
            reason: m.to_string(),
        })?;
        let ctx = ctx.clone();
        let canonical_name = canonical_name.to_string();
        let namespace = namespace.to_string();
        let aliases = aliases.to_vec();
        let extra_metadata = extra_metadata.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let canonical_name = canonical_name.as_str();
            let namespace = namespace.as_str();
            let aliases = aliases.as_slice();
            let extra_metadata = &extra_metadata;
            // #8557 — the alias merge is owner-gated on the context principal.
            let principal = crate::store::identity_sal::mutation_principal_from_context(ctx);
            db::entity_register_as(
                conn,
                canonical_name,
                namespace,
                aliases,
                extra_metadata,
                Some(&owner),
                &principal,
            )
            .map_err(|e| owner_refusal_or_backend(&e, namespace))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        ConfidenceSource, LifecycleState, Memory, MemoryKind, MemoryLinkRelation, Tier,
    };
    use crate::store::{MemoryStoreCognition, MemoryStoreCore, MemoryStoreIntrospectionKg};
    use serde_json::json;

    fn temp_store() -> (tempfile::TempDir, std::path::PathBuf, SqliteStore) {
        let base = std::env::var_os("TMPDIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let dir = tempfile::tempdir_in(base).expect("disk-backed tempdir");
        let path = dir.path().join("kg_parity.db");
        let store = SqliteStore::open(&path).expect("open sqlite store");
        (dir, path, store)
    }

    fn make_mem(id: &str, ns: &str, title: &str, owner: &str, kind: MemoryKind) -> Memory {
        let now = chrono::Utc::now().to_rfc3339();
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: id.to_string(),
            tier: Tier::Long,
            namespace: ns.to_string(),
            title: title.to_string(),
            content: format!("content for {title}"),
            tags: vec![],
            priority: 5,
            confidence: 0.9,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({"agent_id": owner}),
            reflection_depth: i32::from(kind == MemoryKind::Reflection),
            memory_kind: kind,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        }
    }

    #[tokio::test]
    async fn kg_sal_verify_link_invalidate_query_timeline_transcripts_and_entities() {
        let (_dir, path, store) = temp_store();
        let admin = CallerContext::for_admin("ai:admin");
        let alice = CallerContext::for_agent("ai:alice");
        let bob = CallerContext::for_agent("ai:bob");

        let a_id = uuid::Uuid::new_v4().to_string();
        let b_id = uuid::Uuid::new_v4().to_string();
        let refl_id = uuid::Uuid::new_v4().to_string();
        store
            .store(
                &alice,
                &make_mem(
                    &a_id,
                    "kg-ns",
                    "node-a",
                    "ai:alice",
                    MemoryKind::Observation,
                ),
            )
            .await
            .expect("store a");
        store
            .store(
                &alice,
                &make_mem(
                    &b_id,
                    "kg-ns",
                    "node-b",
                    "ai:alice",
                    MemoryKind::Observation,
                ),
            )
            .await
            .expect("store b");
        store
            .store(
                &alice,
                &make_mem(
                    &refl_id,
                    "kg-ns",
                    "refl-1",
                    "ai:alice",
                    MemoryKind::Reflection,
                ),
            )
            .await
            .expect("store refl");

        // Unsigned link + reflects_on link + signed link
        let now = chrono::Utc::now().to_rfc3339();
        let unsigned_link = MemoryLink {
            source_id: a_id.clone(),
            target_id: b_id.clone(),
            relation: MemoryLinkRelation::RelatedTo,
            created_at: now.clone(),
            valid_from: Some(now.clone()),
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        store.link(&alice, &unsigned_link).await.expect("link a->b");

        let refl_link = MemoryLink {
            source_id: refl_id.clone(),
            target_id: a_id.clone(),
            relation: MemoryLinkRelation::ReflectsOn,
            created_at: now.clone(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        store.link(&alice, &refl_link).await.expect("link refl->a");

        // Signed link: first without enrolled pubkey, then enroll pubkey, then corrupt sig
        let kp = crate::identity::keypair::generate("ai:alice").expect("kp");
        let signed_link = MemoryLink {
            source_id: b_id.clone(),
            target_id: a_id.clone(),
            relation: MemoryLinkRelation::Supersedes,
            created_at: now.clone(),
            valid_from: Some(now.clone()),
            valid_until: None,
            observed_by: Some("ai:alice".to_string()),
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        let attest = store
            .link_signed(&alice, &signed_link, Some(&kp))
            .await
            .expect("link_signed");
        assert!(!attest.is_empty());

        // verify_link: error paths (missing args, malformed link_id, not found)
        assert!(matches!(
            store
                .verify_link(VerifyFilter {
                    source_id: None,
                    target_id: None,
                    link_id: None,
                })
                .await
                .expect_err("empty filter"),
            StoreError::InvalidInput { .. }
        ));
        assert!(matches!(
            store
                .verify_link(VerifyFilter {
                    source_id: None,
                    target_id: None,
                    link_id: Some("bad-triple".to_string()),
                })
                .await
                .expect_err("bad triple"),
            StoreError::InvalidInput { .. }
        ));
        assert!(matches!(
            store
                .verify_link(VerifyFilter {
                    source_id: Some("00000000-0000-0000-0000-000000000000".to_string()),
                    target_id: None,
                    link_id: None,
                })
                .await
                .expect_err("not found"),
            StoreError::NotFound { .. }
        ));

        // verify_link: (Some(t), Some(r)) via link_id, (Some(t), None), (None, _)
        let rep_unsigned = store
            .verify_link(VerifyFilter {
                source_id: None,
                target_id: None,
                link_id: Some(format!("{a_id}|{b_id}|related_to")),
            })
            .await
            .expect("verify unsigned by link_id");
        assert!(rep_unsigned.verified);
        assert!(!rep_unsigned.signature_present);

        let rep_by_pair = store
            .verify_link(VerifyFilter {
                source_id: Some(a_id.clone()),
                target_id: Some(b_id.clone()),
                link_id: None,
            })
            .await
            .expect("verify by source+target");
        assert!(rep_by_pair.verified);

        let rep_by_src = store
            .verify_link(VerifyFilter {
                source_id: Some(a_id.clone()),
                target_id: None,
                link_id: None,
            })
            .await
            .expect("verify by source only");
        assert!(rep_by_src.verified);

        // verify_link on signed link BEFORE key is enrolled -> verified = false + finding
        let rep_no_key = store
            .verify_link(VerifyFilter {
                source_id: None,
                target_id: None,
                link_id: Some(format!("{b_id}|{a_id}|supersedes")),
            })
            .await
            .expect("verify signed without enrolled key");
        assert!(!rep_no_key.verified);
        assert!(rep_no_key.signature_present);
        assert!(!rep_no_key.findings.is_empty());

        // Enroll pubkey and re-verify -> verified = true
        {
            let conn = db::open(&path).expect("raw conn");
            db::register_agent(&conn, "ai:alice", "ai:admin", &[]).expect("reg alice");
            db::bind_agent_pubkey_with_keypair(&conn, "ai:alice", &kp).expect("bind alice");
        }
        let rep_ok = store
            .verify_link(VerifyFilter {
                source_id: None,
                target_id: None,
                link_id: Some(format!("{b_id}|{a_id}|supersedes")),
            })
            .await
            .expect("verify signed with enrolled key");
        assert!(rep_ok.verified);
        assert!(rep_ok.signed_at.is_some());

        // Corrupt signature -> verified = false + finding
        {
            let conn = db::open(&path).expect("raw conn");
            conn.execute(
                "UPDATE memory_links SET signature = ?1 WHERE source_id = ?2 AND target_id = ?3 AND relation = 'supersedes'",
                rusqlite::params![vec![0u8; 64], &b_id, &a_id],
            )
            .expect("corrupt sig");
        }
        let rep_bad = store
            .verify_link(VerifyFilter {
                source_id: None,
                target_id: None,
                link_id: Some(format!("{b_id}|{a_id}|supersedes")),
            })
            .await
            .expect("verify corrupt sig");
        assert!(!rep_bad.verified);
        assert!(!rep_bad.findings.is_empty());

        // Lineage, dependents, outbound reflects_on, reflection export (ok + NotFound)
        let _ = store
            .lineage_ancestors(&refl_id, 4)
            .await
            .expect("ancestors");
        let _ = store
            .lineage_descendants(&a_id, 4)
            .await
            .expect("descendants");
        let _ = store
            .list_dependents_of_invalidated(&a_id)
            .await
            .expect("dependents");
        let outbound = store
            .list_outbound_reflects_on(&refl_id)
            .await
            .expect("outbound reflects_on");
        assert_eq!(outbound.len(), 1);
        assert_eq!(outbound[0].target_id, a_id);

        let bundle = store
            .load_reflection_for_export(&admin, &refl_id)
            .await
            .expect("load_reflection_for_export");
        assert_eq!(bundle.reflection.id, refl_id);
        assert!(matches!(
            store
                .load_reflection_for_export(&admin, "00000000-0000-0000-0000-000000000000")
                .await
                .expect_err("missing reflection"),
            StoreError::NotFound { .. }
        ));

        // Transcripts: store, link, fetch, replay_transcript_union
        let tr = store
            .store_transcript("kg-ns", "transcript payload text")
            .await
            .expect("store_transcript");
        store
            .link_memory_transcript(&a_id, &tr.id, Some(0), Some(10))
            .await
            .expect("link_memory_transcript");
        let fetched = store
            .fetch_transcript_content(&tr.id)
            .await
            .expect("fetch_transcript_content");
        assert_eq!(fetched.as_deref(), Some("transcript payload text"));
        let union = store
            .replay_transcript_union(&a_id, Some(2))
            .await
            .expect("replay_transcript_union");
        assert_eq!(union.len(), 1);

        // list_links, get_links_for_anchor, latest_link_attest_levels, find_paths
        let links_ns = store.list_links(Some("kg-ns")).await.expect("list_links");
        assert!(links_ns.len() >= 2);
        let anchor_links = store
            .get_links_for_anchor(&a_id)
            .await
            .expect("get_links_for_anchor");
        assert!(!anchor_links.is_empty());
        let levels = store
            .latest_link_attest_levels(&[a_id.as_str(), b_id.as_str()])
            .await
            .expect("latest_link_attest_levels");
        assert!(!levels.is_empty());
        let paths = store
            .find_paths(&alice, &a_id, &b_id, Some(3), Some(5))
            .await
            .expect("find_paths");
        assert!(!paths.is_empty());

        // kg_query, kg_timeline, invalidate_link (found & not found)
        let q_rows = store.kg_query(&a_id, 2, true).await.expect("kg_query");
        assert!(!q_rows.is_empty());
        let tl_rows = store
            .kg_timeline(&a_id, None, None, Some(10))
            .await
            .expect("kg_timeline");
        assert!(!tl_rows.is_empty());
        let inv_ok = store
            .invalidate_link(&a_id, &b_id, "related_to", None, Some("ai:alice"))
            .await
            .expect("invalidate found");
        assert!(inv_ok.found);
        let inv_miss = store
            .invalidate_link(&a_id, &b_id, "contradicts", None, Some("ai:alice"))
            .await
            .expect("invalidate miss");
        assert!(!inv_miss.found);

        // entity_register & entity_get_by_alias
        let reg = store
            .entity_register(
                &alice,
                "Alpha Service",
                "kg-ns",
                &["alpha-svc".to_string()],
                &json!({}),
                Some("ai:alice"),
            )
            .await
            .expect("entity_register");
        assert_eq!(reg.canonical_name, "Alpha Service");
        let alias_hit = store
            .entity_get_by_alias("alpha-svc", Some("kg-ns"))
            .await
            .expect("entity_get_by_alias");
        assert!(alias_hit.is_some());

        // delete_link: non-owner gets Ok(false), owner gets Ok(true)
        assert!(
            !store
                .delete_link(&bob, &a_id, &b_id)
                .await
                .expect("bob delete_link refused silently")
        );
        assert!(
            store
                .delete_link(&alice, &a_id, &b_id)
                .await
                .expect("alice delete_link")
        );
    }
}
