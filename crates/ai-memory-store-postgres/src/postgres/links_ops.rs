// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use ai_memory_sal::sal_portability::link_restore_pure::{
    LinkAdmission, LinkRestoreGates, LinkRestoreOutcome, LinkTable, RestoredLink,
};

impl PostgresStore {
    pub(super) async fn link_signed_inner(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        keypair: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        self.gate_record_stop().await?;
        let attest = self.link_internal(ctx, link, keypair).await?;
        // Boids item 3 part 3 (R3 / A13): the sqlite #3324 auto-stamp's narrow
        // trigger, best-effort after the edge has committed.
        self.stamp_on_reflection_supersedes_pg(ctx, link).await;
        Ok(attest)
    }

    pub(super) async fn restore_link_inner(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        gates: LinkRestoreGates,
        tally: &mut LinkAdmission,
        warnings: &mut Vec<String>,
    ) -> StoreResult<LinkRestoreOutcome> {
        // #10388 / #10393 — the ONE attestation rule, then the ONE PG link
        // write (record stop, endpoint locks, K9 and lineage gates, FK
        // pre-flight) with the restored bytes at the proven level. #10414:
        // the ONE tally (`LinkAdmission::record`) counts what the write did,
        // the same call the SQLite write reports through.
        let row = RestoredLink::of_link(link);
        let Some(admitted) = tally.admit(&row, LinkTable::Live, warnings) else {
            return Ok(LinkRestoreOutcome::ForgedSkipped);
        };
        let (_, write) = self
            .link_write_pg(ctx, link, PgLinkWrite::Restore(admitted.level, gates))
            .await?;
        Ok(tally.record(admitted, write, &row, LinkTable::Live, warnings))
    }

    pub(super) async fn list_links_inner(
        &self,
        namespace: Option<&str>,
    ) -> StoreResult<Vec<MemoryLink>> {
        // F6 Gap 2 (v0.7.0) — surface the full link table to the
        // migrate runner. The namespace filter matches the **source**
        // memory's namespace (links live with their source — the same
        // affinity SQLite's `migrate` uses for memories), so a
        // namespace-scoped migrate captures every outbound edge.
        //
        // Ordering by `(source_id, target_id, relation)` is the SAL
        // contract — deterministic across calls and matches the unique
        // key, so a paginated migrate can resume without losing rows.
        //
        // v0.7.0 issue #860 — SELECT was widened to include `attest_level`
        // so the Postgres SAL surfaces the same attestation column the
        // SQLite `db::get_links` path promises in the
        // `memory_get_links` MCP tool docstring.
        let rows = sqlx::query(
            "SELECT ml.source_id, ml.target_id, ml.relation, ml.created_at,
                    ml.valid_from, ml.valid_until, ml.observed_by, ml.signature,
                    ml.attest_level, ml.source_cid, ml.target_cid
             FROM memory_links ml
             WHERE ($1::text IS NULL
                    OR EXISTS (SELECT 1 FROM memories m
                               WHERE m.id = ml.source_id AND m.namespace = $1))
             ORDER BY ml.source_id, ml.target_id, ml.relation",
        )
        .bind(namespace)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("list_links", e))?;

        rows.iter()
            .map(crate::postgres_export_page::pg_export_link_from_row)
            .collect()
    }

    /// PR-C pg-parity (5-agent vote `4d3ea1c5`) — postgres twin of the
    /// sqlite [`crate::mcp::recall::latest_link_attest_level_many`]
    /// decorator. One `= ANY($1)` scan over `memory_links` resolves the
    /// STRONGEST incident-edge attestation per requested id (source OR
    /// target endpoint), ranked by the shared
    /// [`crate::models::attest_rank::attest_rank`] so the verbose-recall
    /// `latest_link_attest_level` wire field is byte-identical across
    /// backends. Ids with no attested incident edge are absent from the
    /// map (the sqlite free-fn contract).
    pub(super) async fn latest_link_attest_levels_inner(
        &self,
        ids: &[&str],
    ) -> StoreResult<std::collections::HashMap<String, String>> {
        use ai_memory_core::models::AttestLevel;
        use ai_memory_core::models::attest_rank::attest_rank;

        let mut out: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        if ids.is_empty() {
            return Ok(out);
        }
        // Owned copy for the `= ANY($1)` text[] bind.
        let id_vec: Vec<String> = ids.iter().map(|s| (*s).to_string()).collect();
        // Membership set so an edge whose OTHER endpoint is out of the
        // batch only contributes to the endpoint(s) actually requested —
        // matches the sqlite free-fn's `in_batch` filter exactly.
        let in_batch: std::collections::HashSet<&str> = ids.iter().copied().collect();

        let rows = sqlx::query(
            "SELECT source_id, target_id, attest_level \
             FROM memory_links \
             WHERE source_id = ANY($1) OR target_id = ANY($1)",
        )
        .bind(&id_vec)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("latest_link_attest_levels", e))?;

        let mut best_by_id: std::collections::HashMap<String, AttestLevel> =
            std::collections::HashMap::new();
        for r in &rows {
            let source_id: String = r
                .try_get("source_id")
                .map_err(|e| to_store_err("latest_link_attest_levels source_id", e))?;
            let target_id: String = r
                .try_get("target_id")
                .map_err(|e| to_store_err("latest_link_attest_levels target_id", e))?;
            let level_opt: Option<String> = r
                .try_get(ai_memory_core::models::field_names::ATTEST_LEVEL)
                .map_err(|e| to_store_err("latest_link_attest_levels attest_level", e))?;
            let Some(level_str) = level_opt else { continue };
            let Some(level) = AttestLevel::from_str(&level_str) else {
                continue;
            };
            let rank = attest_rank(level);
            for endpoint in [&source_id, &target_id] {
                if !in_batch.contains(endpoint.as_str()) {
                    continue;
                }
                match best_by_id.get(endpoint) {
                    None => {
                        best_by_id.insert(endpoint.clone(), level);
                    }
                    Some(curr) if rank > attest_rank(*curr) => {
                        best_by_id.insert(endpoint.clone(), level);
                    }
                    _ => {}
                }
            }
        }
        for (id, level) in best_by_id {
            out.insert(id, level.as_str().to_string());
        }
        Ok(out)
    }

    /// v0.7.0 ARCH-2 followup (FX-C2) — per-anchor edge probe over
    /// Postgres. Mirrors the SQLite `db::get_links` shape: returns every
    /// row where `anchor_id` is either source or target, projects the
    /// `attest_level` + temporal-validity columns the
    /// `memory_get_links` MCP tool's docstring promises, leaves
    /// `signature` as `None` (the verifier owns that surface).
    ///
    /// Ordering: descending by `created_at`. The SQLite path naturally
    /// returns rows in this order via the legacy projection; the
    /// Postgres path makes it explicit so cross-backend wire shape is
    /// stable.
    pub(super) async fn get_links_for_anchor_inner(
        &self,
        anchor_id: &str,
    ) -> StoreResult<Vec<MemoryLink>> {
        let limit =
            i64::try_from(ai_memory_core::models::vocab::GET_LINKS_MAX_LIMIT).unwrap_or(1_000);
        let rows = sqlx::query(
            "SELECT source_id, target_id, relation, created_at,
                    valid_from, valid_until, observed_by,
                    COALESCE(attest_level, 'unsigned') AS attest_level
             FROM memory_links
             WHERE source_id = $1 OR target_id = $1
             ORDER BY created_at DESC
             LIMIT $2",
        )
        .bind(anchor_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("get_links_for_anchor", e))?;

        rows.iter()
            .map(|r| {
                let created_at: DateTime<Utc> = r
                    .try_get::<DateTime<Utc>, _>(field_names::CREATED_AT)
                    .map_err(|e| to_store_err(READ_CREATED_AT, e))?;
                let valid_from: Option<DateTime<Utc>> = r
                    .try_get::<Option<DateTime<Utc>>, _>(field_names::VALID_FROM)
                    .map_err(|e| to_store_err(READ_VALID_FROM, e))?;
                let valid_until: Option<DateTime<Utc>> = r
                    .try_get::<Option<DateTime<Utc>>, _>(field_names::VALID_UNTIL)
                    .map_err(|e| to_store_err(READ_VALID_UNTIL, e))?;
                let observed_by: Option<String> = r
                    .try_get::<Option<String>, _>(field_names::OBSERVED_BY)
                    .map_err(|e| to_store_err(READ_OBSERVED_BY, e))?;
                let relation_str: String = r
                    .try_get::<String, _>("relation")
                    .map_err(|e| to_store_err(READ_RELATION, e))?;
                let attest_level: String = r
                    .try_get::<String, _>(field_names::ATTEST_LEVEL)
                    .map_err(|e| to_store_err(READ_ATTEST_LEVEL, e))?;
                Ok(MemoryLink {
                    source_id: r
                        .try_get::<String, _>("source_id")
                        .map_err(|e| to_store_err(READ_SOURCE_ID, e))?,
                    target_id: r
                        .try_get::<String, _>("target_id")
                        .map_err(|e| to_store_err(READ_TARGET_ID, e))?,
                    // Closed-set relation parse — unknown values fall
                    // back to the canonical default. Mirrors the SQLite
                    // path's `from_str(...).unwrap_or_default()` posture.
                    relation: ai_memory_core::models::MemoryLinkRelation::from_str(&relation_str)
                        .unwrap_or_default(),
                    created_at: created_at.to_rfc3339(),
                    // Signature is intentionally not surfaced on this
                    // read path — owned by the verifier (mirrors the
                    // SQLite `db::get_links` decision).
                    signature: None,
                    observed_by,
                    valid_from: valid_from.map(|t| t.to_rfc3339()),
                    valid_until: valid_until
                        .map(ai_memory_core::models::sal_pure::render_valid_until_stamp),
                    attest_level: Some(attest_level),
                    source_cid: None,
                    target_cid: None,
                })
            })
            .collect()
    }

    /// FBL-08 (v1.0.0) — remove the directional link(s) `source_id →
    /// target_id` from the postgres store. The relational `DELETE FROM
    /// memory_links` is the source of truth (all relations between the
    /// pair, matching the sqlite `db::delete_link` contract); the AGE
    /// `memory_graph` edge mirror is unprojected best-effort in the SAME
    /// tx under `sync` projection mode so a subsequent cypher-backed
    /// `find_paths` does not traverse a phantom edge. Under `deferred`
    /// mode the AGE mirror is already read via the relational recursive-
    /// CTE, so a lagging edge is tolerated (no inline unprojection).
    pub(super) async fn delete_link_inner(
        &self,
        ctx: &CallerContext,
        source_id: &str,
        target_id: &str,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin delete_link tx", e))?;

        // #9466 / #3275 — SAL-side caller-owns gate (`FOR SHARE` inside the
        // DELETE tx via `delete_link_gate`; extracted for `qual_10` budget).
        if !delete_link_owner_9466::check_delete_link_owner(&mut tx, ctx, source_id, target_id)
            .await?
        {
            return Ok(false);
        }

        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_links = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg::read_pg_rows_where_two_cols_eq_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
                "source_id",
                source_id,
                "target_id",
                target_id,
            )
            .await?
        } else {
            Vec::new()
        };

        let res = sqlx::query("DELETE FROM memory_links WHERE source_id = $1 AND target_id = $2")
            .bind(source_id)
            .bind(target_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("delete memory_link", e))?;
        let removed = res.rows_affected() > 0;
        if removed && let Some(ref rt) = pg_ra_rt {
            for old_link in &ra_old_links {
                Self::attest_pg_row_delete_in_tx(
                    rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
                    old_link,
                )
                .await?;
            }
        }

        if removed && matches!(self.kg_backend, KgBackend::Age) {
            // #2376 (FIX #8) — unproject UNCONDITIONALLY on `KgBackend::Age`,
            // precedent-copy of `run_gc`'s unproject posture (no vote needed).
            // Pre-fix this was gated on `Sync` mode, but `kg_query`/`kg_timeline`
            // stay AGE-cypher-served under `deferred`, so an edge already drained
            // into AGE then deleted was served by cypher FOREVER — no drainer
            // work-item removes a DELETED edge. Under `deferred` the cost is one
            // best-effort statement: the SAVEPOINT already degrades any AGE
            // runtime failure to a WARN, and a still-pending (un-drained) edge's
            // DETACH-DELETE MATCH is a clean no-op (the drainer's existence-check
            // then drops the orphaned outbox row).
            //
            // Mirror the link-INSERT projection discipline (#1542): the
            // whole unprojection rides a SAVEPOINT so an AGE runtime
            // failure rolls back to a healthy outer tx and degrades to a
            // warn instead of aborting the canonical relational delete.
            sqlx::query("SAVEPOINT age_link_unprojection")
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("savepoint age_link_unprojection", e))?;
            match unproject_link_from_age_for(
                &mut tx,
                source_id,
                target_id,
                &self.age_graph_name,
                self.age_session_ready,
            )
            .await
            {
                Ok(()) => {
                    sqlx::query("RELEASE SAVEPOINT age_link_unprojection")
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| to_store_err("release savepoint age_link_unprojection", e))?;
                }
                Err(e) if is_age_runtime_failure(&e) => {
                    sqlx::query("ROLLBACK TO SAVEPOINT age_link_unprojection")
                        .execute(&mut *tx)
                        .await
                        .map_err(|e2| {
                            to_store_err("rollback savepoint age_link_unprojection", e2)
                        })?;
                    tracing::warn!(
                        target: TRACE_TARGET_KG,
                        source_id = %source_id,
                        target_id = %target_id,
                        err = %e,
                        "AGE edge unprojection skipped on link delete — \
                         relational memory_links row(s) still removed. \
                         kg_query/kg_timeline may traverse a phantom edge until \
                         the projection is rebuilt; the relational CTE (and \
                         find_paths, which uses it) is correct."
                    );
                }
                Err(e) => return Err(e),
            }
        }

        let anchor = if removed {
            // #10830 (`S3-P1-2`) — atomic in-tx `memory_link.deleted` audit row.
            lease_audit_7098::append_op_audit_in_tx(
                &mut tx,
                ai_memory_security::signed_events::event_types::MEMORY_LINK_DELETED,
                ctx.effective_principal(),
                &[source_id, target_id],
            )
            .await
            .map_err(|e| to_store_err("delete_link audit", e))?
        } else {
            ai_memory_security::governance::audit::PendingAuditAnchor::none()
        };

        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("commit delete_link tx", e))?;
        Ok(removed)
    }

    /// #4447 — `links[]` with the in-transaction peer-scope re-check.
    pub(super) async fn apply_remote_link_authorized_inner(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        attest_level: &str,
        authorize_stored: ai_memory_sal::sal_types::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<()> {
        self.gate_record_stop().await?;
        self.apply_remote_link_inner(ctx, link, attest_level, Some(authorize_stored))
            .await
    }

    pub(super) async fn link_memory_transcript_inner(
        &self,
        memory_id: &str,
        transcript_id: &str,
        span_start: Option<i64>,
        span_end: Option<i64>,
    ) -> StoreResult<()> {
        let ra_rt = self.row_attest_runtime();
        crate::postgres_parity::link_memory_transcript(
            &self.pool,
            memory_id,
            transcript_id,
            span_start,
            span_end,
            ra_rt.as_ref(),
        )
        .await
    }

    pub(super) async fn export_links_inner(&self) -> StoreResult<Vec<MemoryLink>> {
        // #10409 / #10388 L-1 — match `export_links_with_attestation` and
        // `SqliteStore::export_links`: omit `"unsigned"` (`attest_level: None`)
        // while keeping non-unsigned levels (`self_signed`, `peer_attested`, …)
        // so both backends emit identical link shapes (while `list_links` keeps
        // surfacing the stored level verbatim for read APIs).
        let mut links = self.list_links(None).await?;
        for link in &mut links {
            if link.attest_level.as_deref()
                == Some(ai_memory_core::models::AttestLevel::Unsigned.as_str())
            {
                link.attest_level = None;
            }
        }
        Ok(links)
    }

    pub(super) async fn export_links_page_inner(
        &self,
        scope: &ai_memory_security::export_paging::ExportPageScope,
        survivors: &std::collections::HashSet<String>,
    ) -> StoreResult<ai_memory_security::export_paging::ExportLinksPage> {
        crate::postgres_export_page::export_links_page(
            &self.pool,
            scope,
            survivors,
            Self::row_to_memory_scan,
        )
        .await
    }

    pub(super) async fn verify_link_inner(
        &self,
        filter: VerifyFilter,
    ) -> StoreResult<VerifyLinkReport> {
        if filter.source_id.is_none() && filter.link_id.is_none() {
            return Err(StoreError::InvalidInput {
                detail: ai_memory_core::errors::msg::VERIFY_LINK_ARGS_REQUIRED.to_string(),
            });
        }
        // Resolve the (source, target?, relation?) triple identically
        // to the SQLite path so the wire shape is stable.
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

        let row_opt = match (target_id.as_deref(), relation_filter.as_deref()) {
            (Some(t), Some(r)) => sqlx::query(
                "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                        observed_by, signature, attest_level, source_cid, target_cid
                 FROM memory_links \
                 WHERE source_id = $1 AND target_id = $2 AND relation = $3 \
                 LIMIT 1",
            )
            .bind(&source_id)
            .bind(t)
            .bind(r)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err(CTX_VERIFY_LINK_SELECT, e))?,
            (Some(t), None) => sqlx::query(
                "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                        observed_by, signature, attest_level, source_cid, target_cid
                 FROM memory_links \
                 WHERE source_id = $1 AND target_id = $2 \
                 ORDER BY created_at ASC LIMIT 1",
            )
            .bind(&source_id)
            .bind(t)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err(CTX_VERIFY_LINK_SELECT, e))?,
            (None, _) => sqlx::query(
                "SELECT source_id, target_id, relation, created_at, valid_from, valid_until, \
                        observed_by, signature, attest_level, source_cid, target_cid
                 FROM memory_links \
                 WHERE source_id = $1 \
                 ORDER BY created_at ASC LIMIT 1",
            )
            .bind(&source_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err(CTX_VERIFY_LINK_SELECT, e))?,
        };

        let Some(row) = row_opt else {
            return Err(StoreError::NotFound {
                id: format!(
                    "link {source_id} -> {} {}",
                    target_id.as_deref().unwrap_or("?"),
                    relation_filter.as_deref().unwrap_or("?")
                ),
            });
        };

        let src: String = row
            .try_get("source_id")
            .map_err(|e| to_store_err(READ_SOURCE_ID, e))?;
        let tgt: String = row
            .try_get("target_id")
            .map_err(|e| to_store_err(READ_TARGET_ID, e))?;
        let rel: String = row
            .try_get("relation")
            .map_err(|e| to_store_err(READ_RELATION, e))?;
        let ca: DateTime<Utc> = row
            .try_get(field_names::CREATED_AT)
            .map_err(|e| to_store_err(READ_CREATED_AT, e))?;
        let vf: Option<DateTime<Utc>> = row
            .try_get(field_names::VALID_FROM)
            .map_err(|e| to_store_err(READ_VALID_FROM, e))?;
        let vu: Option<DateTime<Utc>> = row
            .try_get(field_names::VALID_UNTIL)
            .map_err(|e| to_store_err(READ_VALID_UNTIL, e))?;
        let obs: Option<String> = row
            .try_get(field_names::OBSERVED_BY)
            .map_err(|e| to_store_err(READ_OBSERVED_BY, e))?;
        let sig: Option<Vec<u8>> = row
            .try_get("signature")
            .map_err(|e| to_store_err("read signature", e))?;
        let attest: Option<String> = row
            .try_get(field_names::ATTEST_LEVEL)
            .map_err(|e| to_store_err(READ_ATTEST_LEVEL, e))?;
        let source_cid: Option<String> = row.try_get(field_names::SOURCE_CID).ok().flatten();
        let target_cid: Option<String> = row.try_get(field_names::TARGET_CID).ok().flatten();

        let attest_level = attest.unwrap_or_else(|| {
            ai_memory_core::models::AttestLevel::Unsigned
                .as_str()
                .to_string()
        });
        let signature_present = sig.is_some();
        let mut findings: Vec<String> = Vec::new();

        // v0.7.0.1 G3 — re-derive the canonical RFC3339 strings from
        // the microsecond-precision TIMESTAMPTZ round-trip. The sign
        // path in `link_internal` truncates to microseconds before
        // signing AND before INSERT, so the verify path's CBOR bytes
        // must come from the same precision. `to_rfc3339()` on a value
        // already truncated to µs is a no-op, so this is defensive
        // belt-and-braces — if a future writer commits a higher-
        // precision value, this normalization clamps it back to what
        // the column actually stored.
        let ca_str = truncate_to_microseconds(ca).to_rfc3339();
        let vf_str = vf.map(|t| truncate_to_microseconds(t).to_rfc3339());
        let vu_str = vu.map(|t| truncate_to_microseconds(t).to_rfc3339());

        let verified = if signature_present {
            let observed = obs.as_deref().unwrap_or("");
            let keys = self
                .lookup_verifying_keys_at_pg(observed, Some(ca.timestamp()))
                .await?;
            if keys.is_empty() {
                findings.push(format!(
                    "signature present but no enrolled public key for observed_by={observed}"
                ));
                false
            } else {
                let signable_v2 = ai_memory_security::identity::sign::SignableLinkV2 {
                    v1: ai_memory_security::identity::sign::SignableLink {
                        src_id: &src,
                        dst_id: &tgt,
                        relation: &rel,
                        observed_by: obs.as_deref(),
                        created_at: Some(ca_str.as_str()),
                        valid_from: vf_str.as_deref(),
                        valid_until: vu_str.as_deref(),
                    },
                    source_cid: source_cid.as_deref(),
                    target_cid: target_cid.as_deref(),
                };
                let sig_bytes = sig.as_deref().unwrap_or(&[]);
                match ai_memory_security::identity::verify::verify_link_v2_with_any_key(
                    &keys,
                    &signable_v2,
                    sig_bytes,
                ) {
                    Ok(_) => true,
                    Err(e) => {
                        findings.push(ai_memory_core::errors::msg::signature_verify_failed(e));
                        false
                    }
                }
            }
        } else {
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
                vf_str
            } else {
                None
            },
            findings,
        })
    }

    pub(super) async fn invalidate_link_inner(
        &self,
        source_id: &str,
        target_id: &str,
        relation: &str,
        valid_until: Option<&str>,
        actor: Option<&str>,
    ) -> StoreResult<KgInvalidateRow> {
        // Delegate to the inherent `kg_invalidate` method which carries
        // the AGE↔CTE dual-path fallback discipline. The trait method
        // is the canonical surface; `kg_invalidate_via_store` (the
        // pre-trait `as_any_for_postgres` downcast hatch) is preserved
        // for back-compat but new callers should reach via the trait.
        self.kg_invalidate(source_id, target_id, relation, valid_until, actor)
            .await
    }

    // ------------------------------------------------------------------
    // v0.7.0 ARCH-2 FX-C2-batch5 — final 6 trait additions
    // ------------------------------------------------------------------

    /// FX-C2-batch5 — outbound knowledge-graph traversal via the SAL
    /// trait. Delegates to the inherent `kg_query_with_history` (the
    /// 3-arg variant) which itself resolves AGE vs the CTE fallback at
    /// adapter connect time.
    pub(super) async fn kg_query_inner(
        &self,
        source_id: &str,
        max_depth: usize,
        include_invalidated: bool,
    ) -> StoreResult<Vec<ai_memory_sal::KgQueryRow>> {
        self.kg_query_with_history(source_id, max_depth, include_invalidated)
            .await
    }
}
