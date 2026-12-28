// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) async fn pg_invalidate_link_relational_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    source_id: &str,
    target_id: &str,
    relation: &str,
    stamp: &str,
    actor: Option<&str>,
    ra_rt: Option<&row_attest_pg::PgRowAttestRuntime>,
) -> StoreResult<Option<PgLinkInvalidation>> {
    let prior_row: Option<(
        Option<DateTime<Utc>>,
        Option<Vec<u8>>,
        Option<String>,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT valid_until, signature, observed_by, valid_from, created_at \
         FROM memory_links \
         WHERE source_id = $1 AND target_id = $2 AND relation = $3 \
         FOR UPDATE",
    )
    .bind(source_id)
    .bind(target_id)
    .bind(relation)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| to_store_err("kg_invalidate prior read", e))?;

    let Some((prior, prior_signature, observed_by, prior_valid_from, prior_created_at)) = prior_row
    else {
        return Ok(None);
    };
    let ra_old_link = if ra_rt.is_some() {
        PostgresStore::mark_tx_row_attest_armed(tx).await?;
        row_attest_pg::read_pg_row_by_text_pk_in_tx(
            tx,
            ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
            &[source_id, target_id, relation],
        )
        .await?
    } else {
        None
    };
    let was_signed = prior_signature.is_some();

    let update_sql = if was_signed {
        "UPDATE memory_links \
         SET valid_until = $4::TIMESTAMPTZ, signature = NULL, attest_level = 'unsigned' \
         WHERE source_id = $1 AND target_id = $2 AND relation = $3 \
         RETURNING valid_until"
    } else {
        "UPDATE memory_links SET valid_until = $4::TIMESTAMPTZ \
         WHERE source_id = $1 AND target_id = $2 AND relation = $3 \
         RETURNING valid_until"
    };
    let now_until: Option<DateTime<Utc>> = sqlx::query_scalar(update_sql)
        .bind(source_id)
        .bind(target_id)
        .bind(relation)
        .bind(stamp)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| to_store_err("cte kg_invalidate", e))?;
    if let Some(rt) = ra_rt {
        row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
            rt,
            tx,
            ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
            ra_old_link,
            &[source_id, target_id, relation],
        )
        .await?;
    }

    let anchor = if was_signed {
        let valid_from_str = prior_valid_from.map(|t| t.to_rfc3339());
        let created_at_str = truncate_to_microseconds(prior_created_at).to_rfc3339();
        // #3281 — hash the CANONICAL `stamp` (already
        // `crate::storage::canonicalize_valid_until_stamp`-normalized by the
        // caller), NOT `now_until.to_rfc3339()` re-rendered from the DB
        // readback. This is the exact byte the sqlite twin stamps and hashes,
        // so the `memory_link.invalidated` audit leaf is identical across
        // backends by construction — no dependence on the `TIMESTAMPTZ`
        // parse/re-render round-trip reproducing the wire form. `now_until` is
        // still used verbatim for the returned `previous`/`new` pair below.
        let signable = ai_memory_security::identity::sign::SignableLink {
            src_id: source_id,
            dst_id: target_id,
            relation,
            observed_by: observed_by.as_deref(),
            created_at: Some(created_at_str.as_str()),
            valid_from: valid_from_str.as_deref(),
            valid_until: Some(stamp),
        };
        let cbor = ai_memory_security::identity::sign::canonical_cbor(&signable).map_err(|e| {
            StoreError::IntegrityFailed {
                detail: format!("kg_invalidate canonical_cbor: {e}"),
            }
        })?;
        let payload_hash = ai_memory_security::signed_events::payload_hash(&cbor);
        // #3203 — the ACTING principal, byte-identical to the sqlite twin.
        // NEVER the original attester (`observed_by`): that would name the
        // peer which signed the edge as the actor of an invalidation it never
        // performed. `observed_by`'s identity instead travels inside the CBOR
        // that `payload_hash` commits to, and its Ed25519 proof stays in the
        // `signature` column below. `None` records the `system` sentinel — an
        // honest "unattributed substrate path", never a borrowed identity.
        let event_agent = actor
            .unwrap_or(ai_memory_security::identity::sentinels::SYSTEM_PRINCIPAL)
            .to_string();
        let event_id = uuid::Uuid::new_v4().to_string();
        pg_append_signed_event_with_chain_in_tx(
            tx,
            PgSignedEventInsert {
                id: &event_id,
                agent_id: &event_agent,
                event_type: ai_memory_security::signed_events::event_types::MEMORY_LINK_INVALIDATED,
                payload_hash: &payload_hash,
                signature: prior_signature.as_deref(),
                attest_level: ai_memory_core::models::AttestLevel::Unsigned.as_str(),
                timestamp: Utc::now(),
                // Parity with the sqlite twin: no triggering cause is bound on
                // the supersession path on either backend.
                cause_hash: None,
            },
        )
        .await
        .map_err(|e| to_store_err("kg_invalidate append signed_event", e))?
    } else {
        ai_memory_security::governance::audit::PendingAuditAnchor::none()
    };

    Ok(Some((prior, now_until, anchor)))
}

/// Default depth used by [`PostgresStore::find_paths`] when the caller
/// omits `max_depth`. Mirrors `crate::db::FIND_PATHS_DEFAULT_DEPTH`.
pub(super) const FIND_PATHS_DEFAULT_DEPTH_SAL: usize = 4;

/// Hard ceiling on traversal depth supported by
/// [`PostgresStore::find_paths`]. Mirrors
/// `crate::db::FIND_PATHS_MAX_DEPTH`.
pub(super) const FIND_PATHS_MAX_DEPTH_SAL: usize = 7;

/// Default cap on paths returned by [`PostgresStore::find_paths`] when
/// the caller omits `max_results`. Mirrors
/// `crate::db::FIND_PATHS_DEFAULT_LIMIT`.
pub(super) const FIND_PATHS_DEFAULT_LIMIT_SAL: usize = 10;

/// Hard ceiling on paths returned by [`PostgresStore::find_paths`].
/// Mirrors `crate::db::FIND_PATHS_MAX_LIMIT`.
pub(super) const FIND_PATHS_MAX_LIMIT_SAL: usize = 50;

/// Common pre-flight check shared by both `find_paths` branches. Pulled
/// out so the dispatcher's contract — "0 and >FIND_PATHS_MAX_DEPTH_SAL
/// always error before we touch the wire" — survives a future refactor
/// that splits the branches into separate modules.
pub(super) fn validate_find_paths_depth(max_depth: usize) -> StoreResult<()> {
    if max_depth == 0 {
        return Err(StoreError::InvalidInput {
            detail: ai_memory_core::errors::msg::MAX_DEPTH_MIN.to_string(),
        });
    }
    if max_depth > FIND_PATHS_MAX_DEPTH_SAL {
        return Err(StoreError::InvalidInput {
            detail: format!(
                "max_depth={max_depth} exceeds supported depth={FIND_PATHS_MAX_DEPTH_SAL}"
            ),
        });
    }
    Ok(())
}

impl PostgresStore {
    /// Mark a KG link as superseded — v0.7 Track J dispatcher.
    ///
    /// Routes on the [`KgBackend`] resolved at [`Self::connect`] time
    /// (J1 substrate). When AGE is installed the supersession runs as
    /// a Cypher `MATCH (a)-[r]->(b) … WHERE r.relation = $rel … SET
    /// r.valid_until` over the `memory_graph` projection (untyped +
    /// bound-param relation filter so EVERY relation is invalidated, #2793);
    /// otherwise we fall back to a plain `UPDATE memory_links` that mirrors
    /// the SQLite shape in
    /// `db::invalidate_link`.
    ///
    /// Both branches return rows in the same [`KgInvalidateRow`] shape
    /// so the upper-layer `memory_kg_invalidate` handler can stay
    /// backend-blind, mirroring J2/J3's pattern for `kg_query` and
    /// `kg_timeline`.
    ///
    /// `valid_until` defaults to the current wall-clock time in
    /// RFC3339 form when `None`. Idempotent: calling repeatedly
    /// overwrites the prior `valid_until` (the prior value is returned
    /// in `previous_valid_until` so callers can detect the overwrite).
    /// When the `(source_id, target_id, relation)` triple does not
    /// match an existing link the returned row carries `found = false`
    /// so the SAL shape distinguishes "no-op" from "applied" the same
    /// way the SQLite path does (via `Option::None`).
    ///
    /// G14 audit-edge emission lives in the upper-layer handler —
    /// keeping it there means both backends share a single
    /// invalidation-event call site rather than duplicating webhook
    /// dispatch into the SAL layer.
    ///
    /// # Errors
    ///
    /// Returns `StoreError::BackendUnavailable` for any sqlx or AGE
    /// error.
    pub async fn kg_invalidate(
        &self,
        source_id: &str,
        target_id: &str,
        relation: &str,
        valid_until: Option<&str>,
        actor: Option<&str>,
    ) -> StoreResult<KgInvalidateRow> {
        // #3203 / Fable #3237 item 1 — same #1955 R45 fence the sqlite
        // `db::invalidate_link` path has. A supersession mutates
        // `memory_links` and appends a `signed_events` leaf; without
        // this gate it landed while the record plane was STOPPED.
        // One call at the dispatcher covers CTE, Cypher, and
        // `kg_invalidate_via_store`.
        self.gate_record_stop().await?;
        // v0.7.0 S6-M3 — AGE Cypher dispatcher. Same dual-path
        // discipline as `kg_query` / `kg_timeline`. When AGE is
        // available we set the `valid_until` property through Cypher
        // so the property-graph projection stays in sync with
        // `memory_links`; otherwise we update the relational table
        // directly.
        // v0.7.0 fold-A2A1.3 (#700) — runtime AGE→CTE graceful
        // fallback for the invalidation path. The CTE branch also
        // performs an idempotent UPDATE so a re-issue against the
        // relational table after an AGE-side failure is safe — and
        // `kg_invalidate_cypher` mirrors its SET back into
        // `memory_links` so the CTE branch returns the same
        // `previous_valid_until` shape on a retry.
        match self.kg_backend {
            KgBackend::Age => {
                match self
                    .kg_invalidate_cypher(source_id, target_id, relation, valid_until, actor)
                    .await
                {
                    Ok(row) => Ok(row),
                    Err(err) if is_age_runtime_failure(&err) => {
                        warn_age_fallback(
                            ai_memory_security::governance::action_labels::KG_INVALIDATE,
                            source_id,
                            &err,
                        );
                        self.kg_invalidate_cte(source_id, target_id, relation, valid_until, actor)
                            .await
                    }
                    Err(err) => Err(err),
                }
            }
            KgBackend::Cte => {
                self.kg_invalidate_cte(source_id, target_id, relation, valid_until, actor)
                    .await
            }
        }
    }

    /// Cypher (Apache AGE) implementation of `kg_invalidate`.
    ///
    /// Wraps a `MATCH (a)-[r]->(b) … WHERE r.relation = $rel … SET
    /// r.valid_until` over the `memory_graph` projection in the
    /// `cypher('memory_graph', ...)` set-returning function. The pattern is
    /// UNTYPED with the relation scoped by the bound `r.relation = $rel`
    /// filter (#2793) so the AGE edge is stamped for every relation the #2792
    /// `kg_query` traverses, not only `related_to`. Parameter
    /// passing uses AGE's `$vars` syntax through a JSON-encoded second
    /// argument so the source/target ids and the timestamp are bound
    /// — never interpolated — into the Cypher body.
    ///
    /// Two-step traversal: a `MATCH ... RETURN r.valid_until` first
    /// captures the prior value (so the dispatcher can populate
    /// `previous_valid_until`), then the same triple is matched again
    /// with `SET r.valid_until = $now RETURN count(r)`. Both run
    /// inside a single AGE transaction so a parallel writer can't
    /// interleave between the read and the SET. The two-step shape
    /// mirrors the SQLite path in `db::invalidate_link` which also
    /// SELECTs the prior row before UPDATEing it.
    ///
    /// AGE's `cypher()` SRF returns no rows when the MATCH misses —
    /// we map that to `found = false` so the upper-layer wire shape
    /// matches the CTE branch exactly.
    ///
    /// # Errors
    ///
    /// Returns `StoreError::BackendUnavailable` for any sqlx or AGE
    /// error.
    pub async fn kg_invalidate_cypher(
        &self,
        source_id: &str,
        target_id: &str,
        relation: &str,
        valid_until: Option<&str>,
        actor: Option<&str>,
    ) -> StoreResult<KgInvalidateRow> {
        self.gate_record_stop().await?;
        // #3281 — canonicalize `valid_until` IDENTICALLY to the sqlite twin
        // (`crate::storage::canonicalize_valid_until_stamp`) so the stored
        // stamp AND the `memory_link.invalidated` audit-leaf pre-image are
        // byte-identical across backends for the same logical invalidation.
        let stamp = ai_memory_core::models::sal_pure::canonicalize_valid_until_stamp(valid_until);

        // AGE requires `ag_catalog` on the search path and the
        // extension loaded into the session. Both are session-local
        // — sqlx hands each query a fresh connection from the pool
        // so we issue them as part of the same transaction to keep
        // them in scope. Same shape as `kg_query_cypher` and
        // `kg_timeline_cypher`.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err(CTX_BEGIN_AGE_TX, e))?;

        if !self.age_session_ready {
            load_age_tolerated(&mut tx).await?;
            sqlx::query(SQL_SET_AGE_SEARCH_PATH)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err(CTX_SET_SEARCH_PATH, e))?;
        }

        // Step 1: capture the prior `valid_until` so the wire-shape
        // can surface it. We bind the ids + relation through AGE's
        // `$vars` JSON so user input is never interpolated.
        //
        // #2793 — the relationship pattern is UNTYPED (`-[r]->`), NOT the
        // pre-fix `-[r:related_to]->`. The edge is scoped to the exact
        // relation by the BOUND-param property filter `r.relation = $rel`
        // (`project_link_into_age` writes `{relation: $rel}` on every edge),
        // so no relation is interpolated into the Cypher. Pre-fix the
        // hardcoded `related_to` LABEL missed EVERY non-`related_to` edge, so
        // this read returned zero rows and the whole invalidation fell through
        // to `kg_invalidate_cte` — which stamps the RELATIONAL row only,
        // leaving the AGE edge's `valid_until` unset. Now that #2792 makes the
        // current-view `kg_query` traverse all nine relations, that left an
        // invalidated `supersedes` / `contradicts` / … edge STILL VISIBLE in
        // the AGE current view (a WRONG result). Untyped + property-filter
        // stamps the correct edge for every relation (verified live on AGE
        // 1.6.0).
        let read_cypher = "MATCH (a)-[r]->(b) \
             WHERE a.id = $src AND b.id = $dst AND r.relation = $rel \
             RETURN r.valid_until AS prior";
        // #2511 — bare `agtype`-typed `$1` Param, not an inlined
        // `'{…}'::agtype` literal (which AGE's analyzer rejects). See
        // [`Agtype`].
        let read_params =
            age_params_jsonb(&[("src", source_id), ("dst", target_id), ("rel", relation)]);
        let read_sql = format!(
            "SELECT prior FROM cypher('{}', $$ {read_cypher} $$, $1) AS (prior agtype)",
            self.age_graph_name
        );
        let prior_rows = sqlx::query(&read_sql)
            .bind(Agtype(read_params))
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| to_store_err("cypher kg_invalidate read", e))?;

        if prior_rows.is_empty() {
            // #2375 (FIX #7) — MATCH-miss fall-through. Under
            // `AI_MEMORY_AGE_PROJECTION_MODE=deferred` a freshly-written link
            // exists relationally + in `kg_projection_outbox` but is NOT YET in
            // AGE, so this MATCH misses. Returning `found=false` here would
            // SILENTLY DROP the invalidation — the relational `memory_links`
            // UPDATE below is on the HIT path only. Commit this AGE tx first (so
            // the `SET LOCAL` search_path does not leak across the pool checkout)
            // then fall through to `kg_invalidate_cte`'s relational
            // `UPDATE ... RETURNING`, so a relationally-present edge is ALWAYS
            // invalidated regardless of projection lag (also covers a
            // projected-then-unprojected edge and a quarantined-outbox edge). The
            // drainer re-reads `valid_until` from `memory_links` at projection
            // time (#2377 FIX #9), so the deferred AGE edge lands
            // already-invalidated. A truly-absent edge still returns
            // `found=false` from the CTE — same contract as before.
            tx.commit()
                .await
                .map_err(|e| to_store_err(CTX_COMMIT_AGE_TX, e))?;
            return self
                .kg_invalidate_cte(source_id, target_id, relation, valid_until, actor)
                .await;
        }

        // #2511 — `r.valid_until` is ABSENT on every never-yet-invalidated
        // edge, and AGE returns an absent property as SQL NULL. Reading it
        // as REQUIRED raised `UnexpectedNull` → `BackendUnavailable` →
        // `is_age_runtime_failure` → the WHOLE cypher invalidation fell
        // back to `kg_invalidate_cte`, which updates the RELATIONAL mirror
        // ONLY — so the AGE edge kept no `valid_until` and `kg_query`'s
        // current view (correctly) kept returning the invalidated edge.
        // That is the #2511 follow-up regression; NULL means "no previous
        // valid_until", which is exactly `None`.
        let prior_raw = age_cell_text_opt(&prior_rows[0], "prior", "read prior valid_until")?;
        // #10049 — the graph stores the AGE stamp form (`+00:00`); the wire
        // value is the canonical `Z` form, as for `valid_until` below.
        let previous_valid_until = prior_raw
            .as_deref()
            .and_then(agtype_optional_string)
            .map(|p| ai_memory_core::models::sal_pure::canonicalize_valid_until_stamp(Some(&p)));

        // Step 2: SET r.valid_until = $now and count the affected
        // edge. We rely on AGE's identity to atomically rewrite the
        // edge property — Cypher's SET semantics replace the property
        // value (no append). count(r) returns the number of edges
        // that matched the WHERE; for a unique (src, dst, rel) triple
        // this is 1, but we don't assume — duplicate edges would show
        // up here and the dispatcher's contract is the same either
        // way (the prior value already came from row[0]).
        // #2793 — UNTYPED pattern (see the read_cypher note above): the
        // relation is scoped by the bound `r.relation = $rel` filter, never
        // interpolated, so this SET stamps the AGE edge for EVERY relation the
        // #2792 `kg_query` now traverses, not only `related_to`.
        let write_cypher = "MATCH (a)-[r]->(b) \
             WHERE a.id = $src AND b.id = $dst AND r.relation = $rel \
             SET r.valid_until = $now \
             RETURN count(r) AS affected";
        // #2511 — bare `agtype`-typed `$1` Param (see [`Agtype`]). Pre-fix
        // this SET never executed on ANY AGE deployment: the analyzer
        // rejected the statement and the dispatcher re-ran the whole
        // invalidation through `kg_invalidate_cte`, leaving the AGE-side
        // edge property un-invalidated while the relational mirror moved.
        // #10049 — the AGE edge stores the instant in the one AGE stamp form
        // ([`age_stamp`], `+00:00`) that every other AGE writer and a native
        // restore's re-projection use; the canonical `Z` form `stamp` stays the
        // relational value and the returned wire value. A stamp that does not
        // parse is bound unchanged (the relational write below refuses it).
        let age_now = chrono::DateTime::parse_from_rfc3339(&stamp)
            .map_or_else(|_| stamp.clone(), |dt| age_stamp(dt.with_timezone(&Utc)));
        let write_params = age_params_jsonb(&[
            ("src", source_id),
            ("dst", target_id),
            ("rel", relation),
            ("now", &age_now),
        ]);
        let write_sql = format!(
            "SELECT affected FROM cypher('{}', $$ {write_cypher} $$, $1) AS \
             (affected agtype)",
            self.age_graph_name
        );
        let _ = sqlx::query(&write_sql)
            .bind(Agtype(write_params))
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| to_store_err("cypher kg_invalidate set", e))?;

        // Mirror the SET into the relational `memory_links` row so the
        // CTE-side reads and the AGE-side reads stay aligned. The AGE
        // projection lags behind a relational `UPDATE` in deployments
        // that lack a sync trigger; doing both writes here is the same
        // dual-write contract J2/J3 already rely on for the read path.
        // #2511 — `$4::TIMESTAMPTZ`, matching `kg_invalidate_cte`'s twin
        // exactly. `stamp` is an RFC3339 STRING and `memory_links.valid_until`
        // is `TIMESTAMPTZ`; postgres refuses a bare `text` parameter there
        // (`column "valid_until" is of type timestamp with time zone but
        // expression is of type text`). This mirror UPDATE runs AFTER the AGE
        // `SET r.valid_until` in the SAME transaction, so the error rolled the
        // AGE write back too and `is_age_runtime_failure` then re-ran the whole
        // invalidation through `kg_invalidate_cte` — relational-only. Net
        // effect: the AGE edge was NEVER invalidated and `kg_query`'s
        // current view kept serving it. Latent since v0.7.0 because the cypher
        // read above was parse-rejected long before control reached this line.
        //
        // #3178 — the mirror now runs the FULL relational supersession
        // contract (clear the signing surface on a previously signed row +
        // append the `memory_link.invalidated` audit leaf), not just the
        // `valid_until` stamp. It shares `pg_invalidate_link_relational_in_tx`
        // with `kg_invalidate_cte` so an AGE deployment and a vanilla-pgvector
        // deployment cannot end up with different durable rows for the same
        // supersession — which is exactly how the pre-fix gap would have been
        // reintroduced had only the CTE branch been repaired. The AGE branch
        // keeps its OWN `previous_valid_until` (read from the graph above), so
        // only the helper's audit anchor is kept here (#7241: emitted after
        // the COMMIT).
        let ra_rt = self.row_attest_runtime();
        let anchor = pg_invalidate_link_relational_in_tx(
            &mut tx,
            source_id,
            target_id,
            relation,
            &stamp,
            actor,
            ra_rt.as_ref(),
        )
        .await?
        .map(|(_, _, anchor)| anchor)
        .unwrap_or_default();

        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err(CTX_COMMIT_AGE_TX, e))?;

        Ok(KgInvalidateRow {
            found: true,
            valid_until: stamp,
            previous_valid_until,
        })
    }

    /// SQL fallback for `kg_invalidate` on Postgres.
    ///
    /// Mirrors the SQLite query in `db::invalidate_link` so deployments
    /// running vanilla Postgres (no AGE extension) get the same
    /// supersession semantics. Returns the shared [`KgInvalidateRow`] shape so
    /// the dispatcher in [`Self::kg_invalidate`] doesn't have to care which
    /// branch ran.
    ///
    /// #3178 — the prior-row read (`FOR UPDATE`), the `valid_until` stamp,
    /// the signing-surface CLEAR on a previously signed row, and the
    /// `memory_link.invalidated` audit append all run in ONE transaction —
    /// the full sqlite `db::invalidate_link` contract, which this method
    /// previously implemented only the `valid_until` half of.
    ///
    /// # Errors
    ///
    /// `StoreError::BackendUnavailable` for any sqlx error;
    /// `StoreError::IntegrityFailed` when the audit pre-image cannot be
    /// canonicalised.
    pub async fn kg_invalidate_cte(
        &self,
        source_id: &str,
        target_id: &str,
        relation: &str,
        valid_until: Option<&str>,
        actor: Option<&str>,
    ) -> StoreResult<KgInvalidateRow> {
        self.gate_record_stop().await?;
        // #3281 — canonicalize `valid_until` IDENTICALLY to the sqlite twin so
        // the audit-leaf hash matches cross-backend (see the AGE branch above).
        let stamp = ai_memory_core::models::sal_pure::canonicalize_valid_until_stamp(valid_until);
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin kg_invalidate tx", e))?;
        let ra_rt = self.row_attest_runtime();
        let Some((prior, _, anchor)) = pg_invalidate_link_relational_in_tx(
            &mut tx,
            source_id,
            target_id,
            relation,
            &stamp,
            actor,
            ra_rt.as_ref(),
        )
        .await?
        else {
            // Triple did not exist — nothing written, so the tx just drops.
            return Ok(KgInvalidateRow {
                found: false,
                valid_until: String::new(),
                previous_valid_until: None,
            });
        };
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("commit kg_invalidate tx", e))?;
        Ok(KgInvalidateRow {
            found: true,
            valid_until: stamp,
            // #3809 F10 - canonical `Z` wire stamp, the twin of the AGE
            // branch's stored graph string.
            previous_valid_until: prior
                .map(ai_memory_core::models::sal_pure::render_valid_until_stamp),
        })
    }

    /// v0.7 J7 — enumerate up to N paths between two memories.
    ///
    /// Routes on the [`KgBackend`] resolved at [`Self::connect`] time
    /// (J1 substrate). When AGE is installed the enumeration runs as a
    /// Cypher `MATCH p = (s)-[*..N]-(t) RETURN p LIMIT M` query through
    /// the `memory_graph` projection; otherwise we fall back to a
    /// recursive CTE over the `memory_links` table that mirrors the
    /// SQLite shape in `db::find_paths`.
    ///
    /// Both branches return rows in the same `Vec<Vec<String>>` shape
    /// so the upper-layer `memory_find_paths` handler stays
    /// backend-blind.
    ///
    /// # Errors
    ///
    /// Returns `StoreError::InvalidInput` for `max_depth == 0` or above
    /// the supported ceiling, and `StoreError::BackendUnavailable` for
    /// any underlying SQL or Cypher error.
    pub async fn find_paths(
        &self,
        source_id: &str,
        target_id: &str,
        max_depth: Option<usize>,
        max_results: Option<usize>,
    ) -> StoreResult<Vec<Vec<String>>> {
        // v1.0.0 #2582 — the relational recursive CTE is now the ONLY
        // `find_paths` implementation, on BOTH `KgBackend` values.
        //
        // ## This changes zero answers
        //
        // `build_find_paths_current_view_cypher` (DELETED, #2613) emitted
        // an `ALL(e IN relationships(p) WHERE …)` guard. On AGE **1.7.0**
        // that was a PARSE rejection (`syntax error at or near "("`).
        // #3297 re-verified this on the pin of that time, a
        // live 1.8.0 extversion: `ALL(x IN [1,2,3] WHERE …)` and
        // `ANY(…)` now PARSE and return; `filter(…)` still parse-rejects;
        // the find_paths `ALL(e IN relationships(p) WHERE e.valid_until
        // IS NULL)` still does NOT succeed — it fails at RUNTIME
        // (`ERROR: no relation entry for relid 2`) on a seeded
        // two-vertex graph. Capture: `docs/kg-find-paths-engine.md`.
        // The certified pin is `EXPECTED_AGE_VERSION`
        // (`deploy/docker-1461/provision/lib.sh`, #9927); the traversal
        // below never relies on either list predicate, on any version.
        // Restoring an AGE `find_paths` reader is follow-up #3609, not
        // this path: the dispatcher stays the relational CTE on BOTH
        // `KgBackend` values because even a PARSEABLE AGE walk is a
        // `Seq Scan` over vertices (below). 100% of production
        // `find_paths` answers already came from the CTE.
        //
        // ## And fixing the Cypher would be the wrong repair anyway
        //
        // Measured on a purpose-built 20,003-vertex / 60,000-edge graph
        // (avg out-degree 3), a PARSEABLE depth-4 AGE traversal returning
        // 120 rows takes **999 ms**; the equivalent relational recursive
        // CTE over the same edges takes **1.139 ms** — ~877x. The AGE plan
        // is a Nested Loop whose OUTER side is a `Seq Scan` over ALL 20,003
        // vertices, with 2,400,240 rows removed by
        // `age_match_vle_terminal_edge`, plus 70 ms inside `age_vle` itself.
        // That cost scales with |V|, not with depth, so there is no depth K
        // at which AGE wins and the crossover only moves further away as a
        // corpus grows. A vertex-property index does not rescue it either
        // (999 ms -> 979 ms; it fixes the O(V) START lookup, not the walk).
        //
        // ## Integrity
        //
        // Strictly a consistency IMPROVEMENT: `memory_links` is the durable
        // relational truth while the AGE projection is a derived, disposable
        // artifact that can lag it. #1735 already routed `deferred` mode
        // here for exactly that read-your-own-write reason; `sync` mode now
        // gets the same guarantee.
        //
        // v1.0.0 #2613 — `find_paths_cypher` + its
        // `build_find_paths_current_view_cypher` builder are DELETED (not
        // retained). Since #2582 the dispatcher hardcodes the CTE on BOTH
        // backends and the measurements above prove the AGE traversal can
        // never win at any depth, so a ported Cypher path would only ever be
        // parseable dead code advertising a `KgBackend::Age` capability the
        // runtime never reaches. Deleting it — and letting the surface
        // honestly report path resolution as CTE-served on AGE (the connect-
        // time WARN below) — closes the honesty gap rather than papering over
        // it. 5-agent vote (4d3ea1c5), unanimous DELETE. The #2032 L4 Cypher-
        // injection surface it guarded is gone WITH it (no inlined-id Cypher
        // `find_paths` statement remains to guard), and the equivalence suites
        // now exercise the `find_paths` dispatcher — what production serves.
        self.find_paths_cte(source_id, target_id, max_depth, max_results)
            .await
    }

    /// Relational path enumerator for `find_paths` on Postgres.
    ///
    /// v1.0.0 #3196 — this is now a bounded, level-by-level BFS in Rust
    /// (formerly a single unbudgeted recursive CTE — the `_cte` suffix is
    /// retained only because the cross-backend equivalence + coverage suites
    /// reference this method name). It drives the SAME
    /// [`crate::storage::FindPathsTraversal`] engine as the SQLite
    /// `db::find_paths`, so the two backends are provably identical: the same
    /// paths within budget, and the same trip point at
    /// [`crate::storage::FIND_PATHS_MAX_PREFIXES`].
    ///
    /// The walk is undirected (each hop fetches both edge directions),
    /// current-view filtered (#1689 — invalidated edges are excluded, matching
    /// the SQLite default), and cycle-guarded (a node already in a prefix is
    /// not re-added). Fetching only the CURRENT frontier's adjacency per hop
    /// also removes the #2612 pathology, where the CTE's inner `UNION`
    /// re-deduped the whole ~120k-row edge set at every recursion level.
    ///
    /// # Errors
    ///
    /// - `StoreError::InvalidInput` for an out-of-range `max_depth`.
    /// - `StoreError::TraversalBudgetExceeded` when the traversal would
    ///   materialise more than [`crate::storage::FIND_PATHS_MAX_PREFIXES`]
    ///   prefixes (fail-closed; never a truncated result reported as
    ///   complete).
    /// - `StoreError::BackendUnavailable` for any sqlx error.
    pub async fn find_paths_cte(
        &self,
        source_id: &str,
        target_id: &str,
        max_depth: Option<usize>,
        max_results: Option<usize>,
    ) -> StoreResult<Vec<Vec<String>>> {
        let depth = max_depth.unwrap_or(FIND_PATHS_DEFAULT_DEPTH_SAL);
        validate_find_paths_depth(depth)?;
        let cap = max_results
            .unwrap_or(FIND_PATHS_DEFAULT_LIMIT_SAL)
            .clamp(1, FIND_PATHS_MAX_LIMIT_SAL);

        if source_id == target_id {
            return Ok(vec![vec![source_id.to_string()]]);
        }

        // Snapshot "now" ONCE so every hop shares one current view, exactly as
        // the single-statement CTE's `NOW()` did within one statement.
        let now = chrono::Utc::now();
        let mut traversal = ai_memory_sal::sal_types::FindPathsTraversal::seed(
            source_id,
            target_id,
            ai_memory_core::models::vocab::FIND_PATHS_MAX_PREFIXES,
        );
        for _hop in 0..depth {
            let nodes = traversal.frontier_nodes();
            if nodes.is_empty() {
                break;
            }
            let edges = self.find_paths_frontier_edges(&nodes, now).await?;
            let node_refs: std::collections::HashSet<&str> =
                nodes.iter().map(String::as_str).collect();
            let adjacency =
                ai_memory_core::models::sal_pure::build_undirected_adjacency(&edges, &node_refs);
            // Fail-closed: a budget trip is a typed refusal, never a silently
            // truncated (partial-as-complete) result.
            if traversal.expand(&adjacency).is_err() {
                return Err(StoreError::TraversalBudgetExceeded {
                    detail: ai_memory_core::models::sal_pure::find_paths_budget_exceeded_message(),
                });
            }
            if traversal.frontier_is_empty() {
                break;
            }
        }

        let mut paths = traversal.finish();
        paths.truncate(cap);
        Ok(paths)
    }

    /// #3196 — fetch the `(source_id, target_id)` edge rows incident to any
    /// node in `frontier`, current-view filtered at the snapshot `now`. Two
    /// index-friendly arms (forward on `source_id`, reverse on `target_id`)
    /// unioned; the undirected de-dup is deferred to
    /// [`crate::storage::build_undirected_adjacency`], mirroring the SQLite
    /// [`crate::storage::find_paths`] hop query.
    ///
    /// # Errors
    ///
    /// `StoreError::BackendUnavailable` for any sqlx error.
    pub(super) async fn find_paths_frontier_edges(
        &self,
        frontier: &[String],
        now: chrono::DateTime<chrono::Utc>,
    ) -> StoreResult<Vec<(String, String)>> {
        let sql = "SELECT source_id, target_id FROM memory_links \
                   WHERE (valid_until IS NULL OR valid_until > $2) AND source_id = ANY($1) \
                   UNION ALL \
                   SELECT source_id, target_id FROM memory_links \
                   WHERE (valid_until IS NULL OR valid_until > $2) AND target_id = ANY($1)";
        let rows = sqlx::query(sql)
            .bind(frontier)
            .bind(now)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("cte find_paths frontier", e))?;
        rows.iter()
            .map(|r| {
                let source: String = r
                    .try_get::<String, _>("source_id")
                    .map_err(|e| to_store_err("read source_id", e))?;
                let target: String = r
                    .try_get::<String, _>("target_id")
                    .map_err(|e| to_store_err("read target_id", e))?;
                Ok((source, target))
            })
            .collect()
    }

    pub(super) async fn list_dependents_of_invalidated_inner(
        &self,
        memory_id: &str,
    ) -> StoreResult<Vec<ai_memory_sal::InvalidationDependent>> {
        // Twin of `notification::invalidation::list_dependents_of_invalidated`
        // (sqlite): inbound `reflects_on` edges, no valid_until filter
        // (parity with the sqlite MCP handler).
        let sql = format!(
            "SELECT m.id, m.namespace \
             FROM memory_links l \
             JOIN memories m ON m.id = l.source_id \
             WHERE l.target_id = $1 AND l.relation = $2 {}",
            ai_memory_core::models::quarantine_hidden_clause("m"),
        );
        let rows = sqlx::query(&sql)
            .bind(memory_id)
            .bind(ai_memory_core::models::MemoryLinkRelation::ReflectsOn.as_str())
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("list_dependents_of_invalidated", e))?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(ai_memory_sal::InvalidationDependent {
                id: row
                    .try_get("id")
                    .map_err(|e| to_store_err("read dependent id", e))?,
                namespace: row
                    .try_get("namespace")
                    .map_err(|e| to_store_err(READ_NAMESPACE, e))?,
            });
        }
        Ok(out)
    }

    pub(super) async fn list_outbound_reflects_on_inner(
        &self,
        memory_id: &str,
    ) -> StoreResult<Vec<ai_memory_sal::OutboundReflectsOn>> {
        // Twin of sqlite `list_outbound_reflects_on` / MCP
        // `collect_outbound_reflects_on`. `created_at` is TIMESTAMPTZ —
        // render micros+Z (#2515 / C1 class).
        let unsigned = ai_memory_core::models::AttestLevel::Unsigned.as_str();
        let rows = sqlx::query(
            "SELECT target_id, COALESCE(attest_level, $3) AS attest_level, created_at \
             FROM memory_links \
             WHERE source_id = $1 AND relation = $2 \
             ORDER BY created_at ASC",
        )
        .bind(memory_id)
        .bind(ai_memory_core::models::MemoryLinkRelation::ReflectsOn.as_str())
        .bind(unsigned)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("list_outbound_reflects_on", e))?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let created_at: DateTime<Utc> = row
                .try_get(field_names::CREATED_AT)
                .map_err(|e| to_store_err(READ_CREATED_AT, e))?;
            out.push(ai_memory_sal::OutboundReflectsOn {
                target_id: row
                    .try_get("target_id")
                    .map_err(|e| to_store_err("read target_id", e))?,
                attest_level: row
                    .try_get(field_names::ATTEST_LEVEL)
                    .map_err(|e| to_store_err(READ_ATTEST_LEVEL, e))?,
                created_at: ai_memory_core::validate::render_canonical_utc(created_at),
            });
        }
        Ok(out)
    }

    pub(super) async fn find_paths_inner(
        &self,
        ctx: &CallerContext,
        source_id: &str,
        target_id: &str,
        max_depth: Option<usize>,
        max_results: Option<usize>,
    ) -> StoreResult<Vec<Vec<String>>> {
        // Inherent `PostgresStore::find_paths` already routes AGE vs CTE
        // off `self.kg_backend`; the trait method forwards then applies
        // the #910 SAL-level visibility filter (path-traversal
        // flavour). Any path whose node set touches a scope=private
        // memory the caller does not own is dropped. Fail-closed: a
        // node that cannot be resolved drops every path that touches
        // it.
        let paths =
            PostgresStore::find_paths(self, source_id, target_id, max_depth, max_results).await?;
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let caller = (!ctx.bypass_visibility).then(|| ctx.effective_principal());
        // #10749 — batch all distinct node IDs across every candidate path
        // into one parameterized `ANY($1::text[])` visibility query instead of
        // per-node N+1 queries. Missing nodes stay absent from `visible_nodes`
        // (fail-closed) and endpoint anchors retain their #3498/#2633 rules.
        let mut unique_ids: Vec<&str> = Vec::new();
        let mut seen_ids: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for path in &paths {
            for node in path {
                if seen_ids.insert(node.as_str()) {
                    unique_ids.push(node.as_str());
                }
            }
        }
        if unique_ids.is_empty() {
            return Ok(paths);
        }
        let rows = sqlx::query(
            "SELECT id, namespace, metadata, lifecycle_state \
             FROM memories WHERE id = ANY($1::text[])",
        )
        .bind(&unique_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("find_paths visibility fetch", e))?;

        let mut visible_nodes: std::collections::HashSet<String> =
            std::collections::HashSet::with_capacity(rows.len());
        for r in rows {
            let node_id: String = r.try_get("id").map_err(|e| to_store_err("read id", e))?;
            let node_ns: String = r
                .try_get("namespace")
                .map_err(|e| to_store_err("read namespace", e))?;
            let meta: serde_json::Value = r
                .try_get("metadata")
                .map_err(|e| to_store_err("read metadata", e))?;
            let lifecycle_raw: Option<String> = r
                .try_get(field_names::LIFECYCLE_STATE)
                .map_err(|e| to_store_err("read lifecycle_state", e))?;
            let lifecycle_state = match lifecycle_raw {
                None => ai_memory_core::models::LifecycleState::Open,
                Some(raw) => ai_memory_core::models::LifecycleState::from_str(&raw)
                    .unwrap_or(ai_memory_core::models::LifecycleState::Quarantined),
            };
            // STD2-P1-4 (#10830) — quarantined / contaminated / tombstoned nodes
            // must never be surfaced or traversed in KG path queries.
            if !lifecycle_state.is_recall_visible() {
                continue;
            }
            // #3498/#2633: reuse the canonical query predicate with the fields
            // it reads; even privileged traversals withhold reached substrate
            // rows while explicit endpoints remain anchors.
            let is_endpoint = node_id == source_id || node_id == target_id;
            let mem = Memory {
                id: node_id,
                namespace: node_ns,
                metadata: meta,
                lifecycle_state,
                ..Memory::default()
            };
            if ai_memory_core::visibility::is_readable_on_query(
                &mem,
                caller,
                is_endpoint.then_some(mem.namespace.as_str()),
            ) {
                visible_nodes.insert(mem.id);
            }
        }

        let filtered: Vec<Vec<String>> = paths
            .into_iter()
            .filter(|path| path.iter().all(|node| visible_nodes.contains(node)))
            .collect();
        Ok(filtered)
    }
}
