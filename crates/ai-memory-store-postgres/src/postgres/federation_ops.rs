// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// #2718 / CB-14 / F7 — the tie-group-safe sibling of
    /// [`Self::list_memories_updated_since`]: same catch-up read, but ALSO
    /// returns the RAW pre-`flatten` SQL row count so the `/sync/since`
    /// `next_since_watermark` truncation guard is correct on postgres too
    /// (this path ALSO drops undecryptable rows via the #2383 flatten
    /// below, so the post-drop `Vec` length is NOT a safe page-was-full
    /// signal).
    pub(super) async fn list_memories_updated_since_counted_inner(
        &self,
        since: Option<&str>,
        limit: usize,
    ) -> StoreResult<(Vec<Memory>, usize)> {
        // PERF-07 — `TryFrom`, never `as` (see `list_by_namespace_prefix`).
        let limit_i: i64 = i64::try_from(limit)
            .unwrap_or(STORE_LIST_MAX_LIMIT_SAL)
            .clamp(1, STORE_LIST_MAX_LIMIT_SAL);
        let since_dt = match since {
            None => None,
            Some(s) => Some(parse_rfc3339_required(s)?),
        };
        // #1028 (HIGH, 2026-05-21) — REVERTED via QC pass-2: the first
        // pass added a SAL-level `metadata->>'scope' <> 'private'`
        // filter here. That bypassed the federation visibility gate's
        // owner-signed-private + inbox-target + federation_share
        // branches and broke 5 federation_legacy_row_visibility_978
        // tests. The visibility gate runs downstream of this method
        // and already refuses to project rows that shouldn't
        // federate. Re-fix at the federation handler layer is
        // tracked as a follow-up.
        // #1476 — sargable split. The former
        // `($1 IS NULL OR updated_at > $1)` predicate is non-sargable:
        // even with `idx_memories_updated_at` present the generic
        // (bind-param) plan degrades to `Index Scan + Filter` rather than
        // a true `Index Cond` range scan, because the planner cannot push
        // an OR-NULL branch into the index range. Splitting on `since`
        // gives each path a predicate the planner can fold into the index
        // (`Index Cond: updated_at > $1`) or drop entirely (None branch),
        // with early-stop under the LIMIT. Verified via EXPLAIN
        // GENERIC_PLAN on a 200k-row probe (full-scan cost 7177 → 2396).
        // v1.0.0 R19/A3 (#1948) — fail-closed lifecycle allow-list. A
        // Tombstoned/Quarantined row must not relay onward on this federation
        // catch-up outbound path (honest caveat: quarantined rows black-hole
        // until dequarantine). Unqualified `memories` columns.
        let lifecycle_vis = ai_memory_core::models::lifecycle_visible_clause("");
        // v1.0.0 #2585 — explicit projection (see MEMORY_READ_COLUMNS). This
        // is the federation SEND path, so `encrypted_envelope` being IN the
        // list is load-bearing: without it the #2303 decrypt-on-send cannot
        // run and a sealed row would relay as the `content=""` sentinel.
        let cols = MEMORY_READ_COLUMNS;
        let rows = match since_dt {
            None => sqlx::query(&format!(
                "SELECT {cols} FROM memories \
                     WHERE true {lifecycle_vis} \
                     ORDER BY updated_at ASC \
                     LIMIT $1",
            ))
            .bind(limit_i)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("list memories updated since", e))?,
            Some(dt) => sqlx::query(&format!(
                "SELECT {cols} FROM memories \
                     WHERE updated_at > $1 {lifecycle_vis} \
                     ORDER BY updated_at ASC \
                     LIMIT $2",
            ))
            .bind(dt)
            .bind(limit_i)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("list memories updated since", e))?,
        };

        // #2383 (N1) — a row this node cannot decrypt cannot be relayed (the
        // send path MUST ship plaintext, see the #2303 note on the mapper), so
        // it is SKIPPED with a WARN instead of failing the whole catch-up
        // batch. It stays on disk and replicates once its keypair is restored.
        //
        // #2718 / F7 — `raw_count` is the SQL row count BEFORE the drop below,
        // the honest "was this page truncated?" signal for the tie-group
        // watermark guard.
        let raw_count = rows.len();
        let mems: Vec<Memory> = rows
            .iter()
            .map(Self::row_to_memory_scan)
            .collect::<StoreResult<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect();
        Ok((mems, raw_count))
    }

    pub(super) async fn list_memories_after_seq_inner(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> StoreResult<ai_memory_sal::sal_sync_seq::SeqPage> {
        // v1.0.0 #9082 — postgres twin of `storage::sync_seq::memories_after_seq`.
        // The head, epoch and page are read in ONE repeatable-read snapshot so
        // `effective_after` and the page agree. `memories_sync_seq_assign` runs
        // as a deferred constraint trigger and bumps the counter at COMMIT, so
        // every seq at or below the committed head belongs to a committed row
        // (or a rolled-back gap), never to a row still in flight; an in-flight
        // row carries a negative placeholder no walk (`> after_seq >= 0`) sees.
        if after_seq < 0 {
            return Err(StoreError::InvalidInput {
                detail: ai_memory_core::models::sal_pure::negative_after_seq_detail(after_seq),
            });
        }
        // #9176 S4: the one clamp both backends use (`1..=10_000`).
        let limit_i: i64 = i64::try_from(ai_memory_core::models::sal_pure::clamp_seq_limit(limit))
            .unwrap_or(STORE_LIST_MAX_LIMIT_SAL);
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("list after seq begin", e))?;
        sqlx::query(SQL_SET_TX_REPEATABLE_READ_ONLY)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("list after seq isolation", e))?;
        let head_row: Option<(i64, String)> =
            sqlx::query_as("SELECT head, epoch FROM sync_seq_counter WHERE id = 1")
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| to_store_err("list after seq head", e))?;
        let Some((head, epoch)) = head_row else {
            return Err(StoreError::IntegrityFailed {
                detail: ai_memory_core::models::vocab::SYNC_SEQ_COUNTER_MISSING.to_string(),
            });
        };
        let effective_after = if after_seq > head { 0 } else { after_seq };
        let cols = MEMORY_READ_COLUMNS;
        let vis = ai_memory_core::models::lifecycle_visible_clause("");
        let vis_expr = vis.strip_prefix("AND ").unwrap_or(&vis);
        let rows = sqlx::query(&format!(
            "SELECT {cols}, sync_seq AS sync_seq_examined, \
                    ({vis_expr}) AS sync_seq_visible \
               FROM memories WHERE sync_seq > $1 ORDER BY sync_seq ASC LIMIT $2",
        ))
        .bind(effective_after)
        .bind(limit_i)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| to_store_err("list memories after seq", e))?;
        tx.commit()
            .await
            .map_err(|e| to_store_err("list after seq commit", e))?;
        let raw_count = rows.len();
        let mut next_seq = effective_after;
        let mut memories = Vec::with_capacity(raw_count);
        let mut undecryptable = Vec::new();
        let column_err = |e| to_store_err("list after seq column", e);
        for row in &rows {
            next_seq = row.try_get("sync_seq_examined").map_err(column_err)?;
            let visible: bool = row.try_get("sync_seq_visible").map_err(column_err)?;
            if !visible {
                continue;
            }
            if let Some(mem) = Self::row_to_memory_scan(row)? {
                memories.push(mem);
            } else {
                let id: String = row.try_get("id").map_err(column_err)?;
                undecryptable.push((next_seq, id));
            }
        }
        Ok(ai_memory_sal::sal_sync_seq::SeqPage {
            memories,
            undecryptable,
            raw_count,
            next_seq,
            effective_after,
            head: ai_memory_sal::sal_sync_seq::SeqHead { head, epoch },
        })
    }

    pub(super) async fn apply_remote_memory_outcome_inner(
        &self,
        _ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<ai_memory_sal::sal_types::InboundMergeOutcome> {
        self.gate_record_stop().await?;
        // #2314 — sqlite `insert_if_newer` guard parity on the pg
        // federation-apply funnel (reached by the /sync/push receive path
        // AND the catchup puller). (a) G30 resurrection guard: DROP an
        // inbound write for a tombstoned id (tombstone-wins) so a stale
        // peer cannot revive a forgotten/GDPR-erased row via LWW —
        // idempotent no-op return, logged for audit. (b) G29 credential
        // REDACT: redact; #8855 round 2 (e) refuses only a copy that
        // still screens as a hit (no-op unless screening was seeded
        // non-`off`). Wave-2 B4 — use `redact_memory_for_receive`
        // (ReceiveAttestationLeaves), matching `merge_inbound`. The
        // pre-B4 TrustedByName carve-out
        // wholesale-preserved any string leaf under a `*_b64` key, so a
        // credential-shaped catchup-pull leaf egressed verbatim. Local
        // `store` / `store_batch` keep the TrustedByName storage screen.
        let tombstoned: bool = sqlx::query_scalar(federation_3075::SQL_FORGET_TOMBSTONE_EXISTS)
            .bind(&memory.id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| to_store_err("apply_remote_memory tombstone check", e))?;
        if tombstoned {
            tracing::info!(
                target: ai_memory_core::models::vocab::FORGET_TOMBSTONE_TRACE_TARGET,
                memory_id = %memory.id,
                "{}",
                ai_memory_core::models::vocab::FORGET_TOMBSTONE_DROP_MSG
            );
            return Ok(ai_memory_sal::sal_types::InboundMergeOutcome::dropped(
                memory.id.clone(),
                ai_memory_sal::sal_types::ReceiverMergeBarrier::Tombstoned,
            ));
        }
        let screened = ai_memory_security::secret_screen::redact_memory_for_receive_checked(memory)
            .map_err(|refusal| StoreError::InvalidInput {
                detail: refusal.to_string(),
            })?;
        let memory = screened.as_ref().unwrap_or(memory);
        // ARCH-1 (CRITICAL) — substrate governance pre-write parity.
        // Federation-pushed memories must clear the same pre-write
        // hook as locally-authored writes; otherwise a peer could push
        // a row that the local operator's signed governance rules
        // would refuse to accept on the local write path. The SQLite
        // mirror is `crate::storage::insert_if_newer`
        // (src/storage/mod.rs:6218).
        consult_governance_pre_write_pg(memory)?;
        // #2059/#2102 — TRACT covenant clause 1 on the federation-RECEIVE
        // funnel. Advisory-only (never refuses): a refused inbound write
        // would diverge replicas (postgres twin of the sqlite
        // `insert_if_newer` inbound gate).
        ai_memory_sal::sal_types::consult_why_trace_gate_inbound(memory);

        // Mirrors sqlite db::insert_if_newer:
        //   1. INSERT verbatim if no row matches.
        //   2. On (title, namespace) collision: UPDATE only if the
        //      incoming `updated_at` is strictly greater than the
        //      stored `updated_at`. Tier never downgrades.
        //      `metadata.agent_id` is preserved if the existing row had
        //      one.
        //   3. Else NOOP — return the existing id.
        let created_at = pg_write_clock(field_names::CREATED_AT, &memory.created_at)?;
        // #9949 — the receive path stamps nothing, but binds the same
        // normalised instant, so an `updated_at` no RFC 3339 timestamp
        // can name is refused here as on every local funnel.
        let updated_at = PgWriteClock::from_caller(&memory.updated_at)?.instant();
        let last_accessed_at = pg_write_clock_opt(
            field_names::LAST_ACCESSED_AT,
            memory.last_accessed_at.as_deref(),
        )?;
        // v0.7.0 #1466 — backfill the tier-default expiry so a hand-built
        // mid/short Memory with `expires_at: None` is reapable, matching the
        // SQLite `storage::insert` chokepoint. Shared SSOT on `Memory`.
        let expires_at = pg_expires_at(memory)?;
        let confidence_decayed_at = pg_text_clock_opt(
            field_names::CONFIDENCE_DECAYED_AT,
            memory.confidence_decayed_at.as_deref(),
        )?;
        let tags_json =
            serde_json::to_value(&memory.tags).map_err(|e| StoreError::IntegrityFailed {
                detail: serialize_err("tags", e),
            })?;

        // #1029 (HIGH, 2026-05-21): extend the federation upsert to
        // carry the full v0.7.0 column set. Pre-#1029 the INSERT
        // listed 17 columns; the v0.7.0 Memory struct carries 26.
        // Missing: citations, source_uri, source_span (Form-4 fact
        // provenance), confidence_source, confidence_signals,
        // confidence_decayed_at (Form-5 confidence calibration),
        // entity_id, persona_version (QW-2 persona artefact), version
        // (Gap-1 optimistic concurrency). Federation push between two
        // postgres peers lost all 9 fields on every cross-node sync.
        //
        // Serialize the JSON-shaped columns (citations, source_span,
        // confidence_signals) to String via serde_json::to_string,
        // matching the pattern used by the local INSERT path at
        // `store` (~line 6758).
        let citations_json =
            serde_json::to_string(&memory.citations).map_err(|e| StoreError::IntegrityFailed {
                detail: serialize_err("citations", e),
            })?;
        let source_span_json = match &memory.source_span {
            Some(span) => {
                Some(
                    serde_json::to_string(span).map_err(|e| StoreError::IntegrityFailed {
                        detail: serialize_err(COL_SOURCE_SPAN, e),
                    })?,
                )
            }
            None => None,
        };
        let confidence_signals_json = match &memory.confidence_signals {
            Some(s) => Some(
                serde_json::to_string(s).map_err(|e| StoreError::IntegrityFailed {
                    detail: serialize_err(COL_CONFIDENCE_SIGNALS, e),
                })?,
            ),
            None => None,
        };
        // #1383 — federation `apply_remote_memory` parity. When a peer
        // pushes a reflection row, the receiver must populate
        // `mentioned_entity_id` from the row's own metadata so that
        // post-replication `memory_persona_generate` queries against
        // the receiver also reach the synced reflection. Pre-#1383 a
        // federated reflection landed invisible to the matcher on the
        // receiver — a silent loss of persona-generation coverage on
        // multi-peer deployments.
        let mentioned_entity_id =
            ai_memory_core::models::sal_pure::extract_mentioned_entity_id(memory);
        // v0.9.0 G8 (#1825) — federation RECEIVE genesis. The cid is a
        // deterministic mode-independent function of the genesis fields, so
        // recomputing locally from the inbound PLAINTEXT yields the SAME cid
        // the origin minted (receive-time equivalence). OMITTED from the DO
        // UPDATE SET below so an existing local row keeps its own genesis cid
        // on a federation-merge.
        let remote_cid = ai_memory_security::identity::cid::stamp_memory_cid(memory);
        // #2292 — at-rest content-seal on the federation-RECEIVE funnel. Under
        // an enabled `AI_MEMORY_ENCRYPT_AT_REST` gate the receiver seals the
        // inbound plaintext to its LOCAL per-agent key (at-rest confidentiality
        // is a local property; the receiver keys under the row's own
        // `metadata.agent_id`). Pre-#2292 this funnel bound `memory.content`
        // PLAINTEXT and omitted `encrypted_envelope`. CRITICAL: the content
        // ON CONFLICT arm is NEWER-WINS (not unconditional), so the envelope
        // arm below MUST use the IDENTICAL predicate so content + envelope stay
        // in lockstep — an unconditional `EXCLUDED.encrypted_envelope` would
        // desync a locally-kept content with a peer's ciphertext. Fail-closed
        // on an empty agent_id mirrors `store()` (a well-formed federated row
        // always carries `agent_id`).
        // v1.0.0 #2383 (N1) — the federation-receive upsert now runs in its OWN
        // transaction so the seal pre-read, the newer-wins upsert, and the
        // envelope-owner reconcile are ONE atomic unit. Pre-#2383 this funnel
        // executed a bare `fetch_one(&self.pool)` with no tx, so a repair could
        // not have been rolled back with the write it repairs.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin apply_remote_memory tx", e))?;
        if tombstone_serial_4029::admit_or_tombstoned(&mut tx, &memory.id)
            .await
            .map_err(|e| to_store_err("apply_remote_memory tombstone gate", e))?
        {
            return Ok(ai_memory_sal::sal_types::InboundMergeOutcome::dropped(
                memory.id.clone(),
                ai_memory_sal::sal_types::ReceiverMergeBarrier::Tombstoned,
            ));
        }
        // #4216 / #4218 — the slot row's user data + version (locked), and the
        // inbound version bounded against it.
        let slot_pre =
            merge_version_4216::read_slot_preimage(&mut tx, &memory.title, &memory.namespace)
                .await?;
        let bounded_version = ai_memory_core::models::replicated_version::bounded_inbound_version(
            memory.version,
            slot_pre.as_ref().map(|p| p.version),
        );
        // #2954 / #4206 — pre-image of the `(title, namespace)` row this upsert
        // may overwrite, `SELECT … FOR UPDATE` inside this tx so the probe, the
        // pre-merge snapshot and the newer-wins upsert are atomic under READ
        // COMMITTED (the row lock is load-bearing: it stops a concurrent writer
        // from changing the row between the probe and the upsert whose verdict
        // it mirrors). `None` when no live row holds the slot.
        let merge_preimage =
            pg_probe_federation_merge_preimage(&mut tx, &memory.title, &memory.namespace)
                .await
                .map_err(|e| to_store_err("apply_remote_memory merge pre-image probe", e))?;
        // #9147 / #9149 / #9150 — the receiver lifecycle merge barrier, read
        // under the title-slot lock just taken: a tombstoned id (re-checked
        // here, in-tx, after the pool pre-check above), an archived id with no
        // live row, or a held (quarantined / contaminated) row at the id or
        // the slot drops the inbound write (idempotent no-op, nothing written).
        if let Some(barrier) = merge_barrier_9147::pg_receiver_merge_barrier(
            &mut tx,
            &memory.id,
            Some((&memory.title, &memory.namespace)),
        )
        .await
        .map_err(|e| to_store_err("apply_remote_memory merge barrier probe", e))?
        {
            tx.rollback()
                .await
                .map_err(|e| to_store_err("apply_remote_memory merge barrier rollback", e))?;
            return Ok(ai_memory_sal::sal_types::InboundMergeOutcome::dropped(
                memory.id.clone(),
                barrier,
            ));
        }
        // #4206 (the title-slot half of #1773 / #3961) — when the inbound row
        // wins the tiebreak AND its plaintext differs from the stored text,
        // snapshot the pre-merge row into `archived_memories`
        // (`federation_merge`, keyed by the LOCAL id) BEFORE the in-place
        // rewrite, in this same tx, so the overwritten text stays recoverable.
        // Compared on plaintext, before sealing (a fresh seal never matches), so
        // a no-change replay leaves the earlier snapshot in place; an envelope
        // that cannot be opened counts as changed. DELETE + INSERT keeps the
        // most-recent snapshot (the sqlite `INSERT OR REPLACE` semantics).
        let pg_ra_rt = self.row_attest_runtime();
        let (ra_old_mem, ra_old_arch) = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let old_m = row_attest_pg::read_pg_memory_pre_image_in_tx(
                &mut tx,
                &memory.id,
                &memory.title,
                &memory.namespace,
            )
            .await?;
            let old_a = if let Some(pre) = merge_preimage.as_ref() {
                row_attest_pg::read_pg_row_by_text_pk_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_ARCHIVED_MEMORIES,
                    &[&pre.id],
                )
                .await?
            } else {
                None
            };
            (old_m, old_a)
        } else {
            (None, None)
        };
        let mut ra_archived_pre_id: Option<String> = None;
        if let Some(pre) = merge_preimage.as_ref()
            && pg_inbound_wins(pre, updated_at, &memory.id)
            && ai_memory_sal::sal_types::preimage_plaintext(
                &pre.content,
                pre.encrypted_envelope.as_deref(),
                &pre.owner_agent_id,
            )
            .as_deref()
                != Some(memory.content.as_str())
        {
            sqlx::query(SQL_DELETE_ARCHIVED_MEMORY_BY_ID)
                .bind(&pre.id)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("apply_remote_memory clear prior snapshot", e))?;
            sqlx::query(SQL_ARCHIVE_SNAPSHOT_LIVE_ROW)
                .bind(&pre.id)
                .bind(ai_memory_core::models::field_names::ARCHIVE_REASON_FEDERATION_MERGE)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("apply_remote_memory pre-merge snapshot", e))?;
            ra_archived_pre_id = Some(pre.id.clone());
        }
        // Sealed to the identity the SURVIVING row RETAINS: the newer-wins arm
        // takes the INBOUND envelope while the metadata overlay keeps the LOCAL
        // row's `agent_id` (#1784), so a peer-keyed seal left a row nothing
        // could decrypt. A losing inbound row keeps the local envelope, which is
        // already consistent — the reconcile matches nothing and no-ops.
        let remote_seal = seal_content_for_upsert(&mut tx, memory).await?;
        let (remote_content, remote_envelope) = (remote_seal.content(), remote_seal.envelope());
        let row = sqlx::query(
            &format!(
            "INSERT INTO memories (
                id, tier, namespace, title, content, tags, priority, confidence,
                source, access_count, created_at, updated_at, last_accessed_at,
                expires_at, metadata, reflection_depth, memory_kind,
                citations, source_uri, source_span,
                confidence_source, confidence_signals, confidence_decayed_at,
                entity_id, persona_version, version,
                mentioned_entity_id, lifecycle_state,
                cid, cid_genesis, valid_from, valid_until, encrypted_envelope,
                kind_provenance, authority_origin, falsifiers
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                $18, $19, $20, $21, $22, $23, $24, $25, $26,
                $27, $28, $29, $30, $31, $32, $33, $34, $35, $36
            )
            {conflict_target} DO UPDATE SET
                -- #1631 — every newer-wins arm carries the sqlite
                -- `insert_if_newer` equal-timestamp id tiebreak
                -- (src/storage/mod.rs:7320-7321) so two peers that wrote
                -- in the same millisecond converge on ONE deterministic
                -- winner (total order: updated_at, then id) instead of
                -- diverging per receive order.
                content = CASE
                    WHEN EXCLUDED.updated_at > memories.updated_at
                         OR (EXCLUDED.updated_at = memories.updated_at
                             AND EXCLUDED.id > memories.id)
                        THEN EXCLUDED.content
                    ELSE memories.content
                END,
                -- #10830 (`STD1-P1-3`) — clear stale vector when the winning
                -- inbound row overwrote content or its at-rest envelope.
                embedding = CASE
                    WHEN ({newer})
                         AND (memories.content IS DISTINCT FROM EXCLUDED.content
                              OR memories.encrypted_envelope IS DISTINCT FROM EXCLUDED.encrypted_envelope)
                        THEN NULL
                    ELSE memories.embedding
                END,
                embedding_space = CASE
                    WHEN ({newer})
                         AND (memories.content IS DISTINCT FROM EXCLUDED.content
                              OR memories.encrypted_envelope IS DISTINCT FROM EXCLUDED.encrypted_envelope)
                        THEN NULL
                    ELSE memories.embedding_space
                END,
                -- #2292 — the sealed envelope moves in LOCKSTEP with `content`:
                -- the SAME newer-wins predicate, so a merge that keeps the
                -- local content keeps the local envelope, and a merge that
                -- takes EXCLUDED.content takes EXCLUDED.encrypted_envelope.
                -- (Unconditional EXCLUDED here would desync content/envelope.)
                encrypted_envelope = CASE
                    WHEN EXCLUDED.updated_at > memories.updated_at
                         OR (EXCLUDED.updated_at = memories.updated_at
                             AND EXCLUDED.id > memories.id)
                        THEN EXCLUDED.encrypted_envelope
                    ELSE memories.encrypted_envelope
                END,
                -- #1631 — tier upgrades are monotone REGARDLESS of the
                -- timestamp (sqlite parity): a stale peer that promoted
                -- a row to long must not lose the promotion.
                tier = CASE WHEN EXCLUDED.tier = 'long' THEN 'long'
                            WHEN memories.tier = 'long' THEN 'long'
                            WHEN EXCLUDED.tier = 'mid' THEN 'mid'
                            ELSE memories.tier END,
                tags = CASE
                    WHEN EXCLUDED.updated_at > memories.updated_at
                         OR (EXCLUDED.updated_at = memories.updated_at
                             AND EXCLUDED.id > memories.id)
                        THEN EXCLUDED.tags
                    ELSE memories.tags
                END,
                -- #1631 — sqlite parity: priority + confidence MAX-merge.
                priority = GREATEST(memories.priority, EXCLUDED.priority),
                confidence = GREATEST(memories.confidence, EXCLUDED.confidence),
                -- #1631 — sqlite parity: source rides the winning row.
                source = CASE
                    WHEN EXCLUDED.updated_at > memories.updated_at
                         OR (EXCLUDED.updated_at = memories.updated_at
                             AND EXCLUDED.id > memories.id)
                        THEN EXCLUDED.source
                    ELSE memories.source
                END,
                updated_at = GREATEST(memories.updated_at, EXCLUDED.updated_at),
                -- #1631 — sqlite parity: access_count converges on MAX.
                access_count = GREATEST(memories.access_count, EXCLUDED.access_count),
                -- v1.0.0 #2335 (FBL-20 pg mirror) — the federation expiry
                -- merge is the extension-FLOOR lattice join, not LWW: a
                -- STALE losing peer must never drag a live row's expiry
                -- earlier (recall fold-extensions raise expires_at without
                -- bumping updated_at). GREATEST over the COALESCE'd pair is
                -- commutative/idempotent (true CRDT join) so both replicas
                -- converge to the LATER expiry regardless of push order,
                -- and the #1596 never-move-expiry-earlier contract holds
                -- across federation. Long⇒NULL keeps the #1626 coupling.
                expires_at = CASE
                    WHEN EXCLUDED.tier = 'long' OR memories.tier = 'long' THEN NULL
                    ELSE GREATEST(COALESCE(EXCLUDED.expires_at, memories.expires_at),
                                  COALESCE(memories.expires_at, EXCLUDED.expires_at))
                END,
                metadata = CASE
                    WHEN EXCLUDED.updated_at > memories.updated_at
                         OR (EXCLUDED.updated_at = memories.updated_at
                             AND EXCLUDED.id > memories.id) THEN
                        -- #1784 — on a newer-wins federation merge, overlay the
                        -- existing row's immutable provenance keys (agent_id +
                        -- consolidation derived_from / consolidated_from_agents)
                        -- on top of EXCLUDED so they survive the merge. f1 goal4 FB:
                        -- the LOCAL node-local keys survive, a peer's never lands.
                        ({newer_metadata} || (
                            SELECT COALESCE(jsonb_object_agg(prov.k, prov.v), '{{}}'::jsonb)
                            FROM jsonb_each(memories.metadata) AS prov(k, v)
                            -- #2941 — reserved set, lockstep-gated on crate::RESERVED_UPSERT_METADATA_KEYS.
                            WHERE prov.k IN ('agent_id', 'derived_from', 'consolidated_from_agents', 'content_principal', 'agent_pubkey', 'pubkey_bound_at')
                        )) {unstamped_owner_drop}
                    ELSE memories.metadata
                END,
                -- v0.7.0 Task 1/8 — recursion depth takes max so the reflection
                -- signal isn't lost on newer-wins federation merges.
                reflection_depth = GREATEST(memories.reflection_depth, EXCLUDED.reflection_depth),
                -- L1-1 — kind is sticky across federation merges.
                -- #1631 / QW-2 — Persona is also sticky (sqlite parity).
                -- #10830 (`STD1-P1-3`) — gate non-sticky kind adoption on `{newer}`
                -- so a stale losing push never overwrites a newer local row's kind.
                memory_kind = CASE WHEN memories.memory_kind = 'reflection' THEN 'reflection'
                                   WHEN memories.memory_kind = 'persona' THEN 'persona'
                                   WHEN {newer} THEN EXCLUDED.memory_kind
                                   ELSE memories.memory_kind END,
                -- #1029 / #1631 + #10830 (`STD1-P1-3`) — Form-4 provenance:
                -- gate citations, source_uri, and source_span on `{newer}` so a
                -- stale losing push cannot overwrite a newer local row's
                -- provenance (while preserving local provenance if the winning
                -- inbound row carries NULL).
                citations = CASE
                    WHEN {newer}
                        THEN EXCLUDED.citations
                    ELSE memories.citations
                END,
                source_uri = CASE
                    WHEN {newer}
                        THEN COALESCE(EXCLUDED.source_uri, memories.source_uri)
                    ELSE memories.source_uri
                END,
                source_span = CASE
                    WHEN {newer}
                        THEN COALESCE(EXCLUDED.source_span, memories.source_span)
                    ELSE memories.source_span
                END,
                -- v1.0.0 #2395 (pg mirror of the sqlite `insert_if_newer`
                -- twin) — the confidence field-set is ATOMIC. `confidence`
                -- merges by GREATEST (a commutative lattice join) while these
                -- three merged on the updated_at/id NEWER-WINS tiebreak: a
                -- DIFFERENT selector, so a peer that LOST the GREATEST but WON
                -- the timestamp durably relabelled the surviving number with
                -- its own source / signals / decayed_at. Every replica
                -- converges on that inconsistent tuple, i.e. permanently.
                -- The tuple now rides the operand that wins the LEXICOGRAPHIC
                -- order (confidence, updated_at, id) — whose first component
                -- IS the GREATEST above, so value and calibration record always
                -- describe the same write. The order is total and deterministic
                -- on both sides of a bidirectional sync, so the merge stays
                -- commutative / idempotent. `=` on the REAL is only the tie
                -- BRANCH of that order, never a logical float-equality test.
                confidence_source = CASE
                    WHEN EXCLUDED.confidence > memories.confidence
                         OR (EXCLUDED.confidence = memories.confidence
                             AND (EXCLUDED.updated_at > memories.updated_at
                                  OR (EXCLUDED.updated_at = memories.updated_at
                                      AND EXCLUDED.id > memories.id)))
                        THEN EXCLUDED.confidence_source
                    ELSE memories.confidence_source
                END,
                confidence_signals = CASE
                    WHEN EXCLUDED.confidence > memories.confidence
                         OR (EXCLUDED.confidence = memories.confidence
                             AND (EXCLUDED.updated_at > memories.updated_at
                                  OR (EXCLUDED.updated_at = memories.updated_at
                                      AND EXCLUDED.id > memories.id)))
                        THEN EXCLUDED.confidence_signals
                    ELSE memories.confidence_signals
                END,
                confidence_decayed_at = CASE
                    WHEN EXCLUDED.confidence > memories.confidence
                         OR (EXCLUDED.confidence = memories.confidence
                             AND (EXCLUDED.updated_at > memories.updated_at
                                  OR (EXCLUDED.updated_at = memories.updated_at
                                      AND EXCLUDED.id > memories.id)))
                        THEN EXCLUDED.confidence_decayed_at
                    ELSE memories.confidence_decayed_at
                END,
                -- #1631 / QW-2 — entity_id + persona_version are immutable
                -- once set (sqlite COALESCE order: old wins) so a federation
                -- merge can't drop the persona discriminator off a
                -- `memory_kind = 'persona'` row.
                entity_id = COALESCE(memories.entity_id, EXCLUDED.entity_id),
                persona_version = COALESCE(memories.persona_version, EXCLUDED.persona_version),
                -- version IS replicated state (#1029 contract, decide-once):
                -- advance to MAX so an out-of-order federation push doesn't
                -- roll a peer back to a stale version.
                version = GREATEST(memories.version, EXCLUDED.version),
                -- #1383 — newer-wins for the denormalised attribution
                -- column. Matches the metadata / citations / etc.
                -- merge shape above (a newer remote write that drops
                -- the attribution shouldn't clobber the local one;
                -- a newer remote write that ADDS one replaces it).
                mentioned_entity_id = CASE
                    WHEN EXCLUDED.updated_at > memories.updated_at
                         OR (EXCLUDED.updated_at = memories.updated_at
                             AND EXCLUDED.id > memories.id)
                        THEN COALESCE(EXCLUDED.mentioned_entity_id, memories.mentioned_entity_id)
                    ELSE memories.mentioned_entity_id
                END,
                -- v0.8.0 Pillar 2 (#1709) — newer-wins on lifecycle_state
                -- (sqlite insert_if_newer parity): a peer that advanced a
                -- Goal open→done replicates that state; a stale push keeps
                -- the local lifecycle. Transition legality was enforced at
                -- the originating update site.
                -- Boids item 3 R2.1: the SAME shared twin as sqlite.
                lifecycle_state = {lifecycle_case},
                -- v1.0.0 #1834 — sqlite federation-merge parity: valid_from is
                -- immutable (local genesis wins, like cid); valid_until follows
                -- the newer-wins tiebreak so a peer that CLOSED a claim
                -- replicates that close.
                valid_from = memories.valid_from,
                valid_until = CASE
                    WHEN EXCLUDED.updated_at > memories.updated_at
                         OR (EXCLUDED.updated_at = memories.updated_at
                             AND EXCLUDED.id > memories.id)
                        THEN EXCLUDED.valid_until
                    ELSE memories.valid_until
                END,
                -- v1.0.0 #2393 (N12) — sqlite `insert_if_newer` parity
                -- (src/storage/mod.rs, the #2333/FBL-03 arm whose comment
                -- already CLAIMED pg parity that was never wired): COALESCE
                -- keeps the local value when the peer carries none, so a
                -- replication hop can never blank an already-typed row.
                -- v1.0.0 #2394 — the epistemic-typing provenance FOLLOWS THE
                -- KIND THAT ACTUALLY WON. `memory_kind` above is sticky (a
                -- stored `reflection` / `persona` is never downgraded), but the
                -- bare COALESCE adopted the incoming provenance unconditionally,
                -- so a row that KEPT its stored kind was relabelled with the
                -- REJECTED write's provenance — durable metadata attesting a
                -- kind the merge threw away. The CASE mirrors the `memory_kind`
                -- CASE above exactly (kind unchanged -> the #1945/#2393
                -- COALESCE; stored sticky kind survived -> keep the stored
                -- provenance; incoming kind adopted -> its provenance verbatim,
                -- NULL included) and is NULL-safe by construction.
                kind_provenance = CASE WHEN NOT ({newer}) THEN memories.kind_provenance
                                       WHEN EXCLUDED.memory_kind = memories.memory_kind
                                            THEN COALESCE(EXCLUDED.kind_provenance, memories.kind_provenance)
                                       WHEN memories.memory_kind IN ('reflection', 'persona')
                                            THEN memories.kind_provenance
                                       ELSE EXCLUDED.kind_provenance END,
                {PG_UPSERT_AUTHORITY_ORIGIN_JOIN},
                falsifiers = CASE WHEN {newer} THEN EXCLUDED.falsifiers ELSE memories.falsifiers END
                -- v0.9.0 G8 (#1825) — cid/cid_genesis OMITTED from DO UPDATE
                -- SET: the surviving local row keeps its genesis cid on a
                -- federation-merge (preserves the local genesis pre-image).
            RETURNING id",
            newer = ai_memory_core::models::write_clock::timestamptz_updated_at_newer("EXCLUDED", "memories"),
            lifecycle_case =
                ai_memory_core::models::crdt_merge::lifecycle_local_taint_wins_case(
                    "EXCLUDED",
                    "memories",
                    &ai_memory_core::models::write_clock::timestamptz_updated_at_newer("EXCLUDED", "memories"),
                ),
            newer_metadata = ai_memory_core::models::crdt_merge::pg_title_slot_newer_metadata(),
            conflict_target = ai_memory_core::models::TITLE_SLOT_CONFLICT_TARGET,
            unstamped_owner_drop =
                ai_memory_security::identity::owner_stamp::pg_upsert_unstamped_owner_drop(
                    ai_memory_security::identity::owner_stamp::UPSERT_SURVIVING_METADATA_COL,
                ),
        )
        )
        .bind(&memory.id)
        .bind(memory.tier.as_str())
        .bind(&memory.namespace)
        .bind(&memory.title)
        // #2292 — sealed placeholder ("" under an enabled gate, else verbatim).
        .bind(remote_content)
        .bind(&tags_json)
        .bind(memory.priority)
        .bind(memory.confidence)
        .bind(&memory.source)
        .bind(memory.access_count)
        .bind(created_at)
        .bind(updated_at)
        .bind(last_accessed_at)
        .bind(expires_at)
        .bind(&memory.metadata)
        .bind(memory.reflection_depth)
        .bind(memory.memory_kind.as_str())
        .bind(&citations_json)
        .bind(memory.source_uri.as_ref())
        .bind(source_span_json.as_deref())
        .bind(memory.confidence_source.as_str())
        .bind(confidence_signals_json.as_deref())
        .bind(confidence_decayed_at)
        .bind(memory.entity_id.as_ref())
        .bind(memory.persona_version)
        .bind(bounded_version)
        .bind(mentioned_entity_id.as_deref())
        .bind(memory.lifecycle_state.as_str())
        .bind(&remote_cid.cid)
        .bind(&remote_cid.genesis)
        // Pre-ship 3x7 (#1834) — canonical fixed-UTC rendering at the
        // federation-receive funnel so a peer's `Z` / offset rendering can
        // never mis-order against a local `+00:00` row.
        .bind(ai_memory_core::validate::canonical_valid_time_opt(
            memory.valid_from.as_deref(),
        ))
        .bind(ai_memory_core::validate::canonical_valid_time_opt(
            memory.valid_until.as_deref(),
        ))
        // #2292 — sealed ciphertext envelope ($33); NULL when encryption off.
        // On the newer-wins upsert arm it is kept/replaced in lockstep with
        // `content` (see the matching CASE above).
        .bind(remote_envelope)
        // v1.0.0 #2393 (N12) — the v79/#1945 epistemic-typing provenance ($34)
        // on the FEDERATION RECEIVE funnel. The sqlite twin `insert_if_newer`
        // binds it (#2333/FBL-03); postgres did not, so every memory replicated
        // INTO a pg node landed with a NULL denormalised column while the
        // metadata carrier still held the value — the divergence re-emerged on
        // any onward hop that re-derived the column from a pg-sourced row.
        .bind(ai_memory_core::models::sal_pure::extract_kind_provenance(memory))
        .bind(memory.authority_origin.as_str())
        .bind(
            serde_json::to_string(&memory.falsifiers).map_err(|e| {
                StoreError::IntegrityFailed {
                    detail: serialize_err(field_names::FALSIFIERS, e),
                }
            })?,
        )
        // #2383 (N1) executes this upsert INSIDE the tx (was pool-direct) so
        // the envelope-owner reconciliation below commits atomically with it;
        // the bind above must therefore precede the tx-scoped execute, not the
        // former `&self.pool` one.
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| to_store_err("apply_remote_memory upsert", e))?;

        let applied_id = row
            .try_get::<String, _>("id")
            .map_err(|e| to_store_err(READ_RETURNED_ID, e))?;
        // #3699 (5-agent vote 4d3ea1c5) — cross-id title merge: counted and
        // WARNed (sqlite twin in `storage::insert_if_newer`), never silent.
        if applied_id != memory.id {
            ai_memory_security::metrics::inc_fed_cross_id_title_merge();
            tracing::warn!(
                target: ai_memory_core::models::layer_consts::CROSS_ID_TITLE_MERGE_TARGET,
                inbound_id = %memory.id,
                local_id = %applied_id,
                namespace = %memory.namespace,
                "federation newer-wins merge folded an inbound memory into a local row of a \
                 different id under the same (title, namespace); the inbound id is not \
                 created on this node (#3699)"
            );
        }
        // #2383 (N1) — invariant backstop, same tx: a non-NULL
        // `encrypted_envelope` MUST open under the row's persisted
        // `metadata.agent_id`.
        reconcile_envelope_owner(&mut tx, &applied_id, &memory.content, &remote_seal).await?;
        merge_version_4216::bump_if_user_data_changed(&mut tx, slot_pre.as_ref(), &applied_id)
            .await?;
        if let Some(ref rt) = pg_ra_rt {
            if let Some(ref pre_id) = ra_archived_pre_id {
                row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_ARCHIVED_MEMORIES,
                    ra_old_arch,
                    &[pre_id.as_str()],
                )
                .await?;
            }
            row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_mem,
                &[&applied_id],
            )
            .await?;
        }
        // APPEND-ONLY-SANCTIONED (#1823 G6 / #2954) — COW SUPERSEDE: the
        // federation newer-wins upsert above rewrote an existing `(title,
        // namespace)` row's durable `content` in place ONLY when the inbound
        // row won the LWW tiebreak. Append ONE identity-only SUPERSEDE leaf in
        // this same tx, gated on that same won-and-changed predicate — computed
        // against the `FOR UPDATE` pre-image so it cannot diverge from the live
        // `CASE`. Postgres twin of the sqlite `insert_if_newer` #2954 wiring;
        // the leaf is identity-only — the superseded pre-merge text is
        // recoverable from the #4206 `federation_merge` snapshot taken above.
        if let Some(pre) = merge_preimage.as_ref() {
            // #2954 (FIX 4) — the SQL `CASE` compares `EXCLUDED.updated_at` and
            // `memories.updated_at` as `timestamptz`, whose resolution is
            // MICROSECONDS; sqlx binds the inbound `DateTime<Utc>` (up to
            // nanoseconds) as that same µs `timestamptz`, and `pre.updated_at`
            // was decoded from a µs column. Truncating the Rust-side operand to
            // µs makes this predicate BYTE-IDENTICAL to the live `CASE` — a
            // sub-µs tie where the id-tiebreak favours the LOCAL row can no
            // longer emit a spurious leaf. `duration_trunc` cannot fail for a
            // 1µs unit; the fallback is defensive only.
            let inbound_won = pg_inbound_wins(pre, updated_at, &memory.id);
            let content_changed = remote_content != pre.content.as_str()
                || remote_envelope.map(Vec::as_slice) != pre.encrypted_envelope.as_deref();
            if inbound_won && content_changed {
                pg_emit_revision_leaf_if_enabled(
                    &mut tx,
                    &applied_id,
                    ai_memory_security::revisions::RecordKind::Supersede,
                    Some(pre.version),
                    &memory.namespace,
                    memory.metadata.get("agent_id").and_then(|v| v.as_str()),
                    &chrono::Utc::now().to_rfc3339(),
                )
                .await
                .map_err(|e| to_store_err(CTX_APPEND_SUPERSEDE_LEAF, e))?;
            }
        }
        tx.commit()
            .await
            .map_err(|e| to_store_err("commit apply_remote_memory tx", e))?;
        Ok(ai_memory_sal::sal_types::InboundMergeOutcome::Applied(
            applied_id,
        ))
    }

    pub(super) async fn merge_inbound_inner(
        &self,
        ctx: &CallerContext,
        inbound: &Memory,
        receiver_verified: bool,
    ) -> StoreResult<String> {
        self.pg_merge_inbound(ctx, inbound, receiver_verified, None)
            .await
            .map(ai_memory_sal::sal_types::InboundMergeOutcome::into_id)
    }

    pub(super) async fn merge_inbound_authorized_inner(
        &self,
        ctx: &CallerContext,
        inbound: &Memory,
        receiver_verified: bool,
        authorize_stored: ai_memory_sal::sal_types::StoredNamespaceAuthorizer<'_>,
    ) -> StoreResult<ai_memory_sal::sal_types::InboundMergeOutcome> {
        self.pg_merge_inbound(ctx, inbound, receiver_verified, Some(authorize_stored))
            .await
    }

    /// #4447 — `deletions[]` with the in-transaction peer-scope re-check.
    pub(super) async fn apply_remote_deletion_authorized_inner(
        &self,
        _ctx: &CallerContext,
        id: &str,
        authorize_stored: ai_memory_sal::sal_types::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        self.apply_remote_deletion_inner(id, Some(authorize_stored))
            .await
    }

    /// #4447 — `restores[]` with the in-transaction peer-scope re-check (the
    /// G30 forget-tombstone gate still runs first).
    pub(super) async fn apply_remote_restore_authorized_inner(
        &self,
        ctx: &CallerContext,
        id: &str,
        authorize_stored: ai_memory_sal::sal_types::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        self.apply_remote_restore_pg_with(ctx, id, Some(authorize_stored))
            .await
    }

    /// #9192 — the PostgreSQL nonce claim on `federation_nonce_claims`
    /// (v103). One `INSERT ... ON CONFLICT DO NOTHING` decides and nothing is
    /// ever pruned, so an accepted nonce stays refused for the life of the
    /// store. Every error, the commit included, is returned as `Err` so the
    /// caller fails closed (`ReplayDecision::Unavailable`, 503).
    pub(super) async fn federation_nonce_claim_inner(
        &self,
        key: &ai_memory_security::identity::replay::NonceClaimKey,
    ) -> StoreResult<ai_memory_security::identity::replay::NonceClaim> {
        use ai_memory_security::identity::replay::NonceClaim;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("federation nonce claim begin", e))?;
        let inserted = sqlx::query(SQL_PG_CLAIM_FEDERATION_NONCE)
            .bind(key.key_fp().as_slice())
            .bind(key.nonce_fp().as_slice())
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("federation nonce claim", e))?
            .rows_affected();
        tx.commit()
            .await
            .map_err(|e| to_store_err("federation nonce claim commit", e))?;
        Ok(if inserted == 1 {
            NonceClaim::Claimed
        } else {
            NonceClaim::AlreadyClaimed
        })
    }
}
