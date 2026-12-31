// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #4023 — the postgres federation same-`id` merge body, moved out of
//! `src/store/postgres.rs` (at its `qual_10_module_size_ceiling` budget; no
//! ceiling raise) per the 5-agent vote (4d3ea1c5), memory 179cf088. The trait
//! arms in `postgres.rs` forward here.
//!
//! NOTE for lane-A assembly with #4029-#4033: the resurrection-guard probe
//! below still runs on the POOL before the transaction (the pre-#4029 shape).
//! The assembled body must instead take #4029's in-transaction
//! `admit_or_tombstoned` + stripe advisory lock, with lock order: stripe
//! advisory lock -> row `FOR UPDATE` -> authorizer.
//!
//! NOTE for #4216/#4218 (PR #4348): it edits the pg `merge_inbound` body in
//! `postgres.rs`. That body MOVED here, so git will show a conflict on deleted
//! lines; its hunks must be PORTED into this file, not re-applied to
//! `postgres.rs`. Its `read_slot_preimage` `FOR UPDATE` goes AFTER #4029's
//! `admit_or_tombstoned` stripe lock (stripe -> row `FOR UPDATE` ->
//! authorizer, CONCURRENCY-04).

use super::*;

impl PostgresStore {
    /// Shared body of [`MemoryStore::merge_inbound`] and (#4023)
    /// [`MemoryStore::merge_inbound_authorized`]: `authorize_stored` is `None`
    /// for the unchecked legacy entry and `Some` for the federation receive
    /// funnel's in-transaction peer-scope re-check. A receiver merge-barrier
    /// drop answers [`crate::storage::InboundMergeOutcome::Dropped`], never an
    /// apply (#9147 C5).
    pub(super) async fn pg_merge_inbound(
        &self,
        ctx: &CallerContext,
        inbound: &Memory,
        receiver_verified: bool,
        authorize_stored: Option<ai_memory_sal::sal_types::StoredNamespaceAuthorizer<'_>>,
    ) -> StoreResult<ai_memory_sal::sal_types::InboundMergeOutcome> {
        self.gate_record_stop().await?;
        // v0.8.1 W2.3 (#1821 / gap G30) — resurrection guard (postgres parity
        // with the sqlite insert_if_newer gate). DROP an inbound write for a
        // tombstoned id (tombstone-wins) so a peer cannot revive a forgotten
        // row via LWW.
        let tombstoned: bool = sqlx::query_scalar(federation_3075::SQL_FORGET_TOMBSTONE_EXISTS)
            .bind(&inbound.id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| to_store_err("merge_inbound tombstone check", e))?;
        if tombstoned {
            tracing::info!(
                target: ai_memory_core::models::vocab::FORGET_TOMBSTONE_TRACE_TARGET,
                memory_id = %inbound.id,
                "{}",
                ai_memory_core::models::vocab::FORGET_TOMBSTONE_DROP_MSG
            );
            return Ok(ai_memory_sal::sal_types::InboundMergeOutcome::dropped(
                inbound.id.clone(),
                ai_memory_sal::sal_types::ReceiverMergeBarrier::Tombstoned,
            ));
        }

        // v0.8.1 W1 (#1821 / gap G29) — credential REDACT on the postgres
        // federation RECEIVE funnel (parity with sqlite insert_if_newer).
        // Redacts; #8855 round 2 (e) refuses only a row whose redacted copy
        // still screens as a hit. No-op unless screening was seeded non-`off`.
        let screened = ai_memory_security::secret_screen::redact_memory_for_receive_checked(
            inbound,
        )
        .map_err(|refusal| StoreError::InvalidInput {
            detail: refusal.to_string(),
        })?;
        let inbound = screened.as_ref().unwrap_or(inbound);
        // ARCH-1 parity (mirrors apply_remote_memory) — a federation-
        // pushed row must clear the same pre-write governance hook as a
        // locally-authored write.
        consult_governance_pre_write_pg(inbound)?;
        // #2059/#2102 — TRACT covenant clause 1 on the federation-RECEIVE
        // merge funnel. Advisory-only (never refuses), CRDT-safe.
        ai_memory_sal::sal_types::consult_why_trace_gate_inbound(inbound);

        // v0.8.0 Pillar-3 (#1709 / #224) — read the existing row BY id
        // (bypassing the scope=private visibility gate: this is the
        // federation reconciliation path, not a tenant-facing read; the
        // federation allowlist + peer-attestation gate enforce
        // cross-tenant isolation upstream), merge field-wise via the SAME
        // pure `crate::models::merge_memory` Rust reconciler the sqlite
        // path uses (no per-adapter merge SQL → no merge drift), then
        // persist the full merged row by id inside a transaction. If no
        // row matches by id, fall through to `apply_remote_memory` (the
        // postgres `insert_if_newer` twin) for the fresh-insert +
        // (title, namespace) dedup-upsert LWW path.
        //
        // f1 goal4 FA (#3266, GOD ruling): the read and the write share ONE
        // transaction. The row is read `FOR UPDATE` inside it and the lock is
        // held to commit, so the merge (and its local-wins lifecycle predicate)
        // is computed from the row actually being overwritten — a local rewind
        // or release that commits while this peer write is in flight is either
        // seen here or waits for it; never undone from a stale snapshot.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("merge_inbound begin tx", e))?;
        if tombstone_serial_4029::admit_or_tombstoned(&mut tx, &inbound.id)
            .await
            .map_err(|e| to_store_err("merge_inbound tombstone gate", e))?
        {
            return Ok(ai_memory_sal::sal_types::InboundMergeOutcome::dropped(
                inbound.id.clone(),
                ai_memory_sal::sal_types::ReceiverMergeBarrier::Tombstoned,
            ));
        }
        let existing_row = sqlx::query(&SQL_SELECT_MEMORY_ROW_BY_ID_FOR_UPDATE)
            .bind(&inbound.id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| to_store_err("merge_inbound select by id", e))?;

        // #9187 / #3901 — the barrier decides from the row the merge really
        // writes: the inbound id's own row, else (verified push, no live row)
        // the quarantined title-slot holder of the same author, through the
        // SAME pipeline as a same-id merge (sqlite twin:
        // `db::merge_inbound_authorized`).
        let (row, cross_id) = match existing_row {
            Some(row) => (row, false),
            None => match super::merge_barrier_9147::pg_cross_id_slot_holder_row(
                &mut tx,
                inbound,
                receiver_verified,
            )
            .await
            .map_err(|e| to_store_err("merge_inbound cross-id slot holder", e))?
            {
                Some(row) => (row, true),
                None => {
                    // No row by this id and no cross-id yield — defer to the
                    // unchanged LWW path (the transaction is rolled back on
                    // drop), whose slot barrier still drops a held slot.
                    drop(tx);
                    return self.apply_remote_memory_outcome(ctx, inbound).await;
                }
            },
        };

        let existing = Self::row_to_memory(&row)?;
        if cross_id
            && !ai_memory_core::models::sal_pure::is_cross_id_yield_holder(&existing, inbound)
        {
            drop(tx);
            return self.apply_remote_memory_outcome(ctx, inbound).await;
        }
        // #4023 — re-authorize the peer's scope against the row actually being
        // overwritten, read `FOR UPDATE` under this transaction: the funnel's
        // scope gate ran on an earlier pool read, and `merge_memory` LWWs
        // `namespace`, so a row a broader writer moved in between must not
        // take this peer's write. Refusal drops (rolls back) the transaction.
        if let Some(authorize) = authorize_stored
            && !authorize(&existing.namespace)
        {
            drop(tx);
            return Err(StoreError::PermissionDenied {
                action: ai_memory_sal::FEDERATION_MERGE_INBOUND.to_string(),
                target: inbound.id.clone(),
                reason: ai_memory_sal::sal_types::inbound_stored_namespace_refused(
                    &inbound.id,
                    &existing.namespace,
                ),
            });
        }
        // #9150 — a held (quarantined / contaminated) row, or a tombstone /
        // archived-only id, is a merge barrier: the peer's LWW win must not
        // swap content behind it. Read under the `FOR UPDATE` lock above;
        // nothing written (the transaction is rolled back on drop).
        // The only yield is the #1948 route-OUT of a quarantine to a push
        // THIS receiver verified, re-checked after the merge below.
        let barrier =
            super::merge_barrier_9147::pg_receiver_merge_barrier(&mut tx, &existing.id, None)
                .await
                .map_err(|e| to_store_err("merge_inbound merge barrier probe", e))?;
        if let Some(held) = barrier
            && !ai_memory_sal::sal_types::barrier_yields_to_verified_release(
                held,
                receiver_verified,
            )
        {
            drop(tx);
            return Ok(ai_memory_sal::sal_types::InboundMergeOutcome::dropped(
                existing.id,
                held,
            ));
        }
        // #1719 item 3a — neutralize the untrusted inbound's self-asserted
        // `metadata.attest_level` to `claimed` before merge (identical to
        // the sqlite `db::merge_inbound` boundary, no per-backend drift) so
        // a forged peer cannot win the attested-identity LWW tiebreak by
        // self-asserting a verified level.
        let sanitized = ai_memory_core::models::sanitize_inbound_attestation(inbound);
        // #1755 item 3b — cap a relayed row's post-dated `updated_at` (the
        // primary LWW key) to a freshness ceiling (identical to the sqlite
        // `db::merge_inbound` boundary, no per-backend drift) so an enrolled
        // relay cannot win the merge by stamping a far-future timestamp.
        let mut prepared = ai_memory_core::models::clamp_inbound_updated_at(
            sanitized,
            &chrono::Utc::now().to_rfc3339(),
            ai_memory_security::identity::attest::ATTEST_CREATED_AT_SKEW_SECS,
        );
        // #4218 — bound the peer's version against the local row.
        ai_memory_core::models::replicated_version::bound_inbound_row(&mut prepared, &existing);
        // #9187 — a cross-id merge writes the slot holder's row: the unit keeps
        // the holder's id (the signed surface excludes `id`), so the same-id
        // reconciler's precondition holds and the merge never lands as X.
        if cross_id {
            prepared.id.clone_from(&existing.id);
        }
        let merged = ai_memory_core::models::merge_memory(&existing, &prepared);
        // #9150 — a yielded quarantine releases the verified unit, not the LWW
        // blend (sqlite twin: `db::merge_inbound`).
        let merged = if barrier.is_some() {
            ai_memory_core::models::sal_pure::verified_release_candidate(
                &existing, &prepared, merged,
            )
        } else {
            merged
        };
        // #2863 — atomic `agent_attested` re-assert (postgres twin of the sqlite
        // `db::merge_inbound` path): `sanitize` above demoted the inbound level
        // to `claimed` for the LWW tiebreak, but that must not DEMOTE a level
        // THIS node verified over the persisted bytes. When the merged row's full
        // SignableWrite surface + `write_signature` is byte-identical to the
        // (post-redaction) verified `inbound`, restore `agent_attested`. The
        // restored level flows into the `metadata` column encoded below, so it is
        // written in the SAME UPDATE (atomic, no crash window). No-op when
        // `receiver_verified` is false.
        // #9187 V-4 — never on a cross-id holder: the signature covered the
        // inbound id's unit, not this node's hold on the holder.
        let mut merged = ai_memory_core::models::reassert_verified_attestation(
            merged,
            inbound,
            receiver_verified && !cross_id,
        );
        // #9150 — a yielded quarantine admits ONLY the exact signed unit this
        // receiver verified (sqlite twin: `db::merge_inbound`).
        if let Some(held) = barrier
            && !ai_memory_core::models::is_verified_signed_unit(&merged, inbound, receiver_verified)
        {
            drop(tx);
            return Ok(ai_memory_sal::sal_types::InboundMergeOutcome::dropped(
                existing.id,
                held,
            ));
        }
        // #4216 — a merge that changed user data moves the version (the shared
        // predicate, evaluated in this tx against the `FOR UPDATE` row).
        ai_memory_core::models::replicated_version::apply_version_rule(&existing, &mut merged);

        // Encode the JSON-shaped columns the same way the
        // `apply_remote_memory` insert path does.
        // #10403 — every write clock of the merged row through the ONE
        // `WriteClock` rule the sqlite `overwrite_full_row_by_id` twin
        // applies: an unparseable clock is refused with its exact reason
        // (the transaction rolls back on drop), never silently bound NULL.
        let created_at = pg_write_clock(field_names::CREATED_AT, &merged.created_at)?;
        let updated_at = pg_write_clock(field_names::UPDATED_AT, &merged.updated_at)?;
        let last_accessed_at = pg_write_clock_opt(
            field_names::LAST_ACCESSED_AT,
            merged.last_accessed_at.as_deref(),
        )?;
        let expires_at = pg_expires_at(&merged)?;
        let tags_json =
            serde_json::to_value(&merged.tags).map_err(|e| StoreError::IntegrityFailed {
                detail: serialize_err("tags", e),
            })?;
        let citations_json =
            serde_json::to_string(&merged.citations).map_err(|e| StoreError::IntegrityFailed {
                detail: serialize_err("citations", e),
            })?;
        let source_span_json = match &merged.source_span {
            Some(span) => {
                Some(
                    serde_json::to_string(span).map_err(|e| StoreError::IntegrityFailed {
                        detail: serialize_err(COL_SOURCE_SPAN, e),
                    })?,
                )
            }
            None => None,
        };
        let confidence_signals_json = match &merged.confidence_signals {
            Some(s) => Some(
                serde_json::to_string(s).map_err(|e| StoreError::IntegrityFailed {
                    detail: serialize_err(COL_CONFIDENCE_SIGNALS, e),
                })?,
            ),
            None => None,
        };
        let confidence_decayed_at = pg_text_clock_opt(
            field_names::CONFIDENCE_DECAYED_AT,
            merged.confidence_decayed_at.as_deref(),
        )?;
        let mentioned_entity_id =
            ai_memory_core::models::sal_pure::extract_mentioned_entity_id(&merged);
        // #2292 — at-rest content-seal on the same-id federation-MERGE funnel.
        // This funnel (found during the #2292 sweep; NOT in the issue's audit
        // list) rewrites an EXISTING row's `content = $5` with the merged
        // content but omitted `encrypted_envelope` from the SET — so under an
        // enabled gate a federation merge OVERWROTE a sealed row's content with
        // PLAINTEXT and left a STALE ciphertext envelope (desync + leak).
        // `merge_memory` already resolved every field, so the sealed content +
        // envelope are written verbatim (no CASE); mirrors the in-place
        // `update()` seal at ~4947.
        // Full-row UPDATE by id — every column is written verbatim from
        // the already-resolved merged row (NO CASE / GREATEST / COALESCE
        // re-application; `merge_memory` resolved every field), in the SAME
        // transaction that holds the row lock (f1 goal4 FA). The node-local
        // metadata keys are overlaid from the locked row by an atomic jsonb
        // merge (`pg_node_local_overlay`), never from a copy.
        // #3961 (the postgres half of #1773) — snapshot the PRE-MERGE row
        // before this peer-driven LWW full-row overwrite, in the SAME
        // transaction that holds the row lock, under
        // `archive_reason = 'federation_merge'`. Unconditional whenever a row
        // exists by id — exactly the sqlite `overwrite_full_row_by_id`
        // contract — so a merge where the remote wins the tiebreak leaves a
        // recoverable copy of the prior local content on BOTH backends
        // (`archive restore` / `undo-edit` have something to restore from).
        // DELETE + INSERT keeps the most-recent snapshot, the sqlite
        // `INSERT OR REPLACE` semantics, so a repeated merge is idempotent.
        // #3961 + #10830 (`STD1-P1-1`) — snapshot the PRE-MERGE row ONLY when
        // the merge actually replaced `existing.content`, so no-op replays and
        // losing pushes never overwrite recoverable pre-merge history.
        let content_changed = merged.content != existing.content;
        let pg_ra_rt = self.row_attest_runtime();
        let (ra_old_mem, ra_old_arch) = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let old_m = super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[&merged.id],
            )
            .await?;
            let old_a = if content_changed {
                super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_ARCHIVED_MEMORIES,
                    &[&merged.id],
                )
                .await?
            } else {
                None
            };
            (old_m, old_a)
        } else {
            (None, None)
        };
        if content_changed {
            sqlx::query(SQL_DELETE_ARCHIVED_MEMORY_BY_ID)
                .bind(&merged.id)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("merge_inbound clear prior snapshot", e))?;
            sqlx::query(SQL_ARCHIVE_SNAPSHOT_LIVE_ROW)
                .bind(&merged.id)
                .bind(ai_memory_core::models::field_names::ARCHIVE_REASON_FEDERATION_MERGE)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("merge_inbound pre-merge snapshot", e))?;
        }
        let (merge_content, merge_envelope) = seal_content_for_insert(&mut tx, &merged).await?;
        sqlx::query(&SQL_MERGE_INBOUND_FULL_ROW_UPDATE)
            .bind(&merged.id)
            .bind(merged.tier.as_str())
            .bind(&merged.namespace)
            .bind(&merged.title)
            // #2292 — sealed placeholder ("" under an enabled gate, else content).
            .bind(&merge_content)
            .bind(&tags_json)
            .bind(merged.priority)
            .bind(merged.confidence)
            .bind(&merged.source)
            .bind(merged.access_count)
            .bind(created_at)
            .bind(updated_at)
            .bind(last_accessed_at)
            .bind(expires_at)
            .bind(&merged.metadata)
            .bind(merged.reflection_depth)
            .bind(merged.memory_kind.as_str())
            .bind(&citations_json)
            .bind(merged.source_uri.as_ref())
            .bind(source_span_json.as_deref())
            .bind(merged.confidence_source.as_str())
            .bind(confidence_signals_json.as_deref())
            .bind(confidence_decayed_at)
            .bind(merged.entity_id.as_ref())
            .bind(merged.persona_version)
            .bind(merged.version)
            .bind(mentioned_entity_id.as_deref())
            .bind(merged.lifecycle_state.as_str())
            // #2207 — the #1834 claim-bitemporal VALID-time interval (TEXT
            // RFC3339). The same-`id` federation merge lane MUST persist the
            // merged `valid_until` so a peer that CLOSED a claim replicates the
            // close by id (newer-wins in `merge_memory`) → replicas converge on
            // VALID-time. `valid_from` is local-immutable in `merge_memory`; the
            // overwrite is a no-op (matches the `apply_remote_memory` upsert
            // arm's `valid_from = memories.valid_from` genesis-wins rule).
            // Canonicalized to the fixed UTC rendering (pre-ship 3x7).
            .bind(ai_memory_core::validate::canonical_valid_time_opt(
                merged.valid_from.as_deref(),
            ))
            .bind(ai_memory_core::validate::canonical_valid_time_opt(
                merged.valid_until.as_deref(),
            ))
            // #2292 — sealed ciphertext envelope ($31); NULL when encryption off.
            .bind(merge_envelope)
            // #10830 (`STD1-P1-4`) — persist denormalized `kind_provenance` ($32).
            .bind(ai_memory_core::models::sal_pure::extract_kind_provenance(
                &merged,
            ))
            // v1.1.0 (#10838, #10835) — persist merged authority_origin ($33) & falsifiers ($34).
            .bind(merged.authority_origin.as_str())
            .bind(serde_json::to_string(&merged.falsifiers).map_err(|e| {
                StoreError::IntegrityFailed {
                    detail: serialize_err(field_names::FALSIFIERS, e),
                }
            })?)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("merge_inbound full-row update", e))?;
        // APPEND-ONLY-SANCTIONED (#1823 G6) + #10830 (`STD1-P1-1`) — COW
        // SUPERSEDE: emit ONLY when content actually changed so no-op replays
        // and losing pushes do not pollute the revision chain.
        if content_changed {
            pg_emit_revision_leaf_if_enabled(
                &mut tx,
                &merged.id,
                ai_memory_security::revisions::RecordKind::Supersede,
                None,
                &merged.namespace,
                merged.metadata.get("agent_id").and_then(|v| v.as_str()),
                &chrono::Utc::now().to_rfc3339(),
            )
            .await
            .map_err(|e| to_store_err(CTX_APPEND_SUPERSEDE_LEAF, e))?;
        }
        if let Some(ref rt) = pg_ra_rt {
            if content_changed {
                super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_ARCHIVED_MEMORIES,
                    ra_old_arch,
                    &[&merged.id],
                )
                .await?;
            }
            super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_mem,
                &[&merged.id],
            )
            .await?;
        }
        tx.commit()
            .await
            .map_err(|e| to_store_err("merge_inbound commit tx", e))?;

        Ok(ai_memory_sal::sal_types::InboundMergeOutcome::Applied(
            merged.id,
        ))
    }
}
