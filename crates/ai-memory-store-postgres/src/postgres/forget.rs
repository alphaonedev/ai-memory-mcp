// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// #9023 — the PostgreSQL forget, returning the EXACT ids its
    /// `DELETE .. RETURNING id` removed so the HTTP forget can fan the
    /// erasure out as per-id tombstones (peers apply exactly what the
    /// origin applied). The `MemoryStore::forget` impl delegates here and
    /// returns the count. Reached through the concrete `PostgresStore`
    /// (`as_any().downcast_ref`, #2587 precedent), not a new trait method.
    ///
    /// #9605 audit note: `_ctx` is intentionally NOT filtered by row owner —
    /// this method is the admin-only bulk-forget backend (exact parity with
    /// `SqliteStore::forget` / `db::forget`), reachable in production ONLY
    /// through `handlers::memories_query::forget_memories` immediately behind
    /// `admin_role::require_admin` (#942/#956). Non-admin callers cannot reach
    /// it (MCP `memory_forget` routes through owner-scoped `db::forget_for_caller`).
    ///
    /// # Errors
    ///
    /// The same errors as `MemoryStore::forget`.
    pub async fn forget_returning_ids(
        &self,
        _ctx: &CallerContext,
        namespace: Option<&str>,
        pattern: Option<&str>,
        tier: Option<&Tier>,
        archive: bool,
    ) -> StoreResult<Vec<(String, String)>> {
        self.gate_record_stop().await?;
        if namespace.is_none() && pattern.is_none() && tier.is_none() {
            return Err(StoreError::InvalidInput {
                detail: ai_memory_core::errors::msg::FORGET_FILTER_REQUIRED.to_string(),
            });
        }
        // #3171 — REFUSE a pattern the sanitiser would silently WIDEN, exactly
        // as the sqlite twin's `forget_fts_query` does. Defence in depth behind
        // the HTTP boundary check: this trait method is also reachable from the
        // CLI and curator on a `--store-url postgres://` daemon, and a bulk
        // DELETE that is wider than the caller's pattern is unrecoverable data
        // loss. Backend-agnostic tokeniser, so the refusal set cannot diverge.
        if let Some(pat) = pattern
            && let Err(reason) = ai_memory_core::models::sal_pure::strict_forget_tokens(pat)
        {
            return Err(StoreError::InvalidInput { detail: reason });
        }
        // #2312 — token-AND pattern semantics, matching the sqlite twin.
        // sqlite routes the DESTRUCTIVE forget pattern through
        // `forget_fts_query` -> `sanitize_fts_query(pat, false)` (#1601):
        // every whitespace-separated token must match as a WHOLE token
        // (FTS5 implicit AND) — the conservative posture the memory_forget
        // wire contract promises ("every whitespace-separated token must
        // match"). The previous postgres arm was `title ILIKE '%pat%' OR
        // content ILIKE '%pat%'` — a contiguous SUBSTRING match that
        // over-deleted (pattern "cat" reaped rows containing "education")
        // and under-deleted (non-adjacent multi-token patterns), so the
        // same destructive wire call deleted DIFFERENT row sets per
        // backend. The predicate is now `tsv @@ plainto_tsquery('english',
        // $pattern)` over the v57 stored tsvector (title + content):
        // plainto_tsquery AND-joins every lexeme and treats its input as
        // plain text (no operator surface — injection-safe, so the #2032
        // LM1 escaping is no longer needed; a bare "%" or an
        // all-punctuation pattern normalizes to the EMPTY tsquery, which
        // matches NOTHING — the fail-safe twin of sqlite's `"_empty_"`
        // sentinel). Documented residual: the `english` config stems and
        // drops stopwords where FTS5 unicode61 does not, so token
        // boundaries differ marginally across backends; both remain
        // whole-token AND matches.
        let tier_str = tier.map(|t| t.as_str().to_string());
        let now = chrono::Utc::now().to_rfc3339();

        // #1776 — archive + delete MUST be one transaction (mirror `run_gc` /
        // the #1026 fix). Pre-fix the archive INSERT and the DELETE each ran on
        // a SEPARATE pooled connection in autocommit, so a crash,
        // statement_timeout, pool-checkout failure, OR an ordinary concurrent
        // write landing between them could leave the archived-set and
        // deleted-set diverging → a row DELETEd that the archive-SELECT never
        // captured = irrecoverable loss. One tx alone does not (READ COMMITTED
        // re-evaluates each statement's predicate); #4329 locks the victim set
        // up front and binds the archive copy and the DELETE to those ids.
        // v1.0.0 #3520 — routed through the shared bounded-retry funnel. This
        // funnel touches the same relation set as `run_gc` / `size_gc`
        // (archive-copy + link snapshot + cascade DELETE), so a concurrent
        // bootstrap's relation-level ShareLock can make PostgreSQL pick it as
        // the deadlock victim. `now` / `tier_str` are pinned OUTSIDE the loop so
        // every attempt archives under the SAME stamp and the same filter; the
        // block below has no effect outside the transaction.
        let mut retry = tx_retry::TxRetry::new("forget archive+delete tx");
        let deleted_ids: Vec<(String, String)> = loop {
            let attempt: StoreResult<Vec<(String, String)>> = async {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| to_store_err("forget begin tx", e))?;
                // #4329 — lock the whole victim set up front, ascending by
                // `id COLLATE "C"` (CONCURRENCY-04), and run every later
                // statement over exactly that locked set.
                let locked = lock_order_4329::lock_forget_set(
                    &mut tx,
                    namespace,
                    tier_str.as_deref(),
                    pattern,
                )
                .await?;
                let pg_ra_rt = self.row_attest_runtime();
                let ra_snap = if pg_ra_rt.is_some() {
                    Self::mark_tx_row_attest_armed(&mut tx).await?;
                    Some(row_attest_pg_helpers::PgMemoryReapSnapshot::capture(&mut tx, &locked).await?)
                } else {
                    None
                };

                if archive {
                    // Insert matching rows into archived_memories before deletion.
                    sqlx::query(&format!(
                        "INSERT INTO archived_memories (
                            id, tier, namespace, title, content, tags, priority, confidence,
                            source, access_count, created_at, updated_at, last_accessed_at,
                            expires_at, archived_at, archive_reason, metadata,
                            embedding, embedding_dim, embedding_space, original_tier, original_expires_at,
                            -- #1025 (CRITICAL, 2026-05-21) — full v0.7.0 column carry.
                            reflection_depth, atomised_into, atom_of, memory_kind,
                            entity_id, persona_version, citations, source_uri, source_span,
                            confidence_source, confidence_signals, confidence_decayed_at,
                            -- #2196 - carry lifecycle_state so a non-open archived state
                            -- survives the archive->restore round-trip (restore no longer
                            -- COALESCEs a NULL to 'open'); mirrors the sqlite archive.
                            mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, cid, cid_genesis, authority_origin, falsifiers, review_due_at
                        )
                        SELECT id, tier, namespace, title, content, tags, priority, confidence,
                               source, access_count, created_at, updated_at, last_accessed_at,
                               expires_at, $4::timestamptz, 'forget', metadata,
                               embedding, embedding_dim, embedding_space, tier, expires_at,
                               reflection_depth, atomised_into, atom_of, memory_kind,
                               entity_id, persona_version, citations, source_uri, source_span,
                               confidence_source, confidence_signals, confidence_decayed_at,
                               mentioned_entity_id, version, lifecycle_state, encrypted_envelope, kind_provenance, valid_from, valid_until, cid, cid_genesis, authority_origin, falsifiers, review_due_at
                        FROM memories
                        WHERE ($1::text IS NULL OR namespace = $1)
                          AND ($2::text IS NULL OR tier = $2)
                          AND ($3::text IS NULL
                               OR tsv @@ plainto_tsquery('english', $3))
                          AND id = ANY($5::text[])
                        -- #2195 - LAST-WINS re-archive parity with sqlite INSERT OR REPLACE.
                        {SQL_ARCHIVE_ON_CONFLICT_LAST_WINS}"
                    ))
                    .bind(namespace)
                    .bind(tier_str.as_deref())
                    .bind(pattern)
                    .bind(parse_rfc3339_required(&now)?)
                    .bind(&locked)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("forget archive copy", e))?;
                }

                // #1771 (5-agent vote 4d3ea1c5) — snapshot the to-be-deleted
                // memories' `memory_links` into `archived_memory_links` BEFORE the
                // cascade `DELETE FROM memories` reaps them (FK `ON DELETE
                // CASCADE`). Bind the snapshot to the locked victim ids
                // (#4329) so the snapshot and the delete pin to the same row set
                // inside this one tx; idempotent via the PK `ON CONFLICT`. Postgres
                // twin of the SQLite `archive_links_for_memory` snapshot.
                //
                // #2313 — runs ONLY when `archive`, matching the sqlite contract
                // ("Runs only when `archive` so a hard (non-recoverable) forget
                // keeps its documented edge-loss", src/storage/mod.rs). Pre-fix
                // this INSERT ran unconditionally, so an erasure-intent hard
                // forget (archive = false) permanently retained the victims' edge
                // topology (relation, observed_by, signature, valid intervals) as
                // orphan rows no code path ever reaps — with no archived_memories
                // row, restore could never consume them and archive_purge never
                // touches archived_memory_links.
                if archive {
                    sqlx::query(
                        "INSERT INTO archived_memory_links (
                             source_id, target_id, relation, created_at, valid_from,
                             valid_until, observed_by, signature, attest_level, archived_at,
                             source_cid, target_cid
                         )
                         SELECT ml.source_id, ml.target_id, ml.relation, ml.created_at,
                                ml.valid_from, ml.valid_until, ml.observed_by, ml.signature,
                                ml.attest_level, now(), ml.source_cid, ml.target_cid
                         FROM memory_links ml
                         WHERE ml.source_id = ANY($1::text[])
                            OR ml.target_id = ANY($1::text[])
                         ON CONFLICT (source_id, target_id, relation) DO NOTHING",
                    )
                    .bind(&locked)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("forget snapshot links", e))?;
                }

                // v0.9.0 G8 (#1825) T7 — erasure invariant (postgres parity/defence):
                // NULL the `cid_genesis` pre-image for every row this forget will
                // reap, BEFORE the delete, mirroring the sqlite `forget_scrub_cid_genesis`.
                // The DELETE below hard-deletes the row so this scrub is belt-and-braces
                // (a rollback discards both); it keeps the erase-the-pre-image contract
                // explicit and correct should this path ever become a soft-delete. The
                // predicate matches the DELETE's victim set EXACTLY.
                sqlx::query(
                    "UPDATE memories SET cid_genesis = NULL
                     WHERE cid_genesis IS NOT NULL
                       AND ($1::text IS NULL OR namespace = $1)
                       AND ($2::text IS NULL OR tier = $2)
                       AND ($3::text IS NULL
                            OR tsv @@ plainto_tsquery('english', $3))
                       AND id = ANY($4::text[])",
                )
                .bind(namespace)
                .bind(tier_str.as_deref())
                .bind(pattern)
                .bind(&locked)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("forget scrub cid_genesis", e))?;

                // #1956 [R56] — CRYPTO-ERASE the per-record envelope key for every
                // crypto-erasable row (0x03 per-record or 0x05 scope, the SSOT
                // `crate::encryption::CRYPTO_ERASABLE_ENVELOPE_VERSIONS`) this forget will reap, BEFORE the delete
                // (postgres parity with the sqlite `crypto_erase_record_envelope`).
                // Overwriting the envelope with the destroy marker destroys the
                // embedded wrapped DEK so the ciphertext is cryptographically
                // unrecoverable even by a holder of the master KEK; the marker
                // propagates to replicas / WAL as an UPDATE ahead of the tombstoning
                // delete. `get_byte(...,0) = ANY($6)` selects the crypto-erasable
                // versions (0x03 per-record and 0x05 scope, the #8278 R16 SSOT) —
                // legacy 0x02 per-agent rows have no per-record key to destroy (the
                // honest limit) and are left for row-delete + tombstone only. The
                // predicate matches the DELETE's victim set EXACTLY. RETURNING id so
                // the erasure-kind of each victim is known for the attestation below.
                let erased_ids: Vec<(String,)> = sqlx::query_as(
                    "UPDATE memories SET encrypted_envelope = $4
                     WHERE encrypted_envelope IS NOT NULL
                       AND get_byte(encrypted_envelope, 0) = ANY($6::int[])
                       AND ($1::text IS NULL OR namespace = $1)
                       AND ($2::text IS NULL OR tier = $2)
                       AND ($3::text IS NULL
                            OR tsv @@ plainto_tsquery('english', $3))
                       AND id = ANY($5::text[])
                     RETURNING id",
                )
                .bind(namespace)
                .bind(tier_str.as_deref())
                .bind(pattern)
                .bind(ai_memory_security::encryption::crypto_erase_marker())
                .bind(&locked)
                .bind(ai_memory_security::encryption::crypto_erasable_envelope_version_codes())
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| to_store_err("forget crypto-erase envelope", e))?;
                let erased_set: std::collections::HashSet<String> =
                    erased_ids.into_iter().map(|(id,)| id).collect();

                // #1783 — RETURNING id so the deleted set is known for AGE
                // unprojection in THIS tx (the projection commits atomically with
                // the cascade delete; ghost edges never appear).
                // W2.3 — RETURNING namespace + agent_id too so the FORGET tombstones
                // can be recorded in THIS tx (the rows are gone after the DELETE).
                let deleted: Vec<(String, String, Option<String>)> = sqlx::query_as(
                    "DELETE FROM memories
                     WHERE ($1::text IS NULL OR namespace = $1)
                       AND ($2::text IS NULL OR tier = $2)
                       AND ($3::text IS NULL
                            OR tsv @@ plainto_tsquery('english', $3))
                       AND id = ANY($4::text[])
                     RETURNING id, namespace, metadata->>'agent_id'",
                )
                .bind(namespace)
                .bind(tier_str.as_deref())
                .bind(pattern)
                .bind(&locked)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| to_store_err("forget delete", e))?;

                if matches!(self.kg_backend, KgBackend::Age) {
                    for (id, _, _) in &deleted {
                        unproject_memory_from_age_for(
                    &mut tx,
                    id,
                    &self.age_graph_name,
                    self.age_session_ready,
                )
                .await?;
                    }
                }

                // v0.8.1 W2 (#1821 / gap G30) — postgres parity for the sqlite
                // `purge_and_tombstone_forget`: purge the non-cascaded derived-store
                // leaks (`federation_push_dlq` cleartext, `transcript_line_dedup`
                // hash-oracle) AND record a FORGET tombstone per deleted id, all in
                // THIS tx. 5-agent vote 4d3ea1c5.
                // #7241 - audit anchors are emitted only after the COMMIT.
                let mut anchor = ai_memory_security::governance::audit::PendingAuditAnchor::none();
                if !deleted.is_empty() {
                    let ids: Vec<String> = deleted.iter().map(|(id, _, _)| id.clone()).collect();
                    // v1.0.0 #4029 — erasure side of admission-vs-erasure advisory lock.
                    tombstone_serial_4029::lock_erasure(&mut tx, &ids)
                        .await
                        .map_err(|e| to_store_err("forget erasure lock", e))?;
                    // #3286 — route through the shared SSOT so this forget reap and the
                    // delete / evict primitives cannot drift on which remanence tables
                    // a crypto-erase purges.
                    pg_purge_dlq_dedup_in_tx(&mut tx, &ids)
                        .await
                        .map_err(|e| to_store_err("forget purge dlq/dedup remanence", e))?;
                    // W2.3 SIGNED tombstones — bulk insert via UNNEST. Identity + time
                    // + owner only (NO content). Each signs the canonical
                    // {memory_id, namespace, forgotten_at} bytes with the daemon audit
                    // key (unsigned when absent) — parity with the sqlite path.
                    let now = chrono::Utc::now().to_rfc3339();
                    let namespaces: Vec<String> = deleted.iter().map(|(_, ns, _)| ns.clone()).collect();
                    let agents: Vec<Option<String>> = deleted.iter().map(|(_, _, a)| a.clone()).collect();
                    let forgotten: Vec<String> = vec![now.clone(); deleted.len()];
                    let signatures: Vec<Option<Vec<u8>>> = deleted
                        .iter()
                        .map(|(id, ns, _)| {
                            let signable = ai_memory_core::models::sal_pure::forget_tombstone_signing_body(id, ns, &now);
                            ai_memory_security::governance::daemon_signer::sign(ai_memory_security::governance::daemon_signer::DaemonDomain::Tombstone, &signable).map(|(s, _)| s)
                        })
                        .collect();
                    sqlx::query(
                        "INSERT INTO forget_tombstones \
                             (memory_id, namespace, forgotten_at, agent_id, signature) \
                         SELECT * FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::bytea[]) \
                         ON CONFLICT (memory_id) DO NOTHING",
                    )
                    .bind(&ids)
                    .bind(&namespaces)
                    .bind(&forgotten)
                    .bind(&agents)
                    .bind(&signatures)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("forget record tombstones", e))?;

                    // #1956 [R56] — signed `substrate.crypto_erase` erasure attestation
                    // per victim IN THIS tx (postgres parity with the sqlite
                    // `emit_crypto_erase_attestation`). Commits {id, erasure-kind,
                    // actor, timestamp}: `key-destroyed` when the row's per-record
                    // envelope key was destroyed above, else `row-deleted-tombstoned`
                    // (the honest plaintext / legacy-0x02 limit). Chained + verified by
                    // `verify_audit_trail` like every other signed event.
                    let erase_ts = chrono::Utc::now();
                    let erase_ts_str = erase_ts.to_rfc3339();
                    for (id, _ns, agent) in &deleted {
                        let kind = if erased_set.contains(id) {
                            ai_memory_sal::sal_types::ErasureKind::KeyDestroyed
                        } else {
                            ai_memory_sal::sal_types::ErasureKind::RowDeletedTombstoned
                        };
                        let actor = agent
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .unwrap_or(ai_memory_core::models::vocab::CRYPTO_ERASE_ACTOR_FORGET);
                        let signable =
                            ai_memory_sal::sal_types::crypto_erase_signable_bytes(id, kind, actor, &erase_ts_str);
                        let ph = ai_memory_security::signed_events::payload_hash(&signable);
                        let event = ai_memory_security::signed_events::with_daemon_signature(
                            ph,
                            actor.to_string(),
                            ai_memory_security::signed_events::event_types::SUBSTRATE_CRYPTO_ERASE.to_string(),
                            erase_ts_str.clone(),
                            None,
                        );
                        let appended = pg_append_signed_event_with_chain_in_tx(
                            &mut tx,
                            PgSignedEventInsert {
                                id: &event.id,
                                agent_id: &event.agent_id,
                                event_type: &event.event_type,
                                payload_hash: &event.payload_hash,
                                signature: event.signature.as_deref(),
                                attest_level: &event.attest_level,
                                timestamp: erase_ts,
                                cause_hash: None,
                            },
                        )
                        .await
                        .map_err(|e| to_store_err("forget crypto_erase attestation", e))?;
                        anchor = anchor.merge(appended);
                    }

                    // APPEND-ONLY-SANCTIONED (#1823 G6) — capture-then-compact:
                    // append ONE identity-only FORGET leaf per deleted id IN THIS
                    // tx (the cascade DELETE already ran with RETURNING, so a
                    // rollback discards leaf + delete together). Reuses the same
                    // victim set as the W2.3 tombstones above; the leaf NEVER
                    // carries content — destruction stays the right-to-be-forgotten
                    // path.
                    if ai_memory_security::config::append_only_enabled() {
                        for ((id, ns), agent) in ids.iter().zip(&namespaces).zip(&agents) {
                            pg_emit_revision_leaf_if_enabled(
                                &mut tx,
                                id,
                                ai_memory_security::revisions::RecordKind::Forget,
                                None,
                                ns,
                                agent.as_deref(),
                                &now,
                            )
                            .await
                            .map_err(|e| to_store_err("append forget revision leaf", e))?;
                        }
                    }
                }

                if let (Some(rt), Some(snap)) = (pg_ra_rt.as_ref(), ra_snap) {
                    snap.attest_after(rt, &mut tx, &locked).await?;
                }
                pg_commit_and_emit(tx, anchor)
                    .await
                    .map_err(|e| to_store_err("forget commit tx", e))?;
                // #9996 — the namespace rides with each erased id so the
                // HTTP forget admits each peer's outbound scope against it.
                Ok(deleted
                    .into_iter()
                    .map(|(id, ns, _)| (id, ns))
                    .collect::<Vec<(String, String)>>())
            }
            .await;
            match attempt {
                Ok(v) => break v,
                // #7094 - a permanent statement failure maps to StoreError::Backend
                // like sqlite; a transient abort stays retryable.
                Err(e) => {
                    retry
                        .consider(permanent_err_7094::permanent_as_backend(e))
                        .await?
                }
            }
        };

        Ok(deleted_ids)
    }

    pub(super) async fn delete_inner(&self, ctx: &CallerContext, id: &str) -> StoreResult<()> {
        self.gate_record_stop().await?;
        // v0.7.0 #1412 (CRITICAL, 2026-05-30) — SAL-side caller-owns
        // gate. Sister fix to `PostgresStore::update` above; same
        // threat model (cross-tenant write hijack on postgres-backed
        // daemons) and same gate semantics (admin paths skip via
        // `bypass_visibility`, tenant-facing handlers MUST NOT bypass).
        // #1628 refactor — shared caller-owns gate (byte-equal wire
        // errors; see assert_caller_owns_for_mutation_on).
        // #3730 — the ADDRESSED RECIPIENT may delete a message sent to it
        // (parity with the sqlite adapter; the wrapper hard-coded
        // `allow_inbox = false` for every action, so a recipient draining its
        // inbox on postgres got PermissionDenied while the same call succeeded
        // on sqlite — measured by bucket_b_inbox_recipient_delete_archives_and_
        // drains_3730). THE ADMISSION IS DERIVED FROM THE NAMESPACE, NOT
        // ASSERTED BESIDE IT: the namespace is looked up FIRST, and the
        // recipient is admitted ONLY when `inbox_delete_retains` says this row
        // is archived on delete — the one path that keeps the record. A gate
        // that ran before the lookup admitted the recipient for EVERY
        // action-delete while the routing below retained only inbox rows, so a
        // non-owner who merely had a row addressed to it could sever, tombstone
        // and crypto-erase that row in any other namespace (reviewer probe,
        // 2026-09-15; pinned by recipient_gate_derived_from_namespace_3730).
        // `update` keeps `false` on both backends.
        let namespace: Option<String> =
            sqlx::query_scalar("SELECT namespace FROM memories WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err("delete namespace lookup", e))?;
        let inbox_retains = namespace
            .as_deref()
            .is_some_and(ai_memory_core::visibility::inbox_delete_retains);
        let archive_first = inbox_retains || ai_memory_security::config::append_only_enabled();

        // #3730 / #10843 — retention policy by namespace AND
        // `AI_MEMORY_APPEND_ONLY=1`: an inbox message OR any row deleted under
        // append-only mode is ARCHIVED through `archive_by_ids`
        // (`archive_reason = "delete"`), while recipient carve-out stays
        // strictly scoped to `inbox_retains`. Explicit GDPR crypto-erase stays
        // on `memory_forget`.
        if archive_first {
            // #3953 — ADVISORY pool pre-check: it keeps the `delete` refusal
            // envelope for a non-recipient. The gate of record is the one
            // `archive_by_ids` runs on its own tx (`FOR UPDATE`).
            Self::assert_caller_owns_for_mutation_on(
                &self.pool,
                ctx,
                id,
                "delete",
                REASON_UNSTAMPED_TENANT_DELETE,
                inbox_retains,
            )
            .await?;
            let moved = self
                .archive_by_ids(
                    ctx,
                    std::slice::from_ref(&id.to_string()),
                    Some(field_names::ARCHIVE_REASON_DELETE),
                )
                .await?;
            if moved == 0 {
                return Err(StoreError::NotFound { id: id.to_string() });
            }
            self.unproject_memory_ids_best_effort(&[id]).await;
            return Ok(());
        }

        // #3192 + #3245 — one tx: namespace-meta SEVER + forget-tombstone +
        // crypto-erase + optional G6 leaf + DELETE. `pg_hard_delete_in_tx`
        // is a no-op (returns 0) when the row is already gone, so a NotFound
        // path does not commit a sever/tombstone for a memory that was never
        // deleted. AGE unprojection stays best-effort after a successful
        // commit (#1783).
        // v1.0.0 #3520 — routed through the shared bounded-retry funnel.
        // `pg_hard_delete_in_tx` touches namespace_meta + forget_tombstones +
        // memory_links (cascade) + memories in one transaction, so it holds the
        // multi-relation lock set a concurrent bootstrap's
        // `CREATE INDEX IF NOT EXISTS` can deadlock against. The AGE
        // unprojection stays OUTSIDE the retried block: it is a best-effort
        // post-commit step, and re-running it per attempt would be work outside
        // the transaction.
        let mut retry = tx_retry::TxRetry::new("delete tx");
        loop {
            let attempt: StoreResult<()> = async {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| to_store_err("delete begin tx", e))?;
                // #8744 — the per-id lock before any row lock (same order as
                // `apply_remote_memory`), so a concurrent receive of this id
                // either commits first and is deleted here, or sees the
                // tombstone this delete commits.
                pg_lock_memory_id_in_tx(&mut tx, id)
                    .await
                    .map_err(|e| to_store_err("delete id lock", e))?;
                // #3953 — the gate of record for the IRREVERSIBLE path, on
                // THIS tx: `SQL_DELETE_MEMORY_BY_ID` has no owner predicate,
                // so only the probe's `FOR UPDATE` held to commit keeps a
                // concurrent re-own from landing between check and erase.
                // A re-own that commits first is re-read and refused here
                // (same envelope as any mismatch; PermissionDenied is not a
                // retryable SQLSTATE, so `retry.consider` returns it as-is).
                Self::assert_caller_owns_for_mutation_on(
                    &mut *tx,
                    ctx,
                    id,
                    "delete",
                    REASON_UNSTAMPED_TENANT_DELETE,
                    false,
                )
                .await?;
                let pg_ra_rt = self.row_attest_runtime();
                let (
                    ra_old_mem,
                    ra_old_links,
                    ra_old_ns_meta,
                    ra_old_recall_obs,
                    ra_old_transcript_links,
                ) = if pg_ra_rt.is_some() {
                    Self::mark_tx_row_attest_armed(&mut tx).await?;
                    let old_mem = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORIES,
                        &[id],
                    )
                    .await?;
                    let old_links = row_attest_pg::read_pg_rows_where_any_col_eq_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
                        &["source_id", "target_id"],
                        id,
                    )
                    .await?;
                    let old_ns = row_attest_pg::read_pg_rows_where_any_col_eq_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_NAMESPACE_META,
                        &["standard_id"],
                        id,
                    )
                    .await?;
                    let old_recall_obs = row_attest_pg::read_pg_rows_where_any_col_eq_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_RECALL_OBSERVATIONS,
                        &["memory_id", "consumed_by_memory_id"],
                        id,
                    )
                    .await?;
                    let old_transcript_links = row_attest_pg::read_pg_rows_where_any_col_eq_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORY_TRANSCRIPT_LINKS,
                        &["memory_id"],
                        id,
                    )
                    .await?;
                    (
                        old_mem,
                        old_links,
                        old_ns,
                        old_recall_obs,
                        old_transcript_links,
                    )
                } else {
                    (None, Vec::new(), Vec::new(), Vec::new(), Vec::new())
                };
                let (rows, mut anchor) = pg_hard_delete_in_tx(&mut tx, id)
                    .await
                    .map_err(|e| to_store_err("delete", e))?;
                if rows == 0 {
                    return Err(StoreError::NotFound { id: id.to_string() });
                }
                // #10830 (`S3-P1-2`) — atomic in-tx `memory.deleted` audit row.
                let del_anchor = lease_audit_7098::append_op_audit_in_tx(
                    &mut tx,
                    ai_memory_security::signed_events::event_types::MEMORY_DELETED,
                    ctx.effective_principal(),
                    &[id, namespace.as_deref().unwrap_or("")],
                )
                .await
                .map_err(|e| to_store_err("delete audit", e))?;
                anchor = anchor.merge(del_anchor);
                if let Some(ref rt) = pg_ra_rt {
                    if let Some(ref old_m) = ra_old_mem {
                        Self::attest_pg_row_delete_in_tx(
                            rt,
                            &mut tx,
                            ai_memory_sal::row_attest::TABLE_MEMORIES,
                            old_m,
                        )
                        .await?;
                    }
                    for old_l in &ra_old_links {
                        Self::attest_pg_row_delete_in_tx(
                            rt,
                            &mut tx,
                            ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
                            old_l,
                        )
                        .await?;
                    }
                    for old_obs in &ra_old_recall_obs {
                        Self::attest_pg_row_delete_in_tx(
                            rt,
                            &mut tx,
                            ai_memory_sal::row_attest::TABLE_RECALL_OBSERVATIONS,
                            old_obs,
                        )
                        .await?;
                    }
                    for old_tl in &ra_old_transcript_links {
                        Self::attest_pg_row_delete_in_tx(
                            rt,
                            &mut tx,
                            ai_memory_sal::row_attest::TABLE_MEMORY_TRANSCRIPT_LINKS,
                            old_tl,
                        )
                        .await?;
                    }
                    for old_n in &ra_old_ns_meta {
                        if let Some(ai_memory_sal::row_attest::Cell::Text(ns_key)) = old_n.first()
                            && let Some(new_n) = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                                &mut tx,
                                ai_memory_sal::row_attest::TABLE_NAMESPACE_META,
                                &[ns_key.as_str()],
                            )
                            .await?
                        {
                            Self::attest_pg_row_upsert_in_tx(
                                rt,
                                &mut tx,
                                ai_memory_sal::row_attest::TABLE_NAMESPACE_META,
                                Some(old_n),
                                &new_n,
                            )
                            .await?;
                        }
                    }
                    if let Some(new_tomb) = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_FORGET_TOMBSTONES,
                        &[id],
                    )
                    .await?
                    {
                        Self::attest_pg_row_upsert_in_tx(
                            rt,
                            &mut tx,
                            ai_memory_sal::row_attest::TABLE_FORGET_TOMBSTONES,
                            None,
                            &new_tomb,
                        )
                        .await?;
                    }
                }
                pg_commit_and_emit(tx, anchor)
                    .await
                    .map_err(|e| to_store_err("delete commit tx", e))?;
                Ok(())
            }
            .await;
            match attempt {
                Ok(()) => break,
                Err(e) => retry.consider(e).await?,
            }
        }
        self.unproject_memory_ids_best_effort(&[id]).await;
        Ok(())
    }
}
