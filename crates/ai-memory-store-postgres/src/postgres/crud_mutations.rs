// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// #1393 sub-unit 2 — see the trait doc. Postgres twin of the SQLite
    /// path: one tx — `SELECT ... FOR UPDATE` the current kind, refuse
    /// `reflection`/`persona` (mirror the upsert CASE), no-op when unchanged,
    /// `UPDATE` kind + bump `version`, then append the `memory.reclassified`
    /// `signed_event` in the SAME tx (the #1552 parity requirement).
    pub(super) async fn reclassify_memory_kind_inner(
        &self,
        ctx: &CallerContext,
        id: &str,
        new_kind: ai_memory_core::models::MemoryKind,
    ) -> StoreResult<bool> {
        self.gate_record_stop().await?;
        let new_kind_str = new_kind.as_str();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("reclassify_memory_kind begin", e))?;
        let row: Option<(String, String, Option<serde_json::Value>)> = sqlx::query_as(
            "SELECT memory_kind, namespace, metadata FROM memories WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("reclassify_memory_kind select", e))?;
        let Some((old_kind, namespace, metadata_opt)) = row else {
            return Ok(false);
        };
        // #9220 — TOCTOU defense-in-depth (sqlite parity): a non-admin caller
        // may only reclassify a memory it can read inside the write tx.
        if !ctx.bypass_visibility {
            let metadata_val = metadata_opt.unwrap_or(serde_json::Value::Null);
            if !ai_memory_core::visibility::is_visible_by_fields(
                id,
                &namespace,
                &metadata_val,
                ctx.effective_principal(),
            ) {
                return Ok(false);
            }
        }
        if old_kind == ai_memory_core::models::MemoryKind::Reflection.as_str()
            || old_kind == ai_memory_core::models::MemoryKind::Persona.as_str()
            || old_kind == new_kind_str
        {
            return Ok(false);
        }
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_mem = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[id],
            )
            .await?
        } else {
            None
        };
        let changed = sqlx::query(
            "UPDATE memories SET memory_kind = $1, version = version + 1 \
             WHERE id = $2 AND memory_kind NOT IN ('reflection', 'persona')",
        )
        .bind(new_kind_str)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("reclassify_memory_kind update", e))?
        .rows_affected();
        if changed == 0 {
            return Ok(false);
        }
        if let Some(ref rt) = pg_ra_rt
            && let Some(new_mem) = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[id],
            )
            .await?
        {
            Self::attest_pg_row_upsert_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_mem.as_deref(),
                &new_mem,
            )
            .await?;
        }
        let now = chrono::Utc::now();
        let action_kind = "memory.reclassified";
        let ph = ai_memory_security::signed_events::payload_hash(
            format!("{action_kind}|{id}|{old_kind}|{new_kind_str}").as_bytes(),
        );
        // v1.0.0 #3180 [data-integrity] — bind the TRIGGERING CAUSE, closing
        // the v73 (#1822 G5a) postgres residual. The sqlite twin
        // (`SqliteStore::reclassify_memory_kind`) has bound
        // `compute_cause_hash(caller, action, id, "{id}|{old}|{new}")` since
        // G5a; the pg twin passed `None`, so the SAME reclassify produced a
        // chain row WITH causal linkage on sqlite and WITHOUT it on postgres
        // — an auditor walking a pg chain could not tie the reclassification
        // to the caller and inputs that caused it. The inputs are
        // secret-screened inside `compute_cause_hash`, so a credential that
        // ever appeared in an id/kind can never be recovered from the stored
        // `cause_hash` (K4).
        //
        // NOTE the two-place threading this requires on postgres:
        // `with_daemon_signature` folds the cause into the Ed25519 SIGNING
        // input, while `PgSignedEventInsert.cause_hash` carries it into the
        // ROW (and thus the canonical chain bytes). Passing the cause to only
        // one of them would produce a row whose signature and stored cause
        // disagree — a self-inflicted verify failure.
        let cause = ai_memory_security::signed_events::compute_cause_hash(
            &ctx.agent_id,
            action_kind,
            id,
            &format!("{id}|{old_kind}|{new_kind_str}"),
        );
        let event = ai_memory_security::signed_events::with_daemon_signature(
            ph,
            ctx.agent_id.clone(),
            action_kind.to_string(),
            now.to_rfc3339(),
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
                timestamp: now,
                // v1.0.0 #3180 — the same cause the signature folded above.
                cause_hash: Some(&cause),
            },
        )
        .await
        .map_err(|e| to_store_err("reclassify_memory_kind append signed_event", e))?;
        crate::postgres::pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("reclassify_memory_kind commit", e))?;
        Ok(true)
    }

    /// #1727 (v0.8.0) — NON-DESTRUCTIVE undo of an in-place edit (postgres
    /// twin of the sqlite [`crate::storage::undo_in_place_edit`]). Reads the
    /// `archive_reason='in_place_edit'` snapshot (#1725, SAME id) and
    /// re-applies its restorable fields to the live row through the inherent
    /// [`Self::update_with_expected_version`] path — DELIBERATELY no raw
    /// `DELETE` of the live row (a delete would cascade-reap the 15
    /// `ON DELETE CASCADE` children). The apply auto-snapshots the CURRENT
    /// content as a fresh `in_place_edit`, so undo is reversible (redo = undo
    /// again).
    ///
    /// Dual-ownership fail-closed: when `ctx` resolves a non-bypass caller,
    /// BOTH the live row's `metadata.agent_id` AND the snapshot's
    /// `metadata.agent_id` must strict-equal it. Admin/operator
    /// (`bypass_visibility`) skips the gate.
    ///
    /// `dry_run` returns the before/after diff with `applied=false`, writing
    /// NOTHING. No `in_place_edit` snapshot → `applied=false`, before ==
    /// after. DELIBERATELY does NOT restore `lifecycle_state` (the update
    /// path doesn't set it; transitions are governed by #1726). CLI-ONLY by
    /// deliberate security design (no MCP tool / HTTP route) — see the trait
    /// doc.
    pub(super) async fn undo_in_place_edit_inner(
        &self,
        ctx: &CallerContext,
        id: &str,
        dry_run: bool,
    ) -> StoreResult<ai_memory_sal::UndoOutcome> {
        // v1.0.0 #3175 [security, BLOCKING] — FIRST statement, mirroring the
        // sqlite twin (`SqliteStore::undo_in_place_edit`, `store/sqlite.rs`).
        // Pre-#3175 this whole body ran with the record plane STOPPED: undo is
        // a destructive CONTENT RESTORE that overwrites the live row through
        // `update_with_expected_version` (auto-snapshotting the current content
        // as a fresh `in_place_edit`) AND appends a signed audit event — the
        // exact class of mutation the fleet-wide kill switch exists to hold.
        // A control that must fail CLOSED was failing OPEN on one backend
        // only. The `dry_run` arm is gated too: refusing uniformly keeps the
        // stop's contract ("every mutating record-plane operation REFUSES")
        // one predicate rather than a per-argument exception a future
        // refactor could lose.
        self.gate_record_stop().await?;
        let caller: Option<&str> = if ctx.bypass_visibility {
            None
        } else {
            Some(ctx.effective_principal())
        };

        // (a) Load the live row's version + title + content (decrypted) +
        // owner. NotFound when absent.
        let live_row: Option<(i64, String, String, serde_json::Value, Option<Vec<u8>>)> =
            sqlx::query_as(
                "SELECT version, title, content, metadata, encrypted_envelope \
                 FROM memories WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("undo: read live row", e))?;
        let Some((live_version, live_title, live_content_raw, live_meta, live_env)) = live_row
        else {
            return Err(StoreError::NotFound { id: id.to_string() });
        };
        let live_owner = live_meta
            .get("agent_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let live_content = match live_env {
            None => live_content_raw,
            Some(bytes) => ai_memory_security::encryption::open_content_bound(
                &bytes,
                live_owner,
                ai_memory_security::encryption::RecordBinding::new(id, ""),
            )
            .map_err(|e| StoreError::IntegrityFailed {
                detail: format!("undo: decrypt failed for live memory {id}: {e}"),
            })?,
        };

        // (b) Read the in_place_edit snapshot, if any (content decrypted).
        // Decode `expires_at` as `Option<DateTime<Utc>>` rather than `expires_at::text`:
        // PostgreSQL's `timestamptz::text` rendering (`YYYY-MM-DD HH:MM:SS.ffffff+00`)
        // is non-RFC3339 and fails validation on the re-apply update path (#10772).
        let snap_row: Option<(
            String,
            String,
            String,
            String,
            serde_json::Value,
            i32,
            f64,
            Option<DateTime<Utc>>,
            serde_json::Value,
            Option<String>,
            Option<Vec<u8>>,
        )> = sqlx::query_as(
            "SELECT title, content, tier, namespace, tags, priority, confidence, \
                    expires_at, metadata, source_uri, encrypted_envelope \
             FROM archived_memories \
             WHERE id = $1 AND archive_reason = $2",
        )
        .bind(id)
        .bind(ai_memory_core::models::field_names::ARCHIVE_REASON_IN_PLACE_EDIT)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| to_store_err("undo: read in_place_edit snapshot", e))?;

        // (c) Dual-ownership fail-closed (BEFORE any write / diff return).
        if let Some(caller) = caller {
            if live_owner != caller {
                return Err(StoreError::PermissionDenied {
                    action: ai_memory_sal::UNDO_IN_PLACE_EDIT_ACTION.to_string(),
                    target: id.to_string(),
                    reason: format!(
                        "undo_in_place_edit denied: caller {caller} is not the owner of memory {id}"
                    ),
                });
            }
            if let Some(snap) = &snap_row {
                let snap_owner = snap
                    .8
                    .get("agent_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if snap_owner != caller {
                    return Err(StoreError::PermissionDenied {
                        action: ai_memory_sal::UNDO_IN_PLACE_EDIT_ACTION.to_string(),
                        target: id.to_string(),
                        reason: format!(
                            "undo_in_place_edit denied: caller {caller} is not the owner of the \
                             in_place_edit snapshot for memory {id}"
                        ),
                    });
                }
            }
        }

        // (d) No snapshot → nothing to undo. before == after.
        let Some((
            snap_title,
            snap_content_raw,
            snap_tier,
            snap_ns,
            snap_tags_json,
            snap_priority,
            snap_confidence,
            snap_expires_at,
            snap_meta,
            snap_source_uri,
            snap_env,
        )) = snap_row
        else {
            return Ok(ai_memory_sal::UndoOutcome {
                applied: false,
                id: id.to_string(),
                before_version: live_version,
                after_version: None,
                before_title: live_title.clone(),
                after_title: live_title,
                before_content: live_content.clone(),
                after_content: live_content,
            });
        };
        let snap_owner = snap_meta
            .get("agent_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let snap_content = match snap_env {
            None => snap_content_raw,
            Some(bytes) => ai_memory_security::encryption::open_content_bound(
                &bytes,
                snap_owner,
                ai_memory_security::encryption::RecordBinding::new(id, ""),
            )
            .map_err(|e| StoreError::IntegrityFailed {
                detail: format!("undo: decrypt failed for snapshot of memory {id}: {e}"),
            })?,
        };

        // (e) Dry-run: return the diff, write NOTHING.
        if dry_run {
            return Ok(ai_memory_sal::UndoOutcome {
                applied: false,
                id: id.to_string(),
                before_version: live_version,
                after_version: None,
                before_title: live_title,
                after_title: snap_title,
                before_content: live_content,
                after_content: snap_content,
            });
        }

        // (f) Apply via the inherent in-place update path (auto-snapshots the
        // CURRENT content as a fresh in_place_edit → reversible). Pin
        // expected_version so a concurrent writer can't be clobbered.
        // DELIBERATELY does NOT pass lifecycle_state (see method doc).
        let snap_tags: Vec<String> = serde_json::from_value(snap_tags_json).unwrap_or_default();
        let patch = UpdatePatch {
            title: Some(snap_title.clone()),
            content: Some(snap_content.clone()),
            tier: Tier::from_str(&snap_tier),
            namespace: Some(snap_ns),
            tags: Some(snap_tags),
            priority: Some(snap_priority),
            confidence: Some(snap_confidence),
            metadata: Some(snap_meta),
            source_uri: snap_source_uri,
            // v1.0.0 #1834 — undo-edit path; valid_until not yet snapshotted on
            // postgres archive (tracked separately), so leave it untouched.
            valid_until: None,
            expires_at: format_optional_expires_at(snap_expires_at),
            lifecycle_state: None,
            authority_origin: None,
            authority_origin_operator_verified: None,
            falsifiers: None,
        };
        // #10830 (DATA-P1-4) — fuse the in-place update AND the
        // `memory.undo_in_place_edit` signed_events append into ONE atomic
        // transaction so a crash or audit-chain append failure rolls back
        // the revert rather than leaving an unaudited destructive content
        // restore.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("undo: begin atomic tx", e))?;
        let Some((after_version, update_anchor)) = self
            .update_with_expected_version_in_tx(&mut tx, ctx, id, patch, Some(live_version))
            .await?
        else {
            tx.rollback()
                .await
                .map_err(|e| to_store_err("undo: rollback on conflict", e))?;
            let observed: Option<(i64,)> = sqlx::query_as(SQL_SELECT_MEMORY_VERSION_BY_ID)
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err("undo: re-read version on conflict", e))?;
            let Some((cur,)) = observed else {
                return Err(StoreError::NotFound { id: id.to_string() });
            };
            return Err(StoreError::IntegrityFailed {
                detail: format!(
                    "VersionConflict: memory {id} expected_version={live_version} but stored version={cur}"
                ),
            });
        };

        // Append the destructive-update audit row in the SAME transaction,
        // mirroring the postgres reclassify signed-event idiom.
        let now = chrono::Utc::now();
        let ph = ai_memory_security::signed_events::payload_hash(
            format!("memory.undo_in_place_edit|{id}|{live_version}|{after_version}").as_bytes(),
        );
        let event = ai_memory_security::signed_events::with_daemon_signature(
            ph,
            caller
                .unwrap_or(ai_memory_security::identity::sentinels::AI_OPERATOR)
                .to_string(),
            ai_memory_security::signed_events::event_types::MEMORY_UNDO_IN_PLACE_EDIT.to_string(),
            now.to_rfc3339(),
            // v73 (#1822, G5a): no triggering cause bound on this path yet.
            None,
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
                timestamp: now,
                // v73: postgres reclassify/undo twins do not thread a
                // cause yet — only the sqlite reclassify writer binds one
                // in G5a (additive; both backends round-trip the column).
                cause_hash: None,
            },
        )
        .await
        .map_err(|e| to_store_err("undo: append signed_event", e))?;
        crate::postgres::pg_commit_and_emit(tx, update_anchor.merge(anchor))
            .await
            .map_err(|e| to_store_err("undo: commit atomic tx", e))?;

        Ok(ai_memory_sal::UndoOutcome {
            applied: true,
            id: id.to_string(),
            before_version: live_version,
            after_version: Some(after_version),
            before_title: live_title,
            after_title: snap_title,
            before_content: live_content,
            after_content: snap_content,
        })
    }

    pub(super) async fn next_versioned_title_inner(
        &self,
        base_title: &str,
        namespace: &str,
    ) -> StoreResult<String> {
        // Byte-for-byte mirror of `db::next_versioned_title` — try the
        // base title first, then `(2)`, `(3)`, ... up to the substrate's
        // hard cap. The cap (1024) prevents pathological infinite loops
        // and matches SQLite's `MAX_VERSION_SUFFIX` exactly so the wire
        // shape stays identical across backends.
        const MAX_VERSION_SUFFIX: u32 = 1024;
        if self
            .find_by_title_namespace(base_title, namespace, None)
            .await?
            .is_none()
        {
            return Ok(base_title.to_string());
        }
        for n in 2..=MAX_VERSION_SUFFIX {
            let candidate = format!("{base_title} ({n})");
            if self
                .find_by_title_namespace(&candidate, namespace, None)
                .await?
                .is_none()
            {
                return Ok(candidate);
            }
        }
        // Match SQLite's UniqueConflict envelope; the substrate
        // exposes it as `StorageError::UniqueConflict` on that side.
        // At the SAL layer we surface it as `IntegrityFailed` because
        // `StoreError` doesn't yet carry a `UniqueConflict` variant
        // (#962 tracks the trait-side typed envelope).
        Err(StoreError::IntegrityFailed {
            detail: format!(
                "could not find a free versioned title for '{base_title}' in namespace '{namespace}' within {MAX_VERSION_SUFFIX} attempts"
            ),
        })
    }

    pub(super) async fn check_duplicate_with_text_inner(
        &self,
        query_embedding: &[f32],
        query_text: &str,
        namespace: Option<&str>,
        threshold: f32,
    ) -> StoreResult<ai_memory_core::models::DuplicateCheck> {
        use sha2::{Digest, Sha256};
        // Phase 1 — SHA-256 exact-match short-circuit (parity with
        // `db::check_duplicate_with_text`). Hash `format!("{title}
        // {content}")` for every live, namespace-scoped row and
        // return similarity=1.0 on byte-equal hits. This sidesteps
        // the embedding-prefix asymmetry that caps cosine at ~0.92
        // for legitimately-identical inputs.
        let effective_threshold = threshold.max(0.5_f32); // mirrors DUPLICATE_THRESHOLD_MIN
        let now_dt = Utc::now();
        let rows = if let Some(ns) = namespace {
            sqlx::query(
                "SELECT id, title, namespace, content FROM memories
                 WHERE (expires_at IS NULL OR expires_at > $1)
                   AND namespace = $2",
            )
            .bind(now_dt)
            .bind(ns)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("check_duplicate_with_text scan", e))?
        } else {
            sqlx::query(
                "SELECT id, title, namespace, content FROM memories
                 WHERE (expires_at IS NULL OR expires_at > $1)",
            )
            .bind(now_dt)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("check_duplicate_with_text scan", e))?
        };

        let mut query_hasher = Sha256::new();
        query_hasher.update(query_text.as_bytes());
        let query_hash = query_hasher.finalize();

        let candidates_scanned = rows.len();
        for r in &rows {
            let id: String = r.try_get("id").map_err(|e| to_store_err("read id", e))?;
            let title: String = r
                .try_get("title")
                .map_err(|e| to_store_err(READ_TITLE, e))?;
            let ns_v: String = r
                .try_get("namespace")
                .map_err(|e| to_store_err(READ_NAMESPACE, e))?;
            let content: String = r
                .try_get("content")
                .map_err(|e| to_store_err("read content", e))?;
            let row_text =
                ai_memory_core::models::embedding_contract::embedding_document(&title, &content);
            let mut row_hasher = Sha256::new();
            row_hasher.update(row_text.as_bytes());
            let row_hash = row_hasher.finalize();
            if row_hash == query_hash {
                return Ok(ai_memory_core::models::DuplicateCheck {
                    is_duplicate: true,
                    threshold: effective_threshold,
                    nearest: Some(ai_memory_core::models::DuplicateMatch {
                        id,
                        title,
                        namespace: ns_v,
                        similarity: 1.0,
                    }),
                    candidates_scanned,
                });
            }
        }

        // Phase 2 — fall through to the embedding-based nearest-
        // neighbor scan via the SAL `recall_hybrid` shape so callers
        // still get a "closest existing memory" signal on near hits.
        // Empty-embedding shortcut: if no vector was supplied (caller
        // is keyword-only), report "no duplicate found".
        if query_embedding.is_empty() {
            return Ok(ai_memory_core::models::DuplicateCheck {
                is_duplicate: false,
                threshold: effective_threshold,
                nearest: None,
                candidates_scanned,
            });
        }

        // Use pgvector cosine distance directly — `1 - distance` gives
        // similarity in `[0, 1]`. We mirror SQLite's `check_duplicate`
        // scan shape: live rows in `namespace` (or all live rows when
        // `namespace=None`) with a non-null embedding, ordered by
        // cosine ascending (= most similar first), limit 1.
        let emb_pgvec = pgvector::Vector::from(query_embedding.to_vec());
        // v1.0.0 #2167 §3.4/§9 — a dup-check must NEVER match across embedding
        // spaces: comparing the live query vector against a foreign-space
        // (same-dim model swap) stored vector is a meaningless cosine that
        // could produce a FALSE duplicate verdict (silent merge/skip of a
        // distinct memory = corruption). Gate on the process-wide active space
        // (`embeddings::active_embedding_space`, the space of the embedder that
        // produced `query_embedding`). The nullable-safe `IS NULL OR =` form
        // preserves legacy dim-only behavior when no active space is seeded.
        let active_space = ai_memory_core::models::embedding_contract::active_embedding_space();
        let nearest_row = if let Some(ns) = namespace {
            sqlx::query(
                "SELECT id, title, namespace,
                        1 - (embedding <=> $1) AS sim
                 FROM memories
                 WHERE embedding IS NOT NULL
                   AND namespace = $2
                   AND (expires_at IS NULL OR expires_at > $3)
                   AND ($4::text IS NULL OR embedding_space = $4)
                 ORDER BY embedding <=> $1
                 LIMIT 1",
            )
            .bind(&emb_pgvec)
            .bind(ns)
            .bind(now_dt)
            .bind(active_space.as_ref())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("check_duplicate_with_text cosine", e))?
        } else {
            sqlx::query(
                "SELECT id, title, namespace,
                        1 - (embedding <=> $1) AS sim
                 FROM memories
                 WHERE embedding IS NOT NULL
                   AND (expires_at IS NULL OR expires_at > $2)
                   AND ($3::text IS NULL OR embedding_space = $3)
                 ORDER BY embedding <=> $1
                 LIMIT 1",
            )
            .bind(&emb_pgvec)
            .bind(now_dt)
            .bind(active_space.as_ref())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("check_duplicate_with_text cosine", e))?
        };

        let nearest = match nearest_row {
            Some(r) => {
                let id: String = r.try_get("id").map_err(|e| to_store_err("read id", e))?;
                let title: String = r
                    .try_get("title")
                    .map_err(|e| to_store_err(READ_TITLE, e))?;
                let ns_v: String = r
                    .try_get("namespace")
                    .map_err(|e| to_store_err(READ_NAMESPACE, e))?;
                let sim: f64 = r.try_get("sim").map_err(|e| to_store_err("read sim", e))?;
                #[allow(clippy::cast_possible_truncation)]
                let sim_f32 = sim as f32;
                Some(ai_memory_core::models::DuplicateMatch {
                    id,
                    title,
                    namespace: ns_v,
                    similarity: sim_f32,
                })
            }
            None => None,
        };

        let is_duplicate = nearest
            .as_ref()
            .is_some_and(|n| n.similarity >= effective_threshold);

        Ok(ai_memory_core::models::DuplicateCheck {
            is_duplicate,
            threshold: effective_threshold,
            nearest,
            candidates_scanned,
        })
    }
}

/// Format an optional decoded `TIMESTAMPTZ` snapshot column as RFC3339 for
/// `UpdatePatch::expires_at` (`None` leaves the live row's expiry untouched).
fn format_optional_expires_at(dt: Option<DateTime<Utc>>) -> Option<String> {
    dt.map(|ts| ts.to_rfc3339())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_optional_expires_at_emits_rfc3339_accepted_by_parsers() {
        assert_eq!(format_optional_expires_at(None), None);

        let dt = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 26, 15, 26, 53)
            .single()
            .and_then(|base| base.checked_add_signed(chrono::Duration::microseconds(299_403)))
            .expect("valid utc timestamp");

        let formatted = format_optional_expires_at(Some(dt)).expect("Some(dt) formats to Some");
        let parsed = parse_rfc3339_required(&formatted).expect("RFC3339 parses cleanly");
        assert_eq!(parsed, dt);

        let (clear, patch_dt) =
            pg_patch_expires_at(Some(&formatted)).expect("pg_patch_expires_at accepts RFC3339");
        assert!(!clear);
        assert_eq!(patch_dt, Some(dt));

        // PostgreSQL's `expires_at::text` format is non-RFC3339 and must fail both parsers.
        let pg_text = "2026-12-26 15:26:53.299403+00";
        assert!(parse_rfc3339_required(pg_text).is_err());
        assert!(pg_patch_expires_at(Some(pg_text)).is_err());
    }
}
