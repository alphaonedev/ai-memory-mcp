// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v0.7.0 Provenance Gap 1 (issue #884) — optimistic-concurrency
    /// aware update. Postgres twin of
    /// [`crate::storage::update_with_expected_version`].
    ///
    /// When `expected_version` is `Some(v)`, the update fails with a
    /// typed [`crate::storage::VersionConflict`] error if the stored
    /// row's `version` is not equal to `v`. When `None`, the legacy
    /// last-write-wins behaviour is preserved (still bumps `version`
    /// on success). On a successful mutation the row's `version` is
    /// monotonically incremented; the new value is observable on the
    /// subsequent read.
    ///
    /// Atomicity: the version gate is asserted inside the UPDATE
    /// WHERE clause AND re-checked on a 0-rows-affected outcome so
    /// a racing writer that slipped in between client read + server
    /// update still fails CONFLICT.
    ///
    /// # Errors
    ///
    /// * [`crate::storage::VersionConflict`] — when `expected_version`
    ///   is `Some` and the stored value has drifted (surfaced as
    ///   `StoreError::IntegrityFailed` whose detail starts with
    ///   `VersionConflict:`).
    /// * `StoreError::NotFound` — when no live memory matches `id`.
    /// * `StoreError::PermissionDenied` — when `ctx` does not own the
    ///   row (#1628; same gate as [`MemoryStoreCore::update`]).
    /// * `StoreError::BackendUnavailable` — on SQL failure.
    pub async fn update_with_expected_version(
        &self,
        ctx: &CallerContext,
        id: &str,
        patch: UpdatePatch,
        expected_version: Option<i64>,
    ) -> StoreResult<i64> {
        // Wave-2 B8 — If-Match HTTP + auto_tag_worker write this
        // path; sqlite `update` gates (ERRORS-09).
        self.gate_record_stop().await?;
        // #1641 — bounded gate-CAS retry. The governance pre-write
        // gate evaluates a pre-read snapshot; the UPDATE re-asserts
        // the snapshot's version atomically (see the $11 bind). For
        // last-write-wins callers (expected_version=None) a lost race
        // re-reads + RE-GATES instead of erroring, preserving their
        // semantics while guaranteeing the gate evaluated the row
        // that was actually replaced. Explicit If-Match callers keep
        // exactly-one-winner semantics (no retry).
        // #1726 / #3152 — the optional lifecycle transition travels in
        // `patch` and is applied INSIDE each attempt's transaction, so the
        // If-Match path enforces the transition machine in the same commit.
        const MAX_GATE_RETRIES: usize = 3;
        let mut attempt = 0;
        loop {
            attempt += 1;
            match self
                .update_with_expected_version_once(ctx, id, patch.clone(), expected_version)
                .await?
            {
                Some(new_version) => return Ok(new_version),
                None => {
                    // 0 rows: row vanished or version drifted.
                    let observed: Option<(i64,)> = sqlx::query_as(SQL_SELECT_MEMORY_VERSION_BY_ID)
                        .bind(id)
                        .fetch_optional(&self.pool)
                        .await
                        .map_err(|e| to_store_err("re-read version on conflict", e))?;
                    let Some((cur,)) = observed else {
                        return Err(StoreError::NotFound { id: id.to_string() });
                    };
                    if let Some(exp) = expected_version {
                        return Err(StoreError::IntegrityFailed {
                            detail: format!(
                                "VersionConflict: memory {id} expected_version={exp} but stored version={cur}"
                            ),
                        });
                    }
                    if attempt >= MAX_GATE_RETRIES {
                        return Err(StoreError::IntegrityFailed {
                            detail: format!(
                                "VersionConflict: memory {id} mutated concurrently on every                                  gate-CAS attempt ({MAX_GATE_RETRIES}); last stored version={cur}"
                            ),
                        });
                    }
                    // loop: re-read + re-gate on the fresh row.
                }
            }
        }
    }

    /// v1.0.0 R19/A3 (#1948, decision `560c8007`) — system-only RAW
    /// dequarantine (postgres twin of [`crate::storage::dequarantine`]);
    /// the body of the [`MemoryStore::dequarantine`] trait impl below. Clears
    /// a [`crate::models::LifecycleState::Quarantined`] row back to
    /// [`crate::models::LifecycleState::Open`] via a raw UPDATE that bypasses
    /// the transition gate (`Quarantined` is terminal + absent from
    /// `can_transition_to`). The `AND lifecycle_state = 'quarantined'` guard
    /// makes it idempotent and a no-op on non-quarantined rows.
    ///
    /// # Errors
    /// [`StoreError::BackendUnavailable`] on any sqlx error.
    pub(super) async fn dequarantine_raw(&self, id: &str) -> StoreResult<bool> {
        // Wave-2 B8 — sqlite `dequarantine` gates; this inner is reached
        // from the trait method AND from other pg callers (ERRORS-09).
        self.gate_record_stop().await?;
        // #9150 / #10830 (`SEC-P1-7`) — lift only a row whose stored attest
        // level is `agent_attested` (sqlite twin: `crate::storage::dequarantine`),
        // and transition `Quarantined -> Contaminated` whenever
        // `metadata.contamination` is stamped.
        if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("dequarantine begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let old_mem = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[id],
            )
            .await?;
            let res = sqlx::query(
                "UPDATE memories SET lifecycle_state = CASE \
                 WHEN jsonb_typeof(metadata) = 'object' AND metadata ? $6 \
                      AND metadata->$6 IS DISTINCT FROM 'null'::jsonb THEN $7 \
                 ELSE $1 END, updated_at = NOW(), version = version + 1 \
                 WHERE id = $2 AND lifecycle_state = $3 AND metadata->>$4 = $5",
            )
            .bind(ai_memory_core::models::LifecycleState::Open.as_str())
            .bind(id)
            .bind(ai_memory_core::models::LifecycleState::Quarantined.as_str())
            .bind(ai_memory_core::models::field_names::ATTEST_LEVEL)
            .bind(ai_memory_security::identity::verify::AttestLevel::AgentAttested.as_str())
            .bind(ai_memory_core::models::vocab::CONTAMINATION_METADATA_KEY)
            .bind(ai_memory_core::models::LifecycleState::Contaminated.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("dequarantine", e))?;
            if res.rows_affected() > 0 {
                row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    &rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_MEMORIES,
                    old_mem,
                    &[id],
                )
                .await?;
            }
            tx.commit()
                .await
                .map_err(|e| to_store_err("dequarantine commit", e))?;
            return Ok(res.rows_affected() > 0);
        }
        let res = sqlx::query(
            "UPDATE memories SET lifecycle_state = CASE \
             WHEN jsonb_typeof(metadata) = 'object' AND metadata ? $6 \
                  AND metadata->$6 IS DISTINCT FROM 'null'::jsonb THEN $7 \
             ELSE $1 END, updated_at = NOW(), version = version + 1 \
             WHERE id = $2 AND lifecycle_state = $3 AND metadata->>$4 = $5",
        )
        .bind(ai_memory_core::models::LifecycleState::Open.as_str())
        .bind(id)
        .bind(ai_memory_core::models::LifecycleState::Quarantined.as_str())
        .bind(ai_memory_core::models::field_names::ATTEST_LEVEL)
        .bind(ai_memory_security::identity::verify::AttestLevel::AgentAttested.as_str())
        .bind(ai_memory_core::models::vocab::CONTAMINATION_METADATA_KEY)
        .bind(ai_memory_core::models::LifecycleState::Contaminated.as_str())
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err("dequarantine", e))?;
        Ok(res.rows_affected() > 0)
    }

    /// #1641 — single gate-CAS attempt. Returns `Ok(Some(new_version))`
    /// on success, `Ok(None)` when the guarded UPDATE matched 0 rows
    /// (version drifted / row vanished — the caller decides retry vs
    /// typed conflict).
    pub(super) async fn update_with_expected_version_once(
        &self,
        ctx: &CallerContext,
        id: &str,
        patch: UpdatePatch,
        expected_version: Option<i64>,
    ) -> StoreResult<Option<i64>> {
        // Wave-2 B8 — inner CAS attempt of If-Match update (ERRORS-09).
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin update tx", e))?;
        let outcome = self
            .update_with_expected_version_in_tx(&mut tx, ctx, id, patch, expected_version)
            .await?;
        match outcome {
            Some((ver, anchor)) => {
                pg_commit_and_emit(tx, anchor)
                    .await
                    .map_err(|e| to_store_err("commit update tx", e))?;
                Ok(Some(ver))
            }
            None => {
                tx.rollback()
                    .await
                    .map_err(|e| to_store_err("rollback update tx", e))?;
                Ok(None)
            }
        }
    }

    /// #10830 (`DATA-P1-4`) — transaction-bound twin of
    /// [`Self::update_with_expected_version_once`]. Allows callers such as
    /// `undo_in_place_edit_inner` to fuse the in-place update and its
    /// `signed_events` audit append into ONE atomic PostgreSQL transaction.
    /// Returns `Ok(Some((after_version, pending_anchor)))` when updated (caller
    /// commits `tx` via `pg_commit_and_emit`), or `Ok(None)` when the
    /// version-guarded UPDATE matched 0 rows (caller rolls back `tx`).
    #[allow(clippy::too_many_lines)]
    pub(super) async fn update_with_expected_version_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        ctx: &CallerContext,
        id: &str,
        patch: UpdatePatch,
        expected_version: Option<i64>,
    ) -> StoreResult<
        Option<(
            i64,
            ai_memory_security::governance::audit::PendingAuditAnchor,
        )>,
    > {
        self.gate_record_stop_on(&mut *tx).await?;
        // #3152 — captured before the binds below move `patch` (Copy).
        let lifecycle_target = patch.lifecycle_state;
        // #1628 — caller-owns write gate, mirroring the trait `update`
        // (#1412); admin paths skip via `ctx.bypass_visibility`. #3953 — on
        // the write tx, BEFORE the version pre-read: its `FOR UPDATE` holds
        // the row to commit, so no re-own can land between gate and UPDATE.
        Self::assert_caller_owns_for_mutation_on(
            &mut **tx,
            ctx,
            id,
            "update",
            REASON_UNSTAMPED_TENANT_WRITE,
            false,
        )
        .await?;
        let current_row = sqlx::query(
            // #4034 — FOR UPDATE: the merge below is composed from this read,
            // so the row is held until commit (the owner gate may be bypassed).
            "SELECT version, namespace, tier, title, memory_kind, metadata, content, \
                    priority, confidence, tags, expires_at, source_uri, valid_from, \
                    valid_until, lifecycle_state, authority_origin, falsifiers \
             FROM memories WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| to_store_err("read memories row for update gate", e))?;
        let Some(row) = current_row else {
            return Err(StoreError::NotFound { id: id.to_string() });
        };
        let current: i64 = row
            .try_get("version")
            .map_err(|e| to_store_err("read version", e))?;
        let cur_ns: String = row
            .try_get("namespace")
            .map_err(|e| to_store_err(READ_NAMESPACE, e))?;
        let cur_tier: String = row
            .try_get("tier")
            .map_err(|e| to_store_err("read tier", e))?;
        let cur_title: String = row
            .try_get("title")
            .map_err(|e| to_store_err(READ_TITLE, e))?;
        let cur_kind: String = row
            .try_get(ai_memory_core::models::field_names::MEMORY_KIND)
            .map_err(|e| to_store_err("read memory_kind", e))?;
        let cur_meta: serde_json::Value = row
            .try_get("metadata")
            .map_err(|e| to_store_err(READ_METADATA, e))?;
        let cur_content: String = row
            .try_get("content")
            .map_err(|e| to_store_err(READ_CONTENT, e))?;
        let cur_priority: i32 = row
            .try_get("priority")
            .map_err(|e| to_store_err(READ_PRIORITY, e))?;
        let cur_confidence: f64 = row
            .try_get(ai_memory_core::models::field_names::CONFIDENCE)
            .map_err(|e| to_store_err(READ_CONFIDENCE, e))?;
        let cur_tags_json: serde_json::Value = row
            .try_get("tags")
            .map_err(|e| to_store_err("read tags", e))?;
        let cur_tags: Vec<String> = serde_json::from_value(cur_tags_json).unwrap_or_default();
        let cur_expires_at: Option<String> = row
            .try_get::<Option<chrono::DateTime<chrono::Utc>>, _>(
                ai_memory_core::models::field_names::EXPIRES_AT,
            )
            .ok()
            .flatten()
            .map(ai_memory_core::validate::render_canonical_utc);
        let cur_source_uri: Option<String> = row
            .try_get(ai_memory_core::models::field_names::SOURCE_URI)
            .ok()
            .flatten();
        let cur_valid_from: Option<String> = row
            .try_get(ai_memory_core::models::field_names::VALID_FROM)
            .ok()
            .flatten();
        let cur_valid_until: Option<String> = row
            .try_get(ai_memory_core::models::field_names::VALID_UNTIL)
            .ok()
            .flatten();
        let cur_lifecycle: String = row
            .try_get(ai_memory_core::models::field_names::LIFECYCLE_STATE)
            .unwrap_or_else(|_| {
                ai_memory_core::models::LifecycleState::Open
                    .as_str()
                    .to_string()
            });
        let cur_authority_origin = row
            .try_get::<String, _>(ai_memory_core::models::field_names::AUTHORITY_ORIGIN)
            .ok()
            .and_then(|s| ai_memory_core::models::AuthorityOrigin::parse_str(&s))
            .unwrap_or_default();
        let is_operator = patch.authority_origin_operator_verified.unwrap_or_else(|| {
            ctx.bypass_visibility || ai_memory_security::identity::is_admin_agent(&ctx.agent_id)
        });
        let eff_authority_origin = if let Some(req_origin) = patch.authority_origin {
            ai_memory_core::models::validate_authority_origin_update(
                cur_authority_origin,
                req_origin,
                is_operator,
            )
            .map_err(|reason| StoreError::PermissionDenied {
                action: ai_memory_core::models::ACTION_UPDATE_AUTHORITY_ORIGIN.to_string(),
                target: id.to_string(),
                reason,
            })?
        } else {
            cur_authority_origin
        };
        let cur_falsifiers: Vec<ai_memory_core::models::Falsifier> = row
            .try_get::<String, _>(ai_memory_core::models::field_names::FALSIFIERS)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let patch_falsifiers_json = patch
            .falsifiers
            .as_ref()
            .map(|list| {
                serde_json::to_string(list).map_err(|e| StoreError::IntegrityFailed {
                    detail: serialize_err(field_names::FALSIFIERS, e),
                })
            })
            .transpose()?;
        // #1823 G6 — capture the COW SUPERSEDE leaf's identity fields now,
        // before the governance builder below consumes `cur_meta` / `cur_ns`.
        let leaf_agent_id = cur_meta
            .get("agent_id")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        // v1.0.0 #2383 (N1) — the at-rest seal key must be the agent id the row
        // RETAINS. The metadata SET clause below overlays the STORED row's
        // provenance keys on top of a whole-object patch (existing-wins), so a
        // patch that carries a different `agent_id` — or omits it entirely —
        // must NOT change which per-agent key the ciphertext is sealed to.
        // Captured here before the governance builder consumes `cur_meta`.
        let retained_seal_agent_id = metadata_agent_id_slot(&cur_meta).map(str::to_string);
        let leaf_ns = cur_ns.clone();

        // Pre-check (cheap fast-path); the atomic re-check below is
        // the load-bearing guard.
        if let Some(expected) = expected_version
            && expected != current
        {
            return Err(StoreError::IntegrityFailed {
                detail: format!(
                    "VersionConflict: memory {id} expected_version={expected} but stored version={current}"
                ),
            });
        }

        let mut patch = patch;
        // #2060 — TRACT covenant clause 2: authorship-immutability gate,
        // postgres twin of the sqlite `update_with_expected_version` check.
        // `leaf_agent_id` reflects the row's PRE-update authorship;
        // `patch.metadata` is the caller's raw, unmerged patch. Runs FIRST
        // (matching sqlite and `update_ops`) before screening, corroboration,
        // attestation reconciliation, and governance.
        consult_authorship_immutable_gate_pg(
            leaf_agent_id.as_deref(),
            patch.metadata.as_ref(),
            &leaf_ns,
        )?;

        let existing_tier = Tier::from_str(&cur_tier).unwrap_or(Tier::Long);
        let effective_tier = match (patch.tier.as_ref(), existing_tier) {
            (Some(_), Tier::Long) => Tier::Long,
            (Some(Tier::Short), Tier::Mid) => Tier::Mid,
            (Some(req), _) => req.clone(),
            (None, existing) => existing,
        };

        // STD2-P1-6 (#10830) — run origin-blind storage redaction on the
        // post-merge candidate BEFORE computing `content_changed`,
        // `STD2-NHI-P0-1` corroboration hashes, or `#3420` signed-attestation
        // reconciliation so redacted writes never keep a stale signature or
        // hash unredacted bytes into `corroboration`.
        let pre_screen_candidate = Memory {
            namespace: patch.namespace.clone().unwrap_or_else(|| cur_ns.clone()),
            tier: effective_tier.clone(),
            title: patch.title.clone().unwrap_or_else(|| cur_title.clone()),
            content: patch.content.clone().unwrap_or_else(|| cur_content.clone()),
            tags: patch.tags.clone().unwrap_or_else(|| cur_tags.clone()),
            source_uri: patch.source_uri.clone().or_else(|| cur_source_uri.clone()),
            memory_kind: ai_memory_core::models::MemoryKind::from_str(&cur_kind)
                .unwrap_or_default(),
            metadata: patch.metadata.clone().unwrap_or_else(|| cur_meta.clone()),
            ..Memory::default()
        };
        if let Some(redacted) = screen_storage_memory(&pre_screen_candidate)? {
            if patch.title.is_some() || redacted.title != cur_title {
                patch.title = Some(redacted.title);
            }
            if patch.content.is_some() || redacted.content != cur_content {
                patch.content = Some(redacted.content);
            }
            if patch.tags.is_some() || redacted.tags != cur_tags {
                patch.tags = Some(redacted.tags);
            }
            if patch.metadata.is_some() || redacted.metadata != cur_meta {
                patch.metadata = Some(redacted.metadata);
            }
            if patch.source_uri.is_some() || redacted.source_uri != cur_source_uri {
                patch.source_uri = redacted.source_uri;
            }
        }

        // #1725 — compute the content-change flag over the post-redaction
        // patch BEFORE the governance `governed` builder moves `cur_title`.
        let content_changed = patch
            .title
            .as_deref()
            .is_some_and(|t| t != cur_title.as_str())
            || patch
                .content
                .as_deref()
                .is_some_and(|c| c != cur_content.as_str());
        let cur_vu_canon =
            ai_memory_core::validate::canonical_valid_time_opt(cur_valid_until.as_deref());
        let patch_vu_canon =
            ai_memory_core::validate::canonical_valid_time_opt(patch.valid_until.as_deref());
        let valid_until_changed = patch_vu_canon.is_some() && patch_vu_canon != cur_vu_canon;
        // #10830 (`STD2-NHI-P0-1`) — bait-and-switch & metadata-TOCTOU
        // defense-in-depth inside the PG `FOR UPDATE` transaction:
        // * Any mutation to `title`, `content`, or canonicalized `valid_until`
        //   resets `metadata.corroboration` to `Asserted` bound to the new
        //   post-redaction content SHA-256 and version.
        // * On a non-substantive metadata update, unconditionally preserve
        //   `cur_meta.corroboration` while holding the row lock so concurrent
        //   corroborations cannot be clobbered by a stale pre-read.
        // * Unconditionally downgrade caller-supplied `model_family_attest`.
        if (content_changed || valid_until_changed)
            && (cur_meta
                .get(ai_memory_core::models::config_section_types::CORROBORATION_METADATA_KEY)
                .is_some()
                || patch
                    .metadata
                    .as_ref()
                    .and_then(|m| {
                        m.get(
                            ai_memory_core::models::config_section_types::CORROBORATION_METADATA_KEY,
                        )
                    })
                    .is_some())
        {
            let eff_title = patch.title.as_deref().unwrap_or(cur_title.as_str());
            let eff_content = patch.content.as_deref().unwrap_or(cur_content.as_str());
            let eff_valid_until = patch_vu_canon.as_deref().or(cur_vu_canon.as_deref());
            let new_sha = ai_memory_sal::sal_signals::corroboration_content_sha256(
                eff_title,
                eff_content,
                cur_valid_from.as_deref(),
                eff_valid_until,
            );
            let mut target_meta = patch.metadata.clone().unwrap_or_else(|| cur_meta.clone());
            ai_memory_sal::sal_signals::reset_corroboration_metadata_for_mutation(
                &cur_meta,
                &mut target_meta,
                ai_memory_sal::sal_signals::active_corroboration_config(),
                new_sha,
                Some(current.saturating_add(1)),
            );
            patch.metadata = Some(target_meta);
        } else if !content_changed
            && !valid_until_changed
            && let Some(target_meta) = patch.metadata.as_mut()
        {
            ai_memory_sal::sal_signals::preserve_corroboration_metadata(&cur_meta, target_meta);
        }
        if let Some(target_meta) = patch.metadata.as_mut() {
            ai_memory_security::identity::downgrade_loader_attest_on_caller_mutation(target_meta);
            ai_memory_core::models::crdt_merge::preserve_or_strip_local_restored_at(
                &cur_meta,
                target_meta,
            );
        }

        // #3420 / S3-P0-3 (#10830) — decide the attestation this row is ENTITLED
        // to across ALL covered security-critical attributes (post-redaction
        // and post-corroboration) BEFORE the governance builder consumes
        // `cur_meta` / `cur_ns` / `cur_title`.
        let attest_post_merge = patch.metadata.clone().unwrap_or_else(|| cur_meta.clone());
        let after_tags = patch.tags.as_deref().unwrap_or(cur_tags.as_slice());
        let after_priority = patch.priority.unwrap_or(cur_priority);
        let after_confidence = patch.confidence.unwrap_or(cur_confidence);
        let after_expires_at: Option<String> = if matches!(effective_tier, Tier::Long) {
            None
        } else {
            match patch.expires_at.as_deref() {
                Some("" | "null") => None,
                Some(v) => ai_memory_core::validate::canonical_valid_time_opt(Some(v)),
                None => cur_expires_at.clone(),
            }
        };
        let after_source_uri = patch.source_uri.as_deref().or(cur_source_uri.as_deref());
        let after_valid_until_canon =
            ai_memory_core::validate::canonical_valid_time_opt(patch.valid_until.as_deref());
        let after_valid_until = after_valid_until_canon
            .as_deref()
            .or(cur_valid_until.as_deref());
        let after_lifecycle: &str = match lifecycle_target {
            Some(ref s) => s.as_str(),
            None => cur_lifecycle.as_str(),
        };
        let attest_entitled = ai_memory_security::identity::attest::entitled_update_attestation(
            &cur_meta,
            ai_memory_security::identity::attest::SignedEnvelopeFields {
                agent_id: leaf_agent_id.as_deref().unwrap_or(""),
                namespace: &cur_ns,
                title: &cur_title,
                kind: &cur_kind,
                created_at: PG_CREATED_AT_NOT_PATCHABLE,
                content: &cur_content,
                scope: cur_meta.get("scope").and_then(serde_json::Value::as_str),
                tier: cur_tier.as_str(),
                priority: cur_priority,
                confidence_bits: ai_memory_security::identity::sign::canonical_confidence_bits(
                    cur_confidence,
                ),
                tags: &cur_tags,
                user_metadata_sha256:
                    ai_memory_security::identity::sign::canonical_user_metadata_sha256(&cur_meta),
                expires_at: cur_expires_at.as_deref().map(std::borrow::Cow::Borrowed),
                source_uri: cur_source_uri.as_deref(),
                valid_from: cur_valid_from.as_deref().map(std::borrow::Cow::Borrowed),
                valid_until: cur_valid_until.as_deref().map(std::borrow::Cow::Borrowed),
                lifecycle_state: cur_lifecycle.as_str(),
                authority_origin: cur_authority_origin.as_str(),
                falsifiers_sha256:
                    ai_memory_security::identity::attest::SignedEnvelopeFields::falsifiers_sha256_for(
                        &cur_falsifiers,
                    ),
            },
            ai_memory_security::identity::attest::SignedEnvelopeFields {
                agent_id: leaf_agent_id.as_deref().unwrap_or(""),
                namespace: patch.namespace.as_deref().unwrap_or(cur_ns.as_str()),
                title: patch.title.as_deref().unwrap_or(cur_title.as_str()),
                kind: &cur_kind,
                created_at: PG_CREATED_AT_NOT_PATCHABLE,
                content: patch.content.as_deref().unwrap_or(cur_content.as_str()),
                scope: attest_post_merge
                    .get("scope")
                    .and_then(serde_json::Value::as_str),
                tier: effective_tier.as_str(),
                priority: after_priority,
                confidence_bits: ai_memory_security::identity::sign::canonical_confidence_bits(
                    after_confidence,
                ),
                tags: after_tags,
                user_metadata_sha256:
                    ai_memory_security::identity::sign::canonical_user_metadata_sha256(
                        &attest_post_merge,
                    ),
                expires_at: after_expires_at.as_deref().map(std::borrow::Cow::Borrowed),
                source_uri: after_source_uri,
                valid_from: cur_valid_from.as_deref().map(std::borrow::Cow::Borrowed),
                valid_until: after_valid_until.map(std::borrow::Cow::Borrowed),
                lifecycle_state: after_lifecycle,
                authority_origin: eff_authority_origin.as_str(),
                falsifiers_sha256:
                    ai_memory_security::identity::attest::SignedEnvelopeFields::falsifiers_sha256_for(
                        patch.falsifiers.as_deref().unwrap_or(&cur_falsifiers),
                    ),
            },
        );
        let attest_reconciled = ai_memory_security::identity::attest::apply_entitled_attestation(
            &attest_post_merge,
            &attest_entitled,
        );
        let attest_needs_reconcile = attest_reconciled.is_some();
        let attest_downgrade = attest_entitled.is_downgrade_from(&cur_meta);

        let governed = Memory {
            namespace: patch.namespace.clone().unwrap_or(cur_ns),
            tier: effective_tier,
            title: patch.title.clone().unwrap_or_else(|| cur_title.clone()),
            content: patch.content.clone().unwrap_or_else(|| cur_content.clone()),
            tags: patch.tags.clone().unwrap_or_else(|| cur_tags.clone()),
            source_uri: patch.source_uri.clone().or_else(|| cur_source_uri.clone()),
            memory_kind: ai_memory_core::models::MemoryKind::from_str(&cur_kind)
                .unwrap_or_default(),
            metadata: attest_reconciled.unwrap_or(attest_post_merge),
            ..Memory::default()
        };
        consult_governance_pre_write_pg(&governed)?;

        // #228 Commit B — at-rest content encryption (postgres in-place
        // update parity). Seal the effective NEW content (the patch's
        // content when supplied, else the stored content) to the per-agent
        // key when enabled; the UPDATE then writes the placeholder into
        // `content` and the ciphertext into `encrypted_envelope`. When
        // disabled (default), seal is None: the COALESCE keeps the patch's
        // plaintext (or the stored value) AND the envelope is set to NULL,
        // clearing any stale ciphertext — byte-identical to the pre-wiring
        // path where the column was always NULL. agent_id resolves from the
        // patch metadata when supplied, else the stored row's metadata
        // (`governed.metadata` is exactly that merge). Both `content` and
        // `encrypted_envelope` are SET together so they never desync.
        let upd_effective_content: &str = patch.content.as_deref().unwrap_or(cur_content.as_str());
        // #2383 (N1) — retained identity (stored row wins), falling back to the
        // patch only when the stored row carries no `agent_id` key at all.
        let upd_agent_id = retained_seal_agent_id
            .as_deref()
            .unwrap_or_else(|| metadata_agent_id_slot(&governed.metadata).unwrap_or_default());
        let upd_sealed =
            seal_content_guarded_bound(tx, upd_effective_content, upd_agent_id, id).await?;
        // When sealing, write the placeholder verbatim into `content`
        // (Some); when not sealing, bind None so the SQL COALESCE keeps the
        // patch-or-stored plaintext exactly as before.
        let upd_content_bind: Option<String> = upd_sealed
            .as_ref()
            .map(|(_, ph)| ph.clone())
            .or_else(|| patch.content.clone());
        let upd_encrypted_envelope: Option<Vec<u8>> =
            upd_sealed.as_ref().map(|(env, _)| env.clone());

        let pg_ra_rt = self.row_attest_runtime();
        let (ra_old_mem, ra_old_arch) = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(tx).await?;
            let old_mem = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[id],
            )
            .await?;
            let old_arch = if content_changed {
                row_attest_pg::read_pg_row_by_text_pk_in_tx(
                    tx,
                    ai_memory_sal::row_attest::TABLE_ARCHIVED_MEMORIES,
                    &[id],
                )
                .await?
            } else {
                None
            };
            (old_mem, old_arch)
        } else {
            (None, None)
        };

        // #1725 — snapshot the prior content BEFORE the in-place UPDATE
        // overwrites it, under archive_reason='in_place_edit', SAME
        // memory_id (no fork). DELETE+INSERT mirrors sqlite's
        // `INSERT OR REPLACE`, keeping the MOST-RECENT pre-edit snapshot
        // (the "immediately-prior content"). The per-id archive slot holds
        // ONE pre-image regardless of reason: a `federation_merge` snapshot
        // of this id (written by src/store/postgres/merge_inbound_4023.rs:219, the
        // #1773/#3961 same-id lane, and by the title-slot lane at
        // postgres.rs ~25062, #4206) can occupy it, so this DELETE may
        // remove that record too. The newest pre-image is the one kept;
        // per-reason retention is tracked under #6048. Runs inside the tx;
        // a 0-row UPDATE below rolls it back.
        if content_changed {
            sqlx::query(SQL_DELETE_ARCHIVED_MEMORY_BY_ID)
                .bind(id)
                .execute(&mut **tx)
                .await
                .map_err(|e| to_store_err("clear prior archive record for this id", e))?;
            sqlx::query(SQL_ARCHIVE_SNAPSHOT_LIVE_ROW)
                .bind(id)
                .bind(ai_memory_core::models::field_names::ARCHIVE_REASON_IN_PLACE_EDIT)
                .execute(&mut **tx)
                .await
                .map_err(|e| to_store_err("archive prior content in_place_edit", e))?;
        }

        // #4218 — checked: a counter at the i64 edge fails the update cleanly
        // (the tx rolls back on drop) instead of panicking in debug / wrapping
        // to a negative version in release.
        let new_version = current
            .checked_add(1)
            .ok_or_else(|| StoreError::IntegrityFailed {
                detail: format!("version counter exhausted for memory {id} (#4218)"),
            })?;
        let (clear_expires_at, patch_expires_at) =
            pg_patch_expires_at(patch.expires_at.as_deref())?;
        // v0.7.0 Provenance Gap 2 (#906) — source_uri ($10) follows
        // COALESCE semantics so a patch that omits source_uri leaves
        // the stored value alone. The expected_version gate is shifted
        // to $11.
        let rows_affected = sqlx::query(
            "UPDATE memories SET
                title = COALESCE($2, title),
                content = COALESCE($3, content),
                -- #228 Commit B / #2292 — at-rest envelope, moved in LOCKSTEP
                -- with `content` via the SAME `$3 IS NULL` predicate. A
                -- content-bearing patch ($3 = sealed placeholder when on /
                -- plaintext when off) sets $13 (sealed ciphertext when on, NULL
                -- when off — clearing a stale envelope so the two never
                -- desync). #2292 FIX: a metadata-only patch ($3 IS NULL) now
                -- leaves the existing envelope UNTOUCHED. Pre-#2292 this was an
                -- UNCONDITIONAL = $13: on a metadata-only update under an
                -- enabled gate, upd_effective_content was the raw empty-string
                -- placeholder, seal_content of an empty string returned None,
                -- $13 bound NULL, and the sealed envelope was DESTROYED so
                -- get() returned an empty string for a still-encrypted row
                -- (silent data loss). The trait update funnel uses the
                -- IDENTICAL guard so the two paths match.
                encrypted_envelope = CASE WHEN $3 IS NULL THEN encrypted_envelope ELSE $13 END,
                tier = CASE
                    WHEN $4::TEXT IS NULL THEN tier
                    WHEN tier_rank($4::TEXT) >= tier_rank(tier) THEN $4::TEXT
                    ELSE tier
                END,
                namespace = COALESCE($5, namespace),
                tags = COALESCE($6, tags),
                priority = COALESCE($7, priority),
                confidence = COALESCE($8, confidence),
                metadata = CASE
                    WHEN $9::JSONB IS NULL THEN metadata
                    -- #1784 — overlay the existing row's immutable provenance
                    -- keys (agent_id + consolidation derived_from /
                    -- consolidated_from_agents) on top of the patch so a
                    -- whole-object metadata update can't silently drop them.
                    ELSE ($9::JSONB || (
                        SELECT COALESCE(jsonb_object_agg(prov.k, prov.v), '{}'::jsonb)
                        FROM jsonb_each(metadata) AS prov(k, v)
                        -- #2941 — reserved set, lockstep-gated on crate::RESERVED_UPSERT_METADATA_KEYS.
                        WHERE prov.k IN ('agent_id', 'derived_from', 'consolidated_from_agents', 'content_principal', 'agent_pubkey', 'pubkey_bound_at')
                    ))
                END,
                source_uri = COALESCE($10, source_uri),
                -- v1.0.0 #1834 — opt-in claim-bitemporal valid_until patch
                -- ($14). valid_from is IMMUTABLE (absent from this SET), so the
                -- genesis assertion instant is always preserved. TEXT RFC3339.
                valid_until = COALESCE($14, valid_until),
                authority_origin = $17,
                falsifiers = COALESCE($18, falsifiers),
                -- #1628/#1626/#3230 — If-Match PUTs route through this
                -- method on postgres, so it must mirror the trait `update`'s
                -- expires_at semantics including the #1626 tier→long
                -- coupling keyed on the EFFECTIVE tier (sqlite
                -- `update_with_expected_version` + upsert
                -- `EXCLUDED.tier = 'long' OR memories.tier = 'long'`).
                -- Stored-long is sticky (`tier_rank` CASE above never
                -- downgrades), so a PATCH that supplies expires_at without
                -- changing tier must still NULL expiry — otherwise GC
                -- reaps a documented-permanent row (#3230 CRITICAL).
                expires_at = CASE
                    WHEN $4::TEXT = 'long' OR tier = 'long' OR $16::BOOLEAN THEN NULL
                    ELSE COALESCE($12, expires_at)
                END,
                updated_at = NOW(),
                version = version + 1,
                -- #8907 / #8948 — the document changed ($15): the OLD
                -- document's vector goes (sqlite twin in
                -- `update_with_expected_version`); the caller re-embeds or
                -- reports the write degraded.
                embedding = CASE WHEN $15::BOOLEAN THEN NULL ELSE embedding END,
                embedding_space = CASE WHEN $15::BOOLEAN THEN NULL ELSE embedding_space END
             WHERE id = $1
               AND ($11::BIGINT IS NULL OR version = $11::BIGINT)",
        )
        .bind(id)
        .bind(patch.title)
        .bind(upd_content_bind)
        .bind(patch.tier.as_ref().map(Tier::as_str))
        .bind(patch.namespace)
        .bind(
            patch
                .tags
                .map(serde_json::to_value)
                .transpose()
                .map_err(|e| StoreError::IntegrityFailed {
                    detail: format!("serialize tags patch: {e}"),
                })?,
        )
        .bind(patch.priority)
        .bind(patch.confidence)
        .bind(patch.metadata)
        .bind(patch.source_uri)
        // #1641 — $11 ALWAYS carries a version guard: the caller's
        // expected_version when supplied, else the pre-read `current`.
        // The governance gate above evaluated the pre-read row; an
        // unguarded UPDATE could land on a row that mutated in the
        // SELECT→UPDATE window (gate evaluated stale state). With
        // #1632 every mutation bumps `version`, so version-CAS is a
        // complete change detector for governance-relevant fields.
        .bind(expected_version.unwrap_or(current))
        // #1628 / #10415 — expires_at ($12) + explicit clear flag ($16).
        .bind(patch_expires_at)
        // #228 Commit B — encrypted_envelope ($13): sealed ciphertext when
        // encryption is on, NULL when off (paired with the $3 content).
        .bind(upd_encrypted_envelope)
        // v1.0.0 #1834 — valid_until COALESCE slot ($14); TEXT RFC3339,
        // canonicalized to the fixed UTC rendering (pre-ship 3x7).
        .bind(ai_memory_core::validate::canonical_valid_time_opt(
            patch.valid_until.as_deref(),
        ))
        .bind(content_changed)
        .bind(clear_expires_at)
        .bind(eff_authority_origin.as_str())
        .bind(patch_falsifiers_json)
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err("update_with_expected_version", e))?
        .rows_affected();

        if rows_affected == 0 {
            return Ok(None);
        }
        // #3420 — land the substrate-ENTITLED attestation in the SAME
        // transaction as the update it belongs to. Skipped entirely when the
        // blob the SET clause just wrote already carries exactly that pair
        // (the overwhelmingly common path); a failure propagates so the tx
        // rolls back rather than committing a row whose asserted attestation
        // outlives the envelope it was minted over.
        if attest_needs_reconcile {
            tracing::warn!(
                memory_id = %id,
                downgrade = attest_downgrade,
                "update reconciled the row's attestation: the persisted \
                 attest_level/write_signature are the substrate-entitled pair for the \
                 post-update signed envelope, not the caller-supplied or stale ones (#3420)"
            );
            pg_apply_entitled_attestation_in_tx(tx, id, &attest_entitled).await?;
        }
        // APPEND-ONLY-SANCTIONED (#1823 G6) — COW SUPERSEDE: the in-place
        // content UPDATE (same id) is the path-a supersede; prior content
        // lives in the in_place_edit archive snapshot above, never in the
        // leaf. Append ONE identity-only SUPERSEDE leaf in this tx.
        pg_emit_revision_leaf_if_enabled(
            tx,
            id,
            ai_memory_security::revisions::RecordKind::Supersede,
            Some(current),
            &leaf_ns,
            leaf_agent_id.as_deref(),
            &chrono::Utc::now().to_rfc3339(),
        )
        .await
        .map_err(|e| to_store_err(CTX_APPEND_SUPERSEDE_LEAF, e))?;
        // #1726 / #3152 — the lifecycle transition joins THIS transaction:
        // an illegal edge rolls the patch back with it, and the returned
        // version counts the transition's bump too.
        #[cfg(any(test, feature = "test-support"))]
        crate::durability::test_in_tx_fault::patched_before_lifecycle(id);
        let transitioned =
            lifecycle_tx_3152::apply_lifecycle_patch_in_tx(tx, id, lifecycle_target).await?;
        if let Some(ref rt) = pg_ra_rt {
            if content_changed
                && let Some(new_arch) = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                    tx,
                    ai_memory_sal::row_attest::TABLE_ARCHIVED_MEMORIES,
                    &[id],
                )
                .await?
            {
                Self::attest_pg_row_upsert_in_tx(
                    rt,
                    tx,
                    ai_memory_sal::row_attest::TABLE_ARCHIVED_MEMORIES,
                    ra_old_arch.as_deref(),
                    &new_arch,
                )
                .await?;
            }
            if let Some(new_mem) = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[id],
            )
            .await?
            {
                Self::attest_pg_row_upsert_in_tx(
                    rt,
                    tx,
                    ai_memory_sal::row_attest::TABLE_MEMORIES,
                    ra_old_mem.as_deref(),
                    &new_mem,
                )
                .await?;
            }
        }
        // #10830 (`S3-P1-2`) — atomic in-tx `memory.updated` audit row.
        let audit_actor = retained_seal_agent_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(ctx.effective_principal());
        let audit_title = governed.title.as_str();
        let anchor = lease_audit_7098::append_op_audit_in_tx(
            tx,
            ai_memory_security::signed_events::event_types::MEMORY_UPDATED,
            audit_actor,
            &[id, &governed.namespace, audit_title],
        )
        .await
        .map_err(|e| to_store_err("update_with_expected_version audit", e))?;
        Ok(Some((new_version + i64::from(transitioned), anchor)))
    }
}
