// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    pub(super) async fn update_inner(
        &self,
        ctx: &CallerContext,
        id: &str,
        patch: UpdatePatch,
    ) -> StoreResult<()> {
        self.gate_record_stop().await?;
        // v0.7.0 #1412 (CRITICAL, 2026-05-30) — SAL-side caller-owns
        // gate. Pre-fix `PostgresStore::update` discarded `_ctx` and
        // let any authenticated HTTP/MCP caller rewrite any tenant's
        // memory row by id; the sqlite HTTP handler enforced the gate
        // via `require_caller_owns_memory(existing, &caller, false)`
        // but the postgres handler routed through `app.store.update`
        // which bypassed the check entirely. The mirror gate lives on
        // the SAL layer so EVERY caller (HTTP / MCP / CLI / federation
        // / future surfaces) is owner-checked uniformly.
        //
        // Admin paths (`bypass_visibility = true`) skip the gate, same
        // as the SAL-level scope=private read filter — operator-mode
        // surfaces (migrate, federation catchup, GC sweeps) round-trip
        // every row regardless of ownership. Tenant-facing handlers
        // MUST NOT pass a bypass context.
        // #1628 refactor — shared caller-owns gate (byte-equal wire
        // errors; see assert_caller_owns_for_mutation_on). #3953 — it runs
        // on the write tx opened below, not here on the pool.

        // #1726 — capture the optional lifecycle target before the binds
        // below move the rest of `patch` (LifecycleState is Copy); applied
        // through the self-validating helper after the COALESCE UPDATE lands.
        let lifecycle_target = patch.lifecycle_state;

        // #1799 — snapshot the prior content under
        // archive_reason='in_place_edit' BEFORE this one-shot COALESCE
        // UPDATE overwrites it, mirroring the OPTIMISTIC path
        // (`update_with_expected_version_once`, snapshot block ~L3704) and
        // the sqlite trait `update` (`db::update_with_expected_version`).
        // Pre-#1799 this non-If-Match trait path did a blind one-shot
        // UPDATE on `&self.pool` with NO snapshot, so a content edit
        // routed here (PUT without If-Match / CLI / federation catchup)
        // was lossy + un-undoable on postgres — a partial-#1725 backend
        // asymmetry surfaced by the #1798 R-02 adversarial review. The
        // snapshot + UPDATE now run atomically in one tx: any early
        // return / drop rolls back BOTH so a row is never half-archived.
        //
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("update begin tx", e))?;
        // #3953 — the gate of record: `FOR UPDATE` on THIS tx holds the row
        // until commit. The UPDATE below is `WHERE id = $1` with no owner
        // predicate, so a pool-side gate let a concurrent re-own land in
        // between and the caller's write hit a row it no longer owned.
        Self::assert_caller_owns_for_mutation_on(
            &mut *tx,
            ctx,
            id,
            "update",
            REASON_UNSTAMPED_TENANT_WRITE,
            false,
        )
        .await?;

        // Read the current title+content for the content-change check. A
        // missing row → NotFound (the tx drops / rolls back). This also
        // pre-empts the post-UPDATE `rows_affected == 0` NotFound below
        // (kept as a safety net for a concurrent delete between this read
        // and the UPDATE inside the same tx).
        // #2141 — `tier` + `memory_kind` are additionally fetched so the
        // governance pre-write gate below can evaluate the POST-MERGE row
        // (the hook payload is namespace/tier/memory_kind/title, see
        // `install_governance_pre_write_hook` in src/daemon_runtime.rs).
        let cur_row = sqlx::query(
            // #4034 — FOR UPDATE: hold the row the merge reads until commit.
            "SELECT title, content, metadata, namespace, tier, memory_kind, \
                    priority, confidence, tags, expires_at, source_uri, valid_from, \
                    valid_until, lifecycle_state, version, authority_origin, falsifiers \
             FROM memories WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("update read current", e))?;
        let Some(row) = cur_row else {
            return Err(StoreError::NotFound { id: id.to_string() });
        };
        let cur_version: i64 = row
            .try_get("version")
            .map_err(|e| to_store_err("read version", e))?;
        let cur_title: String = row
            .try_get("title")
            .map_err(|e| to_store_err(READ_TITLE, e))?;
        let cur_content: String = row
            .try_get("content")
            .map_err(|e| to_store_err(READ_CONTENT, e))?;
        let cur_meta: serde_json::Value = row
            .try_get("metadata")
            .map_err(|e| to_store_err(READ_METADATA, e))?;
        let cur_ns: String = row
            .try_get("namespace")
            .map_err(|e| to_store_err(READ_NAMESPACE, e))?;
        let cur_tier: String = row
            .try_get("tier")
            .map_err(|e| to_store_err("read tier", e))?;
        let cur_kind: String = row
            .try_get(ai_memory_core::models::field_names::MEMORY_KIND)
            .map_err(|e| to_store_err("read memory_kind", e))?;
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

        // #2060/#2103 — TRACT covenant clause 2: authorship-immutability gate
        // on the DEFAULT (non-If-Match) postgres update path. Pre-#2103 this
        // funnel relied SOLELY on the SQL CASE overlay to keep the stored
        // agent_id — a silent, unlogged, non-refusing preserve — so a rewrite
        // attempt got `Ok(())` instead of the 403 the If-Match path
        // (`update_with_expected_version_once`) returns under enforce. The gate
        // sees the row's PRE-update authorship + the caller's raw patch
        // metadata; it runs BEFORE the UPDATE so a refused rewrite mutates
        // nothing (the tx rolls back on the early return). Ordering mirrors
        // sqlite (authorship first).
        consult_authorship_immutable_gate_pg(
            cur_meta.get("agent_id").and_then(|v| v.as_str()),
            patch.metadata.as_ref(),
            &cur_ns,
        )?;
        // v1.0.0 #2383 (N1) — retained at-rest seal identity (see the If-Match
        // twin `update_with_expected_version_once`): the SQL metadata overlay
        // keeps the STORED row's agent_id, so the seal must too. Captured
        // before the governance builder consumes `cur_meta`.
        let retained_seal_agent_id = metadata_agent_id_slot(&cur_meta).map(str::to_string);
        // #8443 - the SQL overlay re-applies only the STORED row's reserved
        // keys, so a `content_principal` the row never had would survive from
        // the caller's patch. The principal is server-derived: drop an
        // incoming-only key (twin of `storage::update_with_expected_version`).
        let mut patch = patch;
        if cur_meta
            .get(ai_memory_security::role_grounding::META_CONTENT_PRINCIPAL)
            .is_none()
            && let Some(m) = patch.metadata.as_mut()
        {
            ai_memory_security::role_grounding::strip_content_principal(m);
        }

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

        // `content_changed` is true when the post-redaction patch supplies a
        // title OR content that differs from the stored row. A metadata / tag /
        // priority-only patch leaves both untouched and archives nothing.
        //
        // At-rest-encryption nuance: when encryption is ON the stored
        // `content` is a sealed placeholder, never the plaintext, so a
        // plaintext patch always compares "changed" → a harmless
        // over-snapshot (the snapshot row carries the same sealed
        // placeholder + its `encrypted_envelope`, so undo still round-
        // trips). The default build is plaintext, so the common case is
        // an exact title/content comparison.
        let content_changed = patch.title.as_deref().is_some_and(|t| t != cur_title)
            || patch.content.as_deref().is_some_and(|c| c != cur_content);
        let cur_vu_canon =
            ai_memory_core::validate::canonical_valid_time_opt(cur_valid_until.as_deref());
        let patch_vu_canon =
            ai_memory_core::validate::canonical_valid_time_opt(patch.valid_until.as_deref());
        let valid_until_changed = patch_vu_canon.is_some() && patch_vu_canon != cur_vu_canon;
        // #10830 (`STD2-NHI-P0-1`) — parity with `update_with_expected_version_once`
        // inside the PG `FOR UPDATE` transaction: reset corroboration on any
        // substantive `(title, content, valid_until)` mutation, preserve locked
        // `cur_meta.corroboration` on metadata-only updates (closing TOCTOU),
        // and downgrade caller-supplied `model_family_attest`.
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
                Some(cur_version.saturating_add(1)),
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

        // #3420 (security-high) — decide the attestation this row is ENTITLED
        // to (post-redaction and post-corroboration) BEFORE the governance
        // builder consumes `cur_meta` / `cur_ns` / `cur_title`. Twin of the
        // If-Match funnel (`update_with_expected_version_once`) and of the
        // sqlite `storage::update_with_expected_version`.
        let attest_pre_agent_id = metadata_agent_id_slot(&cur_meta)
            .unwrap_or_default()
            .to_string();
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
        let after_lifecycle: &str = match patch.lifecycle_state {
            Some(ref s) => s.as_str(),
            None => cur_lifecycle.as_str(),
        };
        let attest_entitled = ai_memory_security::identity::attest::entitled_update_attestation(
            &cur_meta,
            ai_memory_security::identity::attest::SignedEnvelopeFields {
                agent_id: &attest_pre_agent_id,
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
                agent_id: &attest_pre_agent_id,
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

        let pg_ra_rt = self.row_attest_runtime();
        let (ra_old_mem, ra_old_arch) = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let old_mem = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                &[id],
            )
            .await?;
            let old_arch = if content_changed {
                row_attest_pg::read_pg_row_by_text_pk_in_tx(
                    &mut tx,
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

        // #1799 — DELETE+INSERT the prior content into `archived_memories`
        // under archive_reason='in_place_edit', SAME memory_id (no fork),
        // copying the exact 37-column list from the optimistic path's
        // snapshot block (~L3722). The per-id slot holds ONE
        // pre-image regardless of reason: a `federation_merge` snapshot
        // (#1773/#3961 same-id lane, #4206 title-slot lane) can occupy it,
        // so this DELETE may remove that record too. The newest pre-image
        // is the one kept; per-reason retention is tracked under #6048.
        if content_changed {
            sqlx::query(SQL_DELETE_ARCHIVED_MEMORY_BY_ID)
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("clear prior archive record for this id", e))?;
            sqlx::query(SQL_ARCHIVE_SNAPSHOT_LIVE_ROW)
                .bind(id)
                .bind(ai_memory_core::models::field_names::ARCHIVE_REASON_IN_PLACE_EDIT)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("archive prior content in_place_edit", e))?;
        }

        // One-shot COALESCE update — each patch field overrides only if
        // Some, otherwise falls through to the existing value.
        //
        // Blocker #296: tier never downgrades. When a patch proposes a
        // tier of lower rank than the current row's tier, the DB keeps
        // the higher tier via `GREATEST(tier_rank(...))`.
        //
        // Blocker #295: `metadata.agent_id` is SQL-layer-immutable. If
        // the current row has an agent_id we preserve it against any
        // patch; otherwise the patch's metadata (if provided) wins.
        //
        // v0.7.0 Provenance Gap 2 (#906): `source_uri` follows COALESCE
        // semantics — a patch that doesn't touch source_uri leaves the
        // stored value alone; a patch that supplies one rewrites the
        // row's source_uri verbatim.
        // #1024 (CRITICAL, 2026-05-21): bump `version` on every trait
        // `update`. Pre-#1024 the SET list omitted `version = version + 1`,
        // so postgres-backed daemons answering `PUT /api/v1/memories/:id`
        // without `If-Match` (which routes through this trait method)
        // left `version` permanently at 1 — concurrent optimistic-
        // concurrency detection was silently broken on postgres while
        // the surface looked identical to sqlite. SQLite bumps version
        // in `src/storage/mod.rs`.
        // #1628 (2026-06-11): PUTs WITH a parseable `If-Match` no longer
        // reach this method — the handler routes them through the
        // version-gated inherent `update_with_expected_version` helper,
        // which applies the same owner gate + SET semantics and refuses
        // stale versions with the typed VersionConflict envelope.
        // #2292 — at-rest content-seal on the DEFAULT (non-If-Match) update
        // funnel — the 9th postgres content-write funnel (found by the #2292
        // audit; NOT in the issue's list). Pre-#2292 this UPDATE bound
        // `patch.content` PLAINTEXT via `content = COALESCE($3, content)` and
        // had NO `encrypted_envelope` in the SET, so under an enabled gate a
        // content patch wrote V2 PLAINTEXT while the row's stale envelope kept
        // cipher(V1): `get()` (which decrypts on envelope-PRESENCE) returned
        // the OLD V1 — the V2 update was SILENTLY LOST, V2 leaked in the clear,
        // and a key rotation bricked the row. Seal the EFFECTIVE new content
        // (patch's when supplied, else stored) under the row's owner agent_id —
        // the SAME Rust computation as the If-Match twin
        // `update_with_expected_version_once`. `upd_agent_id` resolves from
        // `governed.metadata` (the patch-or-stored merge the SQL persists;
        // agent_id is immutable, guarded above).
        let upd_effective_content: &str = patch.content.as_deref().unwrap_or(cur_content.as_str());
        // #2383 (N1) — retained identity (stored row wins), falling back to the
        // patch only when the stored row carries no `agent_id` key at all.
        let upd_agent_id = retained_seal_agent_id
            .as_deref()
            .unwrap_or_else(|| metadata_agent_id_slot(&governed.metadata).unwrap_or_default());
        let upd_sealed =
            seal_content_guarded_bound(&mut tx, upd_effective_content, upd_agent_id, id).await?;
        // When sealing, write the placeholder into `content` (Some); when not
        // sealing, bind None so the SQL COALESCE keeps the patch-or-stored
        // plaintext. `or_else(patch.content)` preserves an off-gate content
        // patch exactly (the If-Match twin's shape).
        let upd_content_bind: Option<String> = upd_sealed
            .as_ref()
            .map(|(_, ph)| ph.clone())
            .or_else(|| patch.content.clone());
        let upd_encrypted_envelope: Option<Vec<u8>> =
            upd_sealed.as_ref().map(|(env, _)| env.clone());

        let (clear_expires_at, patch_expires_at) =
            pg_patch_expires_at(patch.expires_at.as_deref())?;
        let rows_affected = sqlx::query(
            "UPDATE memories SET
                title = COALESCE($2, title),
                content = COALESCE($3, content),
                -- #2292 — the at-rest envelope moves in LOCKSTEP with `content`
                -- via the SAME `$3 IS NULL` predicate: a content-bearing patch
                -- ($3 = sealed placeholder when on / plaintext when off) sets
                -- the envelope to $13 (sealed ciphertext when on, NULL when off
                -- — clearing any stale envelope so content + envelope never
                -- desync); a metadata-only patch ($3 IS NULL) leaves the
                -- existing envelope UNTOUCHED so a sealed row's envelope is
                -- never accidentally nulled (the None-content-preserves-envelope
                -- rule; the If-Match twin uses the SAME guard).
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
                -- #1626/#3230 — tier→long ⇒ expires_at = NULL, keyed on
                -- the EFFECTIVE tier. A patch that promotes to 'long'
                -- always wins the tier ladder above, so the row must
                -- shed its expiry or GC reaps the promoted row at the
                -- stale mid/short deadline. Stored-long is sticky, so a
                -- PATCH that supplies expires_at WITHOUT a tier change
                -- must still NULL expiry (#3230 CRITICAL: the previous
                -- `$4::TEXT = 'long'`-only CASE armed GC on a
                -- documented-permanent row). Mirrors sqlite
                -- `effective_tier` and the upsert
                -- `EXCLUDED.tier = 'long' OR memories.tier = 'long'`.
                expires_at = CASE
                    WHEN $4::TEXT = 'long' OR tier = 'long' OR $15::BOOLEAN THEN NULL
                    ELSE COALESCE($11, expires_at)
                END,
                -- v1.0.0 #1834 — opt-in claim-bitemporal valid_until patch
                -- ($12), mirroring the If-Match funnel's $14 slot and the
                -- sqlite trait update (the #1423/#1634 parity precedent:
                -- this default no-If-Match funnel must not silently drop a
                -- patch field the sibling funnels honor). valid_from is
                -- IMMUTABLE (absent from this SET). TEXT RFC3339.
                valid_until = COALESCE($12, valid_until),
                authority_origin = $16,
                falsifiers = COALESCE($17, falsifiers),
                version = version + 1,
                updated_at = NOW(),
                -- #8907 / #8948 — the document changed ($14): the OLD
                -- document's vector goes (twin of the If-Match funnel).
                embedding = CASE WHEN $14::BOOLEAN THEN NULL ELSE embedding END,
                embedding_space = CASE WHEN $14::BOOLEAN THEN NULL ELSE embedding_space END
             WHERE id = $1",
        )
        .bind(id)
        .bind(patch.title)
        // #2292 — sealed placeholder ("" under an enabled gate), plaintext when
        // off, or None (COALESCE keeps stored) on a metadata-only patch.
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
        // #1423 / #1626 / #10415 — expires_at ($11) + explicit clear flag ($15).
        .bind(patch_expires_at)
        // v1.0.0 #1834 — valid_until COALESCE slot ($12); TEXT RFC3339,
        // canonicalized to the fixed UTC rendering (pre-ship 3x7).
        .bind(ai_memory_core::validate::canonical_valid_time_opt(
            patch.valid_until.as_deref(),
        ))
        // #2292 — sealed ciphertext envelope ($13); NULL when off. The SET's
        // `$3 IS NULL` CASE leaves the existing envelope untouched on a
        // metadata-only patch, so this NULL only lands when content IS patched.
        .bind(upd_encrypted_envelope)
        .bind(content_changed)
        .bind(clear_expires_at)
        .bind(eff_authority_origin.as_str())
        .bind(patch_falsifiers_json)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("update", e))?
        .rows_affected();

        // Safety net: the pre-UPDATE SELECT already returned NotFound for a
        // missing row, but a concurrent delete between that read and this
        // UPDATE (within the same tx isolation) is still caught here. The
        // early return drops `tx`, rolling back the snapshot above.
        if rows_affected == 0 {
            return Err(StoreError::NotFound { id: id.to_string() });
        }

        // #3420 — land the substrate-ENTITLED attestation in the SAME
        // transaction as the update it belongs to (twin of the If-Match
        // funnel). A failure propagates so the tx rolls back rather than
        // committing a row whose asserted attestation outlives the envelope it
        // was minted over.
        if attest_needs_reconcile {
            tracing::warn!(
                memory_id = %id,
                downgrade = attest_downgrade,
                "update reconciled the row's attestation: the persisted \
                 attest_level/write_signature are the substrate-entitled pair for the \
                 post-update signed envelope, not the caller-supplied or stale ones (#3420)"
            );
            pg_apply_entitled_attestation_in_tx(&mut tx, id, &attest_entitled).await?;
        }

        // APPEND-ONLY-SANCTIONED (#1823 G6) — COW SUPERSEDE: the one-shot
        // COALESCE content UPDATE (same id) is the path-a supersede; prior
        // content lives in the in_place_edit snapshot above, never in the
        // leaf. Append ONE identity-only SUPERSEDE leaf in this tx. The
        // namespace/version lookup runs ONLY under the flag (flag-OFF stays
        // byte-identical).
        if ai_memory_security::config::append_only_enabled() {
            let (leaf_ns, leaf_ver): (String, i64) = sqlx::query_as(SQL_SELECT_NS_VERSION_BY_ID)
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| to_store_err("read row for supersede leaf", e))?;
            pg_emit_revision_leaf_if_enabled(
                &mut tx,
                id,
                ai_memory_security::revisions::RecordKind::Supersede,
                Some(leaf_ver - 1),
                &leaf_ns,
                None,
                &chrono::Utc::now().to_rfc3339(),
            )
            .await
            .map_err(|e| to_store_err(CTX_APPEND_SUPERSEDE_LEAF, e))?;
        }

        // #1726 / #3152 — apply the optional lifecycle transition on THIS
        // transaction (the non-If-Match HTTP PUT path routes here), so the
        // snapshot, the patch and the transition share one COMMIT: an
        // illegal edge or a crash in between leaves the row untouched.
        // `lifecycle_target` was captured before the binds moved `patch`.
        #[cfg(any(test, feature = "test-support"))]
        crate::durability::test_in_tx_fault::patched_before_lifecycle(id);
        lifecycle_tx_3152::apply_lifecycle_patch_in_tx(&mut tx, id, lifecycle_target).await?;
        if let Some(ref rt) = pg_ra_rt {
            if content_changed
                && let Some(new_arch) = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_ARCHIVED_MEMORIES,
                    &[id],
                )
                .await?
            {
                Self::attest_pg_row_upsert_in_tx(
                    rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_ARCHIVED_MEMORIES,
                    ra_old_arch.as_deref(),
                    &new_arch,
                )
                .await?;
            }
            if let Some(new_mem) = row_attest_pg::read_pg_row_by_text_pk_in_tx(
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
        }
        // #10830 (`S3-P1-2`) — atomic in-tx `memory.updated` audit row.
        let audit_actor = retained_seal_agent_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(ctx.effective_principal());
        let audit_title = governed.title.as_str();
        let anchor = lease_audit_7098::append_op_audit_in_tx(
            &mut tx,
            ai_memory_security::signed_events::event_types::MEMORY_UPDATED,
            audit_actor,
            &[id, &governed.namespace, audit_title],
        )
        .await
        .map_err(|e| to_store_err("update audit", e))?;
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("update commit tx", e))?;
        Ok(())
    }
}
