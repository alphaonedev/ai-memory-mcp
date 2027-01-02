// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn notify_inner(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
        system_metadata: Option<&serde_json::Map<String, serde_json::Value>>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<ai_memory_sal::NotifyOutcome> {
        // #4338 — refuse an invalid recipient before any quota charge, write
        // or wake; the shared validator never echoes the value.
        ai_memory_core::validate::validate_notify_target(target_agent).map_err(|e| {
            StoreError::InvalidInput {
                detail: e.to_string(),
            }
        })?;
        // #8487 — a bad idempotency key is refused before any quota charge or
        // write; the error never echoes the key.
        let key = idempotency_key
            .map(ai_memory_core::notify_dedup::validate_idempotency_key)
            .transpose()
            .map_err(|e| StoreError::InvalidInput {
                detail: e.to_string(),
            })?;
        let now = chrono::Utc::now().to_rfc3339();
        let resolved_tier = tier.cloned().unwrap_or(Tier::Short);
        let priority = priority.unwrap_or(5);
        // #3639 — unique stored title + verbatim subject (see
        // `crate::inbox_stored_title`); inserted refuse-on-conflict below.
        let row_id = uuid::Uuid::new_v4().to_string();
        let stored_title = ai_memory_core::inbox_stored_title(title, &row_id);
        let mut metadata = serde_json::json!({
            "agent_id": &ctx.agent_id,
            (field_names::TARGET_AGENT_ID): target_agent,
            "notify": true,
            (ai_memory_core::INBOX_SUBJECT_META_KEY): title,
        });
        // #2122 — caller-supplied covenant clause-1 rationale (the payload
        // is verbatim caller content, so the substrate never stamps its own
        // rationale here; see the trait docs). Sqlite adapter parity.
        if let Some(wt) = why_trace.filter(|s| !s.trim().is_empty()) {
            metadata[ai_memory_core::models::vocab::META_KEY_WHY_TRACE] = serde_json::json!(wt);
        }
        // #8443: the payload is the sender's content, not the recipient's
        // (parity with the MCP notify funnel). A note to self is owner content.
        if ctx.agent_id != target_agent {
            ai_memory_security::role_grounding::stamp_content_principal(
                &mut metadata,
                &ai_memory_security::role_grounding::ContentPrincipal::from_agent_id_or_unknown(
                    &ctx.agent_id,
                ),
            );
        }
        // #8444/#8682 - system-stamped provenance lands at memory formation,
        // never via a post-hoc patch. Applied after the #8443 sender stamp so
        // system stamps always win over any same-named key.
        if let Some(stamp) = system_metadata {
            for (k, v) in stamp {
                metadata[k.as_str()] = v.clone();
            }
        }
        // #10830 (`S3-P1-1`) + `#10881` — enforce `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`
        // / `asi-hard` on unsigned PG `notify`/`a2a` (allowing server-verified
        // `X-A2A-Attestation` writes stamped `agent_attested` in `system_metadata`)
        // and ALWAYS stamp `metadata.attest_level` on inbox / A2A rows.
        let a2a_verified_attested = system_metadata.is_some_and(|stamp| {
            stamp
                .get(ai_memory_core::models::field_names::A2A_ATTESTATION)
                .and_then(|v| v.as_str())
                == Some("attested")
                && stamp
                    .get(ai_memory_core::models::field_names::ATTEST_LEVEL)
                    .and_then(|v| v.as_str())
                    == Some(
                        ai_memory_core::models::attest_level::AttestLevel::AgentAttested.as_str(),
                    )
        });
        if a2a_verified_attested {
            // Server-verified A2A cryptographic attestation already stamped `agent_attested`.
        } else if !ctx.bypass_visibility
            && !ai_memory_security::identity::session_signer::covers(&ctx.agent_id)
        {
            ai_memory_security::identity::attest::gate_unsigned_surface_attestation(&mut metadata)
                .map_err(|e| StoreError::PermissionDenied {
                    action: "notify".to_string(),
                    target: target_agent.to_string(),
                    reason: e.to_string(),
                })?;
        } else {
            ai_memory_security::identity::attest::stamp_claimed_if_absent(&mut metadata);
        }
        let mem = Memory {
            id: row_id,
            tier: resolved_tier,
            namespace: ai_memory_core::inbox_namespace(target_agent),
            title: stored_title,
            content: payload.to_string(),
            tags: vec!["notify".to_string()],
            priority,
            confidence: 1.0,
            source: "notify".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata,
            reflection_depth: 0,
            memory_kind: ai_memory_core::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: ai_memory_core::models::LifecycleState::Open,
            cid: None,
            valid_from: None,
            valid_until: None,
            authority_origin: ai_memory_core::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        // #8487 — keyed delivery: probe first (a hit or conflict charges and
        // writes nothing), then insert the inbox row and the dedup row in ONE
        // transaction; a lost concurrent-retry race re-probes and answers a hit.
        let digest;
        let dedup = match key.as_deref() {
            Some(k) => {
                digest = ai_memory_core::notify_dedup::content_digest(
                    target_agent,
                    title,
                    payload,
                    ai_memory_core::models::normalize_priority(i64::from(priority)),
                    &mem.tier,
                );
                Some(notify_dedup::DedupRow {
                    sender: &ctx.agent_id,
                    target: target_agent,
                    key: k,
                    digest: &digest,
                })
            }
            None => None,
        };
        if let Some(d) = dedup.as_ref()
            && let notify_dedup::Resolved::Hit(id) = self.notify_dedup_preflight(d).await?
        {
            return Ok(ai_memory_sal::NotifyOutcome {
                id,
                dedup_hit: true,
            });
        }
        // #3639 — refuse-on-conflict: a delivery never merges into a row that
        // already holds the key (the minted title makes that unreachable; a
        // collision is a visible error, never a silent overwrite).
        let stored = self
            .store_with_embedding_inner(
                ctx,
                &mem,
                None,
                None,
                ai_memory_sal::sal_types::InsertConflictArm::Refuse,
                dedup.as_ref(),
            )
            .await;
        let new_id = match (stored, dedup.as_ref()) {
            (Ok(id), _) => id,
            (Err(e), Some(d)) => {
                let id = self.notify_dedup_after_failure(d, e).await?;
                return Ok(ai_memory_sal::NotifyOutcome {
                    id,
                    dedup_hit: true,
                });
            }
            (Err(e), None) => return Err(e),
        };
        // #3465 — the row is durable: wake the recipient on the
        // in-process bus. Only the WAKE half fires here; the webhook
        // half needs the `AppState`-scoped `_subscriptions/<agent>` SAL
        // scan and therefore lives at the HTTP funnel
        // (`write_events::agent_notified_webhook_postgres`), the same
        // split `create_memory_postgres` and the bulk lane already
        // have. Both halves derive the same correlation id from the row
        // id, so the two lanes name the same wake. Publishing here (not
        // only at the handler) means a direct `MemoryStore::notify`
        // caller on postgres still wakes its recipient — parity with
        // the sqlite adapter.
        ai_memory_sal::sal_hooks::emit_agent_notified_wake(
            &ai_memory_core::models::agent_notified::AgentNotified {
                recipient_agent_id: target_agent,
                sender_agent_id: &ctx.agent_id,
                inbox_row_id: &new_id,
                namespace: &mem.namespace,
                content: payload,
            },
        );
        Ok(ai_memory_sal::NotifyOutcome {
            id: new_id,
            dedup_hit: false,
        })
    }

    pub(super) async fn notify_stamped_inner(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
        system_metadata: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> StoreResult<String> {
        self.notify_inner(
            ctx,
            target_agent,
            title,
            payload,
            priority,
            tier,
            why_trace,
            system_metadata,
            None,
        )
        .await
        .map(|o| o.id)
    }

    pub(super) async fn notify_outcome_inner(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<ai_memory_sal::NotifyOutcome> {
        self.notify_inner(
            ctx,
            target_agent,
            title,
            payload,
            priority,
            tier,
            why_trace,
            None,
            idempotency_key,
        )
        .await
    }

    pub(super) async fn entity_get_by_alias_inner(
        &self,
        alias: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Option<ai_memory_core::models::EntityRecord>> {
        use ai_memory_core::models::{ENTITY_KIND, EntityRecord};
        let trimmed = alias.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        let row = if let Some(ns) = namespace {
            sqlx::query(
                "SELECT m.id, m.title, m.namespace
                 FROM entity_aliases ea
                 JOIN memories m ON m.id = ea.entity_id
                 WHERE ea.alias = $1
                   AND m.namespace = $2
                   AND COALESCE(m.metadata->>'kind', '') = $3
                 ORDER BY m.created_at DESC
                 LIMIT 1",
            )
            .bind(trimmed)
            .bind(ns)
            .bind(ENTITY_KIND)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("entity_get_by_alias ns", e))?
        } else {
            sqlx::query(
                "SELECT m.id, m.title, m.namespace
                 FROM entity_aliases ea
                 JOIN memories m ON m.id = ea.entity_id
                 WHERE ea.alias = $1
                   AND COALESCE(m.metadata->>'kind', '') = $2
                 ORDER BY m.created_at DESC
                 LIMIT 1",
            )
            .bind(trimmed)
            .bind(ENTITY_KIND)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err(SITE_ENTITY_GET_BY_ALIAS, e))?
        };

        let Some(r) = row else {
            return Ok(None);
        };
        let entity_id: String = r
            .try_get::<String, _>("id")
            .map_err(|e| to_store_err("read entity id", e))?;
        let canonical_name: String = r
            .try_get::<String, _>("title")
            .map_err(|e| to_store_err("read entity title", e))?;
        let ns_resolved: String = r
            .try_get::<String, _>("namespace")
            .map_err(|e| to_store_err("read entity namespace", e))?;

        let alias_rows =
            sqlx::query("SELECT alias FROM entity_aliases WHERE entity_id = $1 ORDER BY alias")
                .bind(&entity_id)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| to_store_err("list aliases for entity", e))?;
        let aliases: Vec<String> = alias_rows
            .iter()
            .filter_map(|r| r.try_get::<String, _>("alias").ok())
            .collect();

        Ok(Some(EntityRecord {
            entity_id,
            canonical_name,
            namespace: ns_resolved,
            aliases,
        }))
    }

    /// FX-C2-batch5 — register a knowledge-graph entity via the SAL
    /// trait. Idempotent on `(canonical_name, namespace)`. Mirrors the
    /// pre-trait handler-side path in `kg.rs::entity_register` for the
    /// postgres branch: lists prior entity row by title-eq, unions
    /// aliases, then upserts via `store_with_embedding` (preserving
    /// the SAL-canonical embedding-on-write contract). Returns the
    /// resolved [`crate::models::EntityRegistration`] so callers can
    /// drop the bespoke handler-side alias-union walk.
    pub(super) async fn entity_register_inner(
        &self,
        ctx: &CallerContext,
        canonical_name: &str,
        namespace: &str,
        aliases: &[String],
        extra_metadata: &serde_json::Value,
        agent_id: Option<&str>,
    ) -> StoreResult<ai_memory_core::models::EntityRegistration> {
        use ai_memory_core::models::{
            ConfidenceSource, ENTITY_KIND, EntityRegistration, MemoryKind, Tier,
        };

        self.gate_record_stop().await?;
        // #8497 - owner = the caller context's verified principal (the shared
        // rule the sqlite twin applies); a differing `agent_id` argument or
        // inline `metadata.agent_id` is refused and audited.
        let resolved_agent = ai_memory_security::identity::entity_owner::trait_entity_owner(
            &ctx.agent_id,
            agent_id,
            extra_metadata,
            namespace,
            canonical_name,
        )
        .map_err(|m| StoreError::PermissionDenied {
            action: ai_memory_security::identity::entity_owner::OP_ENTITY_REGISTER.to_string(),
            target: format!("{namespace}/{canonical_name}"),
            reason: m.to_string(),
        })?;

        // #2993 — refuse a credential-bearing alias BEFORE any write (postgres
        // twin of the sqlite `db::entity_register` alias screen). The entity
        // metadata is masked by the store funnel, but `metadata.aliases` and
        // the `entity_aliases` join table would otherwise carry a raw
        // credential under the certified `refuse` posture. Caller-origin
        // disposition: refuse mode rejects here; redact mode masks the stored
        // forms below; off stores verbatim.
        for alias in aliases {
            ai_memory_security::secret_screen::screen_for_caller(alias.trim()).map_err(|e| {
                StoreError::InvalidInput {
                    detail: format!("alias rejected: {e}"),
                }
            })?;
        }

        // v1.0.0 #3174 [data-loss, BLOCKING] — DIRECT indexed lookup, NOT a
        // `list` scan.
        //
        // Pre-#3174 this listed up to `limit: 10_000` rows of the namespace
        // and searched them in-process. `PostgresStore::list` clamps to
        // `LIST_MAX_LIMIT = 1000`, so in any namespace with more than 1000
        // rows the prior entity simply fell outside the window: the
        // registration was reported `created: true` and a DUPLICATE entity row
        // landed for a name that was already registered — silent corpus
        // corruption that compounds on every re-register. The `list` path also
        // applied the #910 scope=private visibility filter, so an entity owned
        // by ANOTHER agent was invisible here yet visible to the
        // `find_by_title_namespace` collision probe below, turning an
        // alias-union re-register into a hard `Conflict` on postgres only.
        //
        // The replacement is the exact postgres twin of the sqlite SSOT's
        // lookup (`db::entity_register`,
        // `SELECT id FROM memories WHERE namespace = ?1 AND title = ?2
        //  AND COALESCE(json_extract(metadata,'$.kind'),'') = ?3`): one
        // index-servable probe, unbounded by any page cap, owner-agnostic
        // exactly like the reference.
        // #8890 + #9299 — serialize same-(canonical_name, namespace) entity
        // registrations inside ONE atomic transaction with deterministic
        // ascending alias insert order and bounded 40P01/40001 retry
        // (`tx_retry::TxRetry`). Taking `pg_advisory_lock_title_namespace`
        // BEFORE probing `prior` eliminates the concurrent-create TOCTOU where
        // two racers both saw `prior = None` and the second tripped the
        // non-entity collision check, while sorting `alias_rows` prevents
        // opposite-order unique-index lock cycles on `entity_aliases`.
        let mut retry = tx_retry::TxRetry::new("entity_register tx");
        let (committed_mem, written_id, aliases_out, created) = loop {
            let attempt: StoreResult<(Memory, String, Vec<String>, bool)> = async {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| to_store_err("begin entity_register tx", e))?;
                pg_advisory_lock_title_namespace(&mut tx, canonical_name, namespace)
                    .await
                    .map_err(|e| to_store_err("entity_register lock title/namespace", e))?;

                let prior: Option<(String, serde_json::Value)> = sqlx::query_as(
                    "SELECT id, metadata FROM memories \
                     WHERE namespace = $1 AND title = $2 \
                       AND COALESCE(metadata->>'kind', '') = $3 \
                     LIMIT 1 FOR UPDATE",
                )
                .bind(namespace)
                .bind(canonical_name)
                .bind(ENTITY_KIND)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| to_store_err("entity_register prior lookup", e))?;

                // #8557 — merging aliases into an EXISTING entity is owner-gated on
                // the context principal (the sqlite twin's `entity_register_as`).
                if let Some((prior_id, prior_meta)) = prior.as_ref() {
                    pg_owner_gate(
                        ctx,
                        prior_meta,
                        prior_id,
                        ai_memory_security::identity::object_owner::funnel::ENTITY_REGISTER,
                        namespace,
                    )?;
                }

                // Detect a colliding non-entity row at (title, namespace).
                // The entity lookup above only finds entity rows; a non-entity
                // collision lives in `pg_title_slot_holder`.
                if prior.is_none()
                    && let Some(existing_id) =
                        pg_title_slot_holder(&mut *tx, canonical_name, namespace, None)
                            .await
                            .map_err(|e| to_store_err("entity_register collision probe", e))?
                            .filter(|h| {
                                h.admission == ai_memory_core::models::TitleSlotAdmission::Occupied
                            })
                            .map(|h| h.id)
                {
                    return Err(StoreError::Conflict { id: existing_id });
                }

                // Union the alias sets: prior aliases first, then new
                // aliases, de-duped case-sensitively to match
                // `db::entity_register`.
                let prior_aliases: Vec<String> = prior
                    .as_ref()
                    .and_then(|(_, meta)| {
                        meta.get("aliases").and_then(|v| v.as_array()).map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(str::to_string))
                                .collect()
                        })
                    })
                    .unwrap_or_default();
                let mut union: Vec<String> = Vec::new();
                for a in prior_aliases.iter().chain(aliases.iter()) {
                    if !a.trim().is_empty() && !union.iter().any(|x| x == a) {
                        union.push(a.clone());
                    }
                }

                // Build the entity memory's metadata: caller-supplied object
                // merged, kind forced to "entity", aliases set to the union,
                // agent_id preserved from the resolved caller.
                let mut metadata = match extra_metadata {
                    serde_json::Value::Object(m) => serde_json::Value::Object(m.clone()),
                    _ => serde_json::json!({}),
                };
                // #8443: `content_principal` is server-stamped; a caller value is dropped.
                ai_memory_security::role_grounding::strip_content_principal(&mut metadata);
                let meta_map = metadata.as_object_mut().expect("metadata is an object");
                meta_map.insert(
                    "kind".to_string(),
                    serde_json::Value::String(ENTITY_KIND.to_string()),
                );
                meta_map.insert("aliases".to_string(), serde_json::json!(union.clone()));
                // #8497 / #3171 - the RESOLVED owner wins (`insert`, not `or_insert`),
                // matching `db::entity_register` on sqlite.
                meta_map.insert(
                    "agent_id".to_string(),
                    serde_json::Value::String(resolved_agent.clone()),
                );

                // #3014 — cross the attestation posture on a NEW entity row (postgres
                // twin of the sqlite `db::entity_register` gate): refuse under
                // global-strict attestation (no provenance-less durable row lands),
                // else stamp `attest_level="claimed"`. Only a NEW entity mints a
                // durable row — a re-register upserts the existing row + unions aliases.
                if prior.is_none() {
                    ai_memory_security::identity::attest::gate_unsigned_surface_attestation(
                        &mut metadata,
                    )
                    .map_err(|e| StoreError::InvalidInput {
                        detail: e.to_string(),
                    })?;
                }

                let now = chrono::Utc::now().to_rfc3339();
                let resolved_id = prior
                    .as_ref()
                    .map(|(id, _)| id.clone())
                    .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
                let mem = Memory {
                    id: resolved_id,
                    tier: Tier::Long,
                    namespace: namespace.to_string(),
                    title: canonical_name.to_string(),
                    content: canonical_name.to_string(),
                    tags: vec!["entity".to_string()],
                    priority: 7,
                    confidence: 1.0,
                    source: "api".to_string(),
                    access_count: 0,
                    created_at: now.clone(),
                    updated_at: now,
                    last_accessed_at: None,
                    expires_at: None,
                    metadata,
                    reflection_depth: 0,
                    memory_kind: MemoryKind::Observation,
                    entity_id: None,
                    persona_version: None,
                    citations: Vec::new(),
                    source_uri: None,
                    source_span: None,
                    confidence_source: ConfidenceSource::CallerProvided,
                    confidence_signals: None,
                    confidence_decayed_at: None,
                    version: 1,
                    lifecycle_state: ai_memory_core::models::LifecycleState::Open,
                    cid: None,
                    valid_from: None,
                    valid_until: None,
                    authority_origin: ai_memory_core::models::AuthorityOrigin::default(),
                    falsifiers: Vec::new(),
                };
                let (prepared_mem, binds) = pg_store_prepare(ctx, &mem)?;
                let written_id = self
                    .pg_store_in_tx(
                        &mut tx,
                        ctx,
                        &prepared_mem,
                        binds,
                        PgVersionVectorMode::LocalDerived,
                    )
                    .await?;
                let committed_mem = prepared_mem.into_owned();
                let created = prior.is_none();

                // #1654 / #3174 / #9299 — populate `entity_aliases` in
                // deterministic bytewise ascending order (deduped) so
                // concurrent callers with opposite alias orders never form a
                // unique-index lock cycle on `(entity_id, alias)`.
                let stored_canonical =
                    ai_memory_security::secret_screen::redact_for_storage(canonical_name)
                        .unwrap_or_else(|| canonical_name.to_string());
                let mut alias_rows: Vec<String> = std::iter::once(stored_canonical)
                    .chain(union.iter().filter_map(|alias| {
                        let trimmed = alias.trim();
                        if trimmed.is_empty() || trimmed == canonical_name {
                            return None;
                        }
                        Some(
                            ai_memory_security::secret_screen::redact_for_storage(trimmed)
                                .unwrap_or_else(|| trimmed.to_string()),
                        )
                    }))
                    .collect();
                alias_rows.sort();
                alias_rows.dedup();
                let pg_ra_rt = self.row_attest_runtime();
                if pg_ra_rt.is_some() {
                    Self::mark_tx_row_attest_armed(&mut tx).await?;
                }
                for stored in &alias_rows {
                    let ins = sqlx::query(
                        "INSERT INTO entity_aliases (entity_id, alias) VALUES ($1, $2)
                         ON CONFLICT (entity_id, alias) DO NOTHING",
                    )
                    .bind(&written_id)
                    .bind(stored)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| to_store_err("entity_register populate entity_aliases", e))?;
                    if ins.rows_affected() > 0
                        && let Some(ref rt) = pg_ra_rt
                    {
                        row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                            rt,
                            &mut tx,
                            row_attest_pg_helpers::TABLE_ENTITY_ALIASES,
                            None,
                            &[&written_id, stored],
                        )
                        .await?;
                    }
                }

                let aliases_out: Vec<String> = sqlx::query_scalar(
                    "SELECT alias FROM entity_aliases WHERE entity_id = $1 \
                     ORDER BY created_at ASC, alias ASC",
                )
                .bind(&written_id)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| to_store_err("entity_register list aliases", e))?;
                tx.commit()
                    .await
                    .map_err(|e| to_store_err("commit entity_register tx", e))?;
                Ok((committed_mem, written_id, aliases_out, created))
            }
            .await;
            match attempt {
                Ok(res) => break res,
                Err(e) => retry.consider(e).await?,
            }
        };
        // #3323 — meter the committed entity row as the store funnel does.
        ai_memory_security::cost::postgres::record_write_pg(
            &self.pool,
            &committed_mem,
            &written_id,
        )
        .await;

        Ok(EntityRegistration {
            entity_id: written_id,
            canonical_name: canonical_name.to_string(),
            namespace: namespace.to_string(),
            aliases: aliases_out,
            created,
        })
    }
}
