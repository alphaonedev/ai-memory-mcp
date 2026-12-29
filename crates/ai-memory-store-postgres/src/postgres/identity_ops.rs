// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// #1693 — L2 recovery fast-path watermark on postgres: the most recent
    /// `created_at` across the agent's memories, rendered RFC3339 to match
    /// the sqlite string watermark the recover fast-path compares against.
    pub(super) async fn agent_max_created_at_inner(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<String>> {
        let v: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
            "SELECT MAX(created_at) FROM memories WHERE metadata->>'agent_id' = $1",
        )
        .bind(agent_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("agent_max_created_at", e))?;
        Ok(v.map(|dt| dt.to_rfc3339()))
    }

    pub(super) async fn register_agent_inner(
        &self,
        ctx: &CallerContext,
        agent: &AgentRegistration,
    ) -> StoreResult<()> {
        // F6 Gap 4 (v0.7.0) — agent registration parity with SQLite.
        //
        // SQLite's `db::register_agent` writes into the `memories`
        // table at namespace `_agents` with `title = "agent:<id>"` and
        // tier `Long`, preserving `registered_at` across re-registration
        // (caller-observable provenance). We mirror that here so
        // `list_agents` (which reads from the same `_agents` namespace)
        // works against either backend identically.
        //
        // Re-registration semantics: `(title, namespace)` upsert is
        // already wired at the schema level (`memories_title_ns_uidx`),
        // so re-INSERTing the same `agent:<id>` row collapses to an
        // UPDATE. We pre-read the existing `metadata.registered_at` so
        // the upsert preserves the original stamp; without that step,
        // every re-registration would reset it.
        use ai_memory_core::models::AGENTS_NAMESPACE;

        let title = ai_memory_core::models::agent_registration_title(&agent.agent_id);
        let now_rfc = Utc::now().to_rfc3339();

        // Preserve the original registered_at across re-registration.
        let existing: Option<(serde_json::Value,)> =
            sqlx::query_as(SQL_SELECT_METADATA_BY_NS_TITLE)
                .bind(AGENTS_NAMESPACE)
                .bind(&title)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err("read existing agent metadata", e))?;

        let registered_at = existing
            .as_ref()
            .and_then(|(m,)| m.get(field_names::REGISTERED_AT))
            .and_then(serde_json::Value::as_str)
            .map_or_else(|| now_rfc.clone(), str::to_string);

        let mut metadata = serde_json::json!({
            "agent_id": agent.agent_id,
            (field_names::AGENT_TYPE): agent.agent_type,
            (field_names::CAPABILITIES): agent.capabilities,
            (field_names::REGISTERED_AT): registered_at,
            (field_names::LAST_SEEN_AT): now_rfc,
            // #910 (SAL-level enforcement) — agent-registration rows
            // are a public roster. Mirrors the sqlite path's stamp.
            "scope": ai_memory_core::models::MemoryScope::Collective.as_str(),
        });

        // v1.0.0 #2941 — carry the bound-key PAIR through the refresh, from
        // the same pre-read that preserves `registered_at`. This function is
        // "register or refresh" and rebuilds metadata from scratch, so any
        // key it does not carry forward is erased by the upsert; before this
        // an idempotent re-register silently unbound the agent's key, and
        // under the DEFAULT permissive posture every later signed write was
        // then persisted as `claimed` instead of `agent_attested` with no
        // error at all. Absent keys stay absent (never-bound or REVOKED must
        // not re-acquire a key here). Mirrors the sqlite twin exactly.
        if let Some(obj) = metadata.as_object_mut() {
            for key in [field_names::AGENT_PUBKEY, META_PUBKEY_BOUND_AT] {
                if let Some(value) = existing
                    .as_ref()
                    .and_then(|(m,)| m.get(key))
                    .and_then(serde_json::Value::as_str)
                {
                    obj.insert(
                        key.to_string(),
                        serde_json::Value::String(value.to_string()),
                    );
                }
            }
        }

        let content =
            serde_json::to_string(&metadata).map_err(|e| StoreError::IntegrityFailed {
                detail: format!("serialize agent registration: {e}"),
            })?;

        let mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: AGENTS_NAMESPACE.to_string(),
            title,
            content,
            tags: vec!["agent-registration".to_string()],
            priority: 5,
            confidence: 1.0,
            source: "system".to_string(),
            access_count: 0,
            created_at: now_rfc.clone(),
            updated_at: now_rfc,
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

        self.store(ctx, &mem).await.map(|_| ())
    }

    pub(super) async fn bind_agent_pubkey_inner(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        pubkey_b64: &str,
        // v1.0.0 #3464 — the possession witness. Unforgeable by construction
        // (no public constructor), so this adapter cannot be asked to bind a
        // key whose private half nobody demonstrated holding.
        proof: ai_memory_security::identity::pubkey_bind::PossessionProof,
    ) -> StoreResult<()> {
        self.gate_record_stop().await?;
        let pubkey_b64 = ai_memory_security::identity::keypair::canonical_public_base64(pubkey_b64)
            .map_err(|e| StoreError::InvalidInput {
                detail: format!("canonicalize agent pubkey for bind: {e:#}"),
            })?;
        // SQLite parity: update both mirrors only after history authorizes the
        // key. The agent must exist; replacement requires signed lineage.
        use ai_memory_core::models::AGENTS_NAMESPACE;

        let title = ai_memory_core::models::agent_registration_title(agent_id);

        // The row lock serializes witness recheck, history, and flat projection.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("bind_agent_pubkey begin tx", e))?;
        let existing: Option<(serde_json::Value, chrono::DateTime<Utc>)> = sqlx::query_as(
            "SELECT metadata, created_at FROM memories WHERE namespace = $1 AND title = $2 FOR UPDATE",
        )
        .bind(AGENTS_NAMESPACE)
        .bind(&title)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("read agent metadata for pubkey bind", e))?;
        let Some((mut meta, created_at)) = existing else {
            return Err(agent_not_registered_for_bind(agent_id));
        };
        // Stamp after lock; the history helper also refuses clock regression.
        let now = Utc::now().to_rfc3339();
        let created_at_rfc = created_at.to_rfc3339();
        let flat_pubkey = meta
            .get(field_names::AGENT_PUBKEY)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let flat_bound_at = meta.get(META_PUBKEY_BOUND_AT).cloned();

        // Append/check history BEFORE changing the flat row. The helper
        // rechecks the exact witness tuple against locked storage state;
        // `KeyUnchanged` short-circuits before any UPDATE memories (#10109, #10231).
        let ai_memory_security::identity::pubkey_bind::LineageKeySync::KeyWritten(_write_cap) =
            self.append_pubkey_version_tx(
                &mut tx,
                agent_id,
                &pubkey_b64,
                flat_pubkey.as_deref(),
                flat_bound_at.as_ref(),
                Some(created_at_rfc.as_str()),
                &proof,
                &now,
            )
            .await?
        else {
            tx.commit()
                .await
                .map_err(|e| to_store_err("bind_agent_pubkey commit tx", e))?;
            return Ok(());
        };

        if let Some(obj) = meta.as_object_mut() {
            obj.insert(
                field_names::AGENT_PUBKEY.to_string(),
                serde_json::Value::String(pubkey_b64),
            );
            obj.insert(
                META_PUBKEY_BOUND_AT.to_string(),
                serde_json::Value::String(now.clone()),
            );
        }
        ai_memory_sal::sal_types::downgrade_registration_attestation(&mut meta);

        let content = serde_json::to_string(&meta).map_err(|e| StoreError::IntegrityFailed {
            detail: format!("serialize agent metadata for pubkey bind: {e}"),
        })?;

        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_mem = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg_helpers::read_pg_memory_by_ns_title_in_tx(
                &mut tx,
                AGENTS_NAMESPACE,
                &title,
            )
            .await?
        } else {
            None
        };
        // APPEND-ONLY-SANCTIONED (#1823 G6) — COW SUPERSEDE: the pubkey-bind
        // UPDATE rewrites the registration row's content in the same tx as
        // the history append and identity-only SUPERSEDE leaf.
        sqlx::query(
            "UPDATE memories SET metadata = $3, content = $4, updated_at = $5::timestamptz,
                    -- #8907 — a rewritten document drops its old vector.
                    embedding = CASE WHEN content IS DISTINCT FROM $4 THEN NULL ELSE embedding END,
                    embedding_space = CASE WHEN content IS DISTINCT FROM $4 THEN NULL ELSE embedding_space END
             WHERE namespace = $1 AND title = $2",
        )
        .bind(AGENTS_NAMESPACE)
        .bind(&title)
        .bind(&meta)
        .bind(&content)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err(ai_memory_core::models::layer_consts::BIND_AGENT_PUBKEY_ACTION, e))?;
        if let Some(ref rt) = pg_ra_rt {
            let new_mem = row_attest_pg_helpers::read_pg_memory_by_ns_title_in_tx(
                &mut tx,
                AGENTS_NAMESPACE,
                &title,
            )
            .await?;
            row_attest_pg_helpers::attest_pg_diff_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_mem.into_iter().collect(),
                new_mem.into_iter().collect(),
            )
            .await?;
        }
        if ai_memory_security::config::append_only_enabled() {
            let (mid,): (String,) = sqlx::query_as(SQL_SELECT_ID_BY_NS_TITLE)
                .bind(AGENTS_NAMESPACE)
                .bind(&title)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| to_store_err(CTX_READ_AGENT_ID_FOR_LEAF, e))?;
            pg_emit_revision_leaf_if_enabled(
                &mut tx,
                &mid,
                ai_memory_security::revisions::RecordKind::Supersede,
                None,
                AGENTS_NAMESPACE,
                None,
                &now,
            )
            .await
            .map_err(|e| to_store_err(CTX_APPEND_SUPERSEDE_LEAF, e))?;
        }
        tx.commit()
            .await
            .map_err(|e| to_store_err("bind_agent_pubkey commit tx", e))?;

        Ok(())
    }

    pub(super) async fn issue_pubkey_bind_challenge_inner(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        pubkey_b64: &str,
        issuer_daemon_id: &str,
    ) -> StoreResult<ai_memory_security::identity::pubkey_bind::BindChallenge> {
        self.gate_record_stop().await?;
        use ai_memory_security::identity::pubkey_bind as pb;
        let pubkey_b64 = ai_memory_security::identity::keypair::canonical_public_base64(pubkey_b64)
            .map_err(|e| StoreError::InvalidInput {
                detail: format!("canonicalize candidate pubkey for bind challenge: {e:#}"),
            })?;
        let now = Utc::now();
        let challenge = pb::BindChallenge {
            nonce_b64: pb::new_challenge_nonce(),
            agent_id: agent_id.to_string(),
            pubkey_b64,
            // Canonical UTC makes TEXT expiry an instant comparison (#3279).
            expires_at: ai_memory_core::validate::canonical_rfc3339(
                &(now + chrono::Duration::seconds(pb::BIND_CHALLENGE_TTL_SECS)).to_rfc3339(),
            ),
        };
        sqlx::query(
            "INSERT INTO agent_pubkey_challenges
                (challenge_id, agent_id, pubkey_b64, nonce, issued_at, expires_at,
                 consumed_at, issuer_daemon_id)
             VALUES ($1, $2, $3, $4, $5, $6, NULL, $7)",
        )
        .bind(pb::new_challenge_id())
        .bind(&challenge.agent_id)
        .bind(&challenge.pubkey_b64)
        .bind(&challenge.nonce_b64)
        .bind(ai_memory_core::validate::canonical_rfc3339(
            &now.to_rfc3339(),
        ))
        .bind(&challenge.expires_at)
        .bind(issuer_daemon_id)
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err("issue_pubkey_bind_challenge", e))?;
        Ok(challenge)
    }

    pub(super) async fn consume_pubkey_bind_challenge_inner(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        nonce_b64: &str,
    ) -> StoreResult<Option<ai_memory_security::identity::pubkey_bind::ConsumedBindChallenge>> {
        self.gate_record_stop().await?;
        let now = ai_memory_core::validate::canonical_rfc3339(&Utc::now().to_rfc3339());
        // One atomic conditional UPDATE ... RETURNING: the `consumed_at IS
        // NULL` predicate IS the admit-once decision, so two concurrent
        // submissions of the same captured answer can never BOTH be admitted,
        // and the same statement enforces expiry and the agent binding.
        let row: Option<(String, String, String, String)> = sqlx::query_as(
            "UPDATE agent_pubkey_challenges SET consumed_at = $3
             WHERE nonce = $1 AND agent_id = $2 AND consumed_at IS NULL AND expires_at > $3
             RETURNING nonce, agent_id, pubkey_b64, expires_at",
        )
        .bind(nonce_b64)
        .bind(agent_id)
        .bind(&now)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| to_store_err("consume_pubkey_bind_challenge", e))?;
        Ok(row.map(|(nonce_b64, agent_id, pubkey_b64, expires_at)| {
            ai_memory_security::identity::pubkey_bind::ConsumedBindChallenge::from_storage(
                ai_memory_security::identity::pubkey_bind::BindChallenge {
                    nonce_b64,
                    agent_id,
                    pubkey_b64,
                    expires_at,
                },
            )
        }))
    }

    /// NHI-P0-2 (`#10830`) — idempotently ensure `revoked_at` and
    /// `compromised_from` columns exist on `agent_pubkey_history` at connect
    /// time under the bootstrap advisory lock (never inside a runtime request
    /// transaction).
    pub(super) async fn ensure_pubkey_history_revocation_columns(&self) -> StoreResult<()> {
        let has_rev_cols: bool = sqlx::query_scalar(
            "SELECT COUNT(*) = 2 FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = 'agent_pubkey_history' \
               AND column_name IN ('revoked_at', 'compromised_from')",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("check agent_pubkey_history revocation columns", e))?;
        if !has_rev_cols {
            sqlx::query(
                "ALTER TABLE agent_pubkey_history \
                 ADD COLUMN IF NOT EXISTS revoked_at TEXT, \
                 ADD COLUMN IF NOT EXISTS compromised_from TEXT",
            )
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err("ensure agent_pubkey_history revocation columns", e))?;
        }
        Ok(())
    }

    pub(super) async fn agent_pubkey_versions_inner(
        &self,
        agent_id: &str,
    ) -> StoreResult<Vec<ai_memory_sal::sal_types::AgentPubkeyVersion>> {
        let has_rev_cols: bool = sqlx::query_scalar(
            "SELECT COUNT(*) = 2 FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = 'agent_pubkey_history' \
               AND column_name IN ('revoked_at', 'compromised_from')",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("agent_pubkey_versions.check_rev_cols", e))?;

        let has_suite_col: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 FROM information_schema.columns \
                 WHERE table_schema = current_schema() AND table_name = 'agent_pubkey_history' \
                   AND column_name = 'suite_id' \
             )",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| to_store_err("agent_pubkey_versions.check_suite_col", e))?;

        let mut versions: Vec<ai_memory_sal::sal_types::AgentPubkeyVersion> = if has_rev_cols {
            type PgVersionRow = (
                String,
                i64,
                String,
                String,
                Option<String>,
                String,
                Option<String>,
                Option<String>,
                Option<String>,
                i32,
            );
            let sql = if has_suite_col {
                "SELECT agent_id, version, pubkey_b64, bind_authority, proof_nonce, bound_at, \
                        superseded_at, revoked_at, compromised_from, suite_id \
                 FROM agent_pubkey_history WHERE agent_id = $1 ORDER BY version"
            } else {
                "SELECT agent_id, version, pubkey_b64, bind_authority, proof_nonce, bound_at, \
                        superseded_at, revoked_at, compromised_from, 0::INT \
                 FROM agent_pubkey_history WHERE agent_id = $1 ORDER BY version"
            };
            let rows: Vec<PgVersionRow> = sqlx::query_as(sql)
                .bind(agent_id)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| to_store_err("agent_pubkey_versions", e))?;
            rows.into_iter()
                .map(
                    |(
                        agent_id,
                        version,
                        pubkey_b64,
                        bind_authority,
                        proof_nonce,
                        bound_at,
                        superseded_at,
                        revoked_at,
                        compromised_from,
                        suite_id,
                    )| {
                        ai_memory_sal::sal_types::AgentPubkeyVersion {
                            agent_id,
                            version,
                            pubkey_b64,
                            bind_authority,
                            proof_nonce,
                            bound_at,
                            superseded_at,
                            revoked_at,
                            compromised_from,
                            suite_id,
                        }
                    },
                )
                .collect()
        } else {
            let rows: Vec<(
                String,
                i64,
                String,
                String,
                Option<String>,
                String,
                Option<String>,
            )> = sqlx::query_as(
                "SELECT agent_id, version, pubkey_b64, bind_authority, proof_nonce, bound_at, \
                        superseded_at FROM agent_pubkey_history WHERE agent_id = $1 ORDER BY version",
            )
            .bind(agent_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("agent_pubkey_versions", e))?;
            rows.into_iter()
                .map(
                    |(
                        agent_id,
                        version,
                        pubkey_b64,
                        bind_authority,
                        proof_nonce,
                        bound_at,
                        superseded_at,
                    )| {
                        ai_memory_sal::sal_types::AgentPubkeyVersion {
                            agent_id,
                            version,
                            pubkey_b64,
                            bind_authority,
                            proof_nonce,
                            bound_at,
                            superseded_at,
                            revoked_at: None,
                            compromised_from: None,
                            suite_id: 0,
                        }
                    },
                )
                .collect()
        };

        // NHI-P0-2 (#10830) — cross-check `agent_lineage` for `LineageReason::Revocation`
        // (fail-closed: propagate query errors rather than flattening to empty).
        let lineage_revoked: Vec<(String, String)> = sqlx::query_as(
            "SELECT predecessor_pubkey, not_before FROM agent_lineage \
             WHERE agent_id = $1 AND reason = $2 ORDER BY epoch ASC",
        )
        .bind(agent_id)
        .bind(ai_memory_security::identity::lineage::LINEAGE_REASON_REVOCATION)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("agent_pubkey_versions.lineage_revocations", e))?;
        for row in &mut versions {
            if row.revoked_at.is_none()
                && let Some((_, not_before)) = lineage_revoked.iter().find(|(pk, _)| {
                    ai_memory_security::identity::keypair::canonical_public_base64(pk)
                        .unwrap_or_else(|_| pk.clone())
                        == row.pubkey_b64
                })
            {
                row.revoked_at = Some(not_before.clone());
            }
        }
        Ok(versions)
    }

    /// NHI-P0-3 + NHI-P0-2 (`#10830`) — Postgres-backed history-aware key lookup
    /// excluding all revoked keys from both `agent_pubkey_history` and
    /// `agent_lineage` (fail-closed on DB errors).
    pub(super) async fn lookup_verifying_keys_at_pg(
        &self,
        agent_id: &str,
        at_ts: Option<i64>,
    ) -> StoreResult<Vec<ed25519_dalek::VerifyingKey>> {
        let versions = self.agent_pubkey_versions_inner(agent_id).await?;
        let lineage_revoked: Vec<(String,)> = sqlx::query_as(
            "SELECT predecessor_pubkey FROM agent_lineage \
             WHERE agent_id = $1 AND reason = $2 ORDER BY epoch ASC",
        )
        .bind(agent_id)
        .bind(ai_memory_security::identity::lineage::LINEAGE_REASON_REVOCATION)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("lookup_verifying_keys_at_pg.lineage_revocations", e))?;
        let extra_revoked: Vec<String> = lineage_revoked
            .into_iter()
            .map(|(pk,)| {
                ai_memory_security::identity::keypair::canonical_public_base64(&pk).unwrap_or(pk)
            })
            .collect();
        Ok(
            ai_memory_security::identity::verify::lookup_verifying_keys_at_with_history_and_revocations(
                agent_id,
                at_ts,
                None,
                Some(&versions),
                &extra_revoked,
            ),
        )
    }

    pub(super) async fn agent_pubkey_for_attestation_at_inner(
        &self,
        agent_id: &str,
        at_rfc3339: &str,
    ) -> StoreResult<ai_memory_sal::sal_types::AttestationPubkeyAt> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| to_store_err("agent_pubkey_for_attestation_at.acquire", e))?;
        Self::agent_pubkey_for_attestation_at_on(&mut conn, agent_id, at_rfc3339).await
    }

    /// #10830 (`DATA-P1-3`) — transaction-bound twin of
    /// [`Self::agent_pubkey_for_attestation_at_inner`] so callers already
    /// holding a `sqlx::Transaction` (such as `import_rows_pg`) read key
    /// history on the SAME connection/snapshot without checking out a second
    /// pooled connection (preventing `max_connections = 1` self-deadlock).
    pub(super) async fn agent_pubkey_for_attestation_at_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        agent_id: &str,
        at_rfc3339: &str,
    ) -> StoreResult<ai_memory_sal::sal_types::AttestationPubkeyAt> {
        Self::agent_pubkey_for_attestation_at_on(&mut *tx, agent_id, at_rfc3339).await
    }

    async fn agent_pubkey_for_attestation_at_on(
        conn: &mut sqlx::PgConnection,
        agent_id: &str,
        at_rfc3339: &str,
    ) -> StoreResult<ai_memory_sal::sal_types::AttestationPubkeyAt> {
        use ai_memory_core::models::AGENTS_NAMESPACE;

        let has_rev_cols: bool = sqlx::query_scalar(
            "SELECT COUNT(*) = 2 FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = 'agent_pubkey_history' \
               AND column_name IN ('revoked_at', 'compromised_from')",
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| to_store_err("agent_pubkey_for_attestation_at.check_rev_cols", e))?;

        type HistoryAndFlat = (
            Option<String>,
            Option<i64>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<i32>,
        );
        let title = ai_memory_core::models::agent_registration_title(agent_id);
        let sql = if has_rev_cols {
            "WITH flat AS (
                 SELECT metadata->>'agent_pubkey' AS pubkey_b64
                 FROM memories WHERE namespace = $2 AND title = $3 LIMIT 1
             ), history AS (
                 SELECT agent_id, version, pubkey_b64, bind_authority,
                        proof_nonce, bound_at, superseded_at, revoked_at, compromised_from, suite_id
                 FROM agent_pubkey_history WHERE agent_id = $1
             )
             SELECT history.agent_id, history.version, history.pubkey_b64,
                    history.bind_authority, history.proof_nonce,
                    history.bound_at, history.superseded_at,
                    history.revoked_at, history.compromised_from, flat.pubkey_b64,
                    COALESCE(history.suite_id, 0)
             FROM history FULL OUTER JOIN flat ON TRUE
             ORDER BY history.version NULLS LAST"
        } else {
            "WITH flat AS (
                 SELECT metadata->>'agent_pubkey' AS pubkey_b64
                 FROM memories WHERE namespace = $2 AND title = $3 LIMIT 1
             ), history AS (
                 SELECT agent_id, version, pubkey_b64, bind_authority,
                        proof_nonce, bound_at, superseded_at
                 FROM agent_pubkey_history WHERE agent_id = $1
             )
             SELECT history.agent_id, history.version, history.pubkey_b64,
                    history.bind_authority, history.proof_nonce,
                    history.bound_at, history.superseded_at,
                    NULL::TEXT, NULL::TEXT, flat.pubkey_b64, 0::INTEGER
             FROM history FULL OUTER JOIN flat ON TRUE
             ORDER BY history.version NULLS LAST"
        };
        let rows: Vec<HistoryAndFlat> = sqlx::query_as(sql)
            .bind(agent_id)
            .bind(AGENTS_NAMESPACE)
            .bind(&title)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| to_store_err("agent_pubkey_for_attestation_at", e))?;

        let legacy_flat = rows.first().and_then(|row| row.9.clone());
        let mut versions = Vec::new();
        for row in rows {
            let Some(history_agent_id) = row.0 else {
                continue;
            };
            let (Some(version), Some(pubkey_b64), Some(bind_authority), Some(bound_at)) =
                (row.1, row.2, row.3, row.5)
            else {
                return Err(StoreError::IntegrityFailed {
                    detail: format!(
                        "incomplete pubkey history row while resolving attestation for {agent_id}"
                    ),
                });
            };
            versions.push(ai_memory_sal::sal_types::AgentPubkeyVersion {
                agent_id: history_agent_id,
                version,
                pubkey_b64,
                bind_authority,
                proof_nonce: row.4,
                bound_at,
                superseded_at: row.6,
                revoked_at: row.7,
                compromised_from: row.8,
                suite_id: row.10.unwrap_or(0),
            });
        }

        // NHI-P0-2 (#10830) — cross-check `agent_lineage` for `LineageReason::Revocation`
        // (fail-closed: propagate query errors rather than flattening to empty).
        let lineage_revoked: Vec<(String, String)> = sqlx::query_as(
            "SELECT predecessor_pubkey, not_before FROM agent_lineage \
             WHERE agent_id = $1 AND reason = $2 ORDER BY epoch ASC",
        )
        .bind(agent_id)
        .bind(ai_memory_security::identity::lineage::LINEAGE_REASON_REVOCATION)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| to_store_err("agent_pubkey_for_attestation_at.lineage_revocations", e))?;
        let mut revoked_pubkeys_b64: Vec<String> = Vec::new();
        for (pk, not_before) in &lineage_revoked {
            let canon = ai_memory_security::identity::keypair::canonical_public_base64(pk)
                .unwrap_or_else(|_| pk.clone());
            if !revoked_pubkeys_b64.contains(&canon) {
                revoked_pubkeys_b64.push(canon.clone());
            }
            for row in &mut versions {
                if row.revoked_at.is_none() && row.pubkey_b64 == canon {
                    row.revoked_at = Some(not_before.clone());
                }
            }
        }

        if versions.is_empty() {
            let candidate_pubkeys_b64: Vec<String> = legacy_flat
                .into_iter()
                .filter(|pk| {
                    let canon = ai_memory_security::identity::keypair::canonical_public_base64(pk)
                        .unwrap_or_else(|_| pk.clone());
                    !revoked_pubkeys_b64.contains(&canon)
                })
                .collect();
            return Ok(ai_memory_sal::sal_types::AttestationPubkeyAt {
                candidate_pubkeys_b64,
                history_exists: false,
                revoked_pubkeys_b64,
            });
        }
        let selected = ai_memory_sal::sal_types::select_agent_pubkey_versions_with_revocations(
            &versions, at_rfc3339,
        )
        .map_err(|error| StoreError::IntegrityFailed {
            detail: error.to_string(),
        })?;
        for row in selected.revoked_keys {
            if !revoked_pubkeys_b64.contains(&row.pubkey_b64) {
                revoked_pubkeys_b64.push(row.pubkey_b64.clone());
            }
        }
        Ok(ai_memory_sal::sal_types::AttestationPubkeyAt {
            candidate_pubkeys_b64: selected
                .active_candidates
                .into_iter()
                .map(|version| version.pubkey_b64.clone())
                .collect(),
            history_exists: true,
            revoked_pubkeys_b64,
        })
    }

    pub(super) async fn agent_pubkey_inner(&self, agent_id: &str) -> StoreResult<Option<String>> {
        use ai_memory_core::models::AGENTS_NAMESPACE;
        let title = ai_memory_core::models::agent_registration_title(agent_id);
        let row: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT metadata->>'agent_pubkey' FROM memories
             WHERE namespace = $1 AND title = $2",
        )
        .bind(AGENTS_NAMESPACE)
        .bind(&title)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| to_store_err(field_names::AGENT_PUBKEY, e))?;
        Ok(row.and_then(|(pk,)| pk))
    }

    /// #3419 — postgres twin of the durable admit-once attested-write ledger.
    ///
    /// The prune and the admit run as two statements on the pool rather than in
    /// a transaction, deliberately: the ADMIT decision is atomic on its own
    /// (`INSERT ... ON CONFLICT (fingerprint) DO NOTHING` returns 1 row for
    /// exactly one of any set of concurrent submissions of the same envelope),
    /// and the prune only ever removes rows the freshness gate already refuses,
    /// so it can never race the decision. Keeping them out of a transaction
    /// avoids holding a write lock across the hot attested-write path.
    pub(super) async fn admit_attested_write_inner(
        &self,
        fingerprint: &[u8],
        agent_id: &str,
        created_at: &str,
    ) -> StoreResult<bool> {
        // #3481 — record-stop fence, the postgres twin of the sqlite gate in
        // `storage::admit_attested_write`. An ungated admission under an active
        // stop consumes the envelope's fingerprint while the write is refused
        // downstream, so the caller's legitimate resubmission after the stop is
        // then refused as a replay. Refusing here writes NO ledger row, leaving
        // the envelope fresh. Runs BEFORE the shape check so a stop is reported
        // as a stop regardless of the argument.
        self.gate_record_stop().await?;
        if fingerprint.len() != 32 {
            return Err(StoreError::IntegrityFailed {
                detail: format!(
                    "attested-write fingerprint must be 32 bytes, got {}",
                    fingerprint.len()
                ),
            });
        }
        let now = Utc::now().timestamp();
        sqlx::query("DELETE FROM attested_write_ledger WHERE seen_at < $1")
            .bind(now - ai_memory_sal::sal_types::ATTESTED_WRITE_LEDGER_RETAIN_SECS)
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err("prune attested_write_ledger", e))?;
        let inserted = sqlx::query(
            "INSERT INTO attested_write_ledger (fingerprint, agent_id, created_at, seen_at) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (fingerprint) DO NOTHING",
        )
        .bind(fingerprint)
        .bind(agent_id)
        .bind(created_at)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err("admit attested write", e))?
        .rows_affected();
        Ok(inserted == 1)
    }

    pub(super) async fn revoke_agent_pubkey_inner(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
    ) -> StoreResult<()> {
        use ai_memory_core::models::AGENTS_NAMESPACE;
        // Wave-2 B9 — record-plane UPDATE of the agent registration row.
        self.gate_record_stop().await?;
        // #626 Layer-3 (Task 1.3 / C5) — parity with
        // `db::revoke_agent_pubkey` on the sqlite path. Strip the
        // `agent_pubkey` + `pubkey_bound_at` keys from both `metadata`
        // (jsonb) and the mirrored `content` (text), stamping a
        // `pubkey_revoked_at` marker. The agent must already be
        // registered; revoking an unbound agent is a no-op success.

        let title = ai_memory_core::models::agent_registration_title(agent_id);

        // Serialize revoke with bind/lineage on the registration row.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("revoke_agent_pubkey begin tx", e))?;
        let existing: Option<(serde_json::Value,)> = sqlx::query_as(
            "SELECT metadata FROM memories
             WHERE namespace = $1 AND title = $2 FOR UPDATE",
        )
        .bind(AGENTS_NAMESPACE)
        .bind(&title)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("read agent metadata for pubkey revoke", e))?;

        let Some((mut meta,)) = existing else {
            return Err(StoreError::InvalidInput {
                detail: format!(
                    "cannot revoke pubkey: agent '{agent_id}' is not registered (register it first)"
                ),
            });
        };
        // Stamp after lock; reject a backward/equal history boundary below.
        let now = Utc::now().to_rfc3339();

        let open_bound: Option<(String,)> = sqlx::query_as(
            "SELECT bound_at FROM agent_pubkey_history
             WHERE agent_id = $1 AND superseded_at IS NULL",
        )
        .bind(agent_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| to_store_err("read open pubkey history for revoke", e))?;
        if let Some((bound_at,)) = open_bound {
            ai_memory_sal::sal_types::validate_agent_pubkey_transition_time(&bound_at, None, &now)
                .map_err(|error| StoreError::InvalidInput {
                    detail: format!("refusing non-monotonic pubkey revocation: {error}"),
                })?;
        }

        if let Some(obj) = meta.as_object_mut() {
            obj.remove(field_names::AGENT_PUBKEY);
            obj.remove(META_PUBKEY_BOUND_AT);
            obj.insert(
                "pubkey_revoked_at".to_string(),
                serde_json::Value::String(now.clone()),
            );
        }
        ai_memory_sal::sal_types::downgrade_registration_attestation(&mut meta);

        let content = serde_json::to_string(&meta).map_err(|e| StoreError::IntegrityFailed {
            detail: format!("serialize agent metadata for pubkey revoke: {e}"),
        })?;

        let pg_ra_rt = self.row_attest_runtime();
        let (ra_old_pkh, ra_old_mem) = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let old_pkh = row_attest_pg_helpers::read_pg_rows_by_col_eq_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_AGENT_PUBKEY_HISTORY,
                "agent_id",
                agent_id,
            )
            .await?;
            let old_mem = row_attest_pg_helpers::read_pg_memory_by_ns_title_in_tx(
                &mut tx,
                AGENTS_NAMESPACE,
                &title,
            )
            .await?;
            (old_pkh, old_mem)
        } else {
            (Vec::new(), None)
        };
        // Close history and stamp `revoked_at` (NHI-P0-2) before removing the
        // flat projection; otherwise the authoritative trigger restores the
        // still-open key.
        sqlx::query(
            "UPDATE agent_pubkey_history
             SET superseded_at = $2,
                 revoked_at = COALESCE(revoked_at, $2)
             WHERE agent_id = $1 AND superseded_at IS NULL",
        )
        .bind(agent_id)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("supersede agent pubkey version on revoke", e))?;

        // APPEND-ONLY-SANCTIONED (#1823 G6) — COW SUPERSEDE: the pubkey-
        // revoke UPDATE rewrites the registration row's content; wrap it in
        // the same transaction as the history close and identity-only leaf.
        sqlx::query(
            "UPDATE memories SET metadata = $3, content = $4, updated_at = $5::timestamptz,
                    -- #8907 — a rewritten document drops its old vector.
                    embedding = CASE WHEN content IS DISTINCT FROM $4 THEN NULL ELSE embedding END,
                    embedding_space = CASE WHEN content IS DISTINCT FROM $4 THEN NULL ELSE embedding_space END
             WHERE namespace = $1 AND title = $2",
        )
        .bind(AGENTS_NAMESPACE)
        .bind(&title)
        .bind(&meta)
        .bind(&content)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("revoke_agent_pubkey", e))?;
        if let Some(ref rt) = pg_ra_rt {
            let new_pkh = row_attest_pg_helpers::read_pg_rows_by_col_eq_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_AGENT_PUBKEY_HISTORY,
                "agent_id",
                agent_id,
            )
            .await?;
            row_attest_pg_helpers::attest_pg_diff_in_tx(
                rt,
                &mut tx,
                row_attest_pg_helpers::TABLE_AGENT_PUBKEY_HISTORY,
                ra_old_pkh,
                new_pkh,
            )
            .await?;
            let new_mem = row_attest_pg_helpers::read_pg_memory_by_ns_title_in_tx(
                &mut tx,
                AGENTS_NAMESPACE,
                &title,
            )
            .await?;
            row_attest_pg_helpers::attest_pg_diff_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_old_mem.into_iter().collect(),
                new_mem.into_iter().collect(),
            )
            .await?;
        }
        if ai_memory_security::config::append_only_enabled() {
            let (mid,): (String,) = sqlx::query_as(SQL_SELECT_ID_BY_NS_TITLE)
                .bind(AGENTS_NAMESPACE)
                .bind(&title)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| to_store_err(CTX_READ_AGENT_ID_FOR_LEAF, e))?;
            pg_emit_revision_leaf_if_enabled(
                &mut tx,
                &mid,
                ai_memory_security::revisions::RecordKind::Supersede,
                None,
                AGENTS_NAMESPACE,
                None,
                &now,
            )
            .await
            .map_err(|e| to_store_err(CTX_APPEND_SUPERSEDE_LEAF, e))?;
        }
        tx.commit()
            .await
            .map_err(|e| to_store_err("revoke_agent_pubkey commit tx", e))?;

        Ok(())
    }

    // ----- #2044 (v1.0.0, #2032-A) — per-agent api-key principal binding ----
    pub(super) async fn bind_agent_api_key_inner(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
        token_sha256: &str,
    ) -> StoreResult<ai_memory_sal::sal_types::BindApiKeyOutcome> {
        // Wave-2 B7' — sqlite twin `db::bind_agent_api_key` gates (ERRORS-09).
        // The gate is taken here AND in the submodule that owns the INSERT:
        // the B7' parity scan reads THIS file for the pg twin of the gated
        // sqlite function, and the B7 structural scan reads the file holding
        // the write SQL. One gate cannot satisfy both, and a record stop must
        // refuse this write on either reading.
        self.gate_record_stop().await?;
        // #3535 — the whole check-and-act (read the incumbent owner of the
        // digest, refuse a re-point, INSERT only when unbound) lives in the
        // submodule; qual_10 budget, and the reasoning is one idea that
        // belongs in one place.
        self.bind_agent_api_key_pg(agent_id, token_sha256).await
    }

    pub(super) async fn revoke_agent_api_key_inner(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
    ) -> StoreResult<usize> {
        self.gate_record_stop().await?;
        const SQL_DELETE_KEYS: &str = "DELETE FROM agent_api_keys WHERE agent_id = $1";
        if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("revoke_agent_api_key begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let old_keys = row_attest_pg_helpers::read_pg_rows_by_col_eq_in_tx(
                &mut tx,
                row_attest_pg_helpers::TABLE_AGENT_API_KEYS,
                "agent_id",
                agent_id,
            )
            .await?;
            let res = sqlx::query(SQL_DELETE_KEYS)
                .bind(agent_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("revoke_agent_api_key", e))?;
            if res.rows_affected() > 0 {
                row_attest_pg_helpers::attest_pg_diff_in_tx(
                    &rt,
                    &mut tx,
                    row_attest_pg_helpers::TABLE_AGENT_API_KEYS,
                    old_keys,
                    Vec::new(),
                )
                .await?;
            }
            tx.commit()
                .await
                .map_err(|e| to_store_err("revoke_agent_api_key commit", e))?;
            return Ok(usize::try_from(res.rows_affected()).unwrap_or(usize::MAX));
        }
        let res = sqlx::query(SQL_DELETE_KEYS)
            .bind(agent_id)
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err("revoke_agent_api_key", e))?;
        Ok(usize::try_from(res.rows_affected()).unwrap_or(usize::MAX))
    }

    pub(super) async fn revoke_agent_api_key_unless_last_inner(
        &self,
        _ctx: &CallerContext,
        agent_id: &str,
    ) -> StoreResult<ai_memory_sal::sal_types::RevokeUnlessLastOutcome> {
        // Gate taken HERE **and** in the submodule: the #3175 B8 parity scan
        // reads this file (it cannot see a gate that lives in a submodule),
        // and the Wave-2 B7 structural scan reads the write site — the
        // function that owns the DELETE. The gate is an idempotent read, so
        // taking it twice costs a cached atomic load and closes both scans
        // without either one having to trust the other's file. The
        // transaction itself stays in the submodule (qual_10 budget).
        self.gate_record_stop().await?;
        self.revoke_agent_api_key_unless_last_pg(agent_id).await
    }

    pub(super) async fn current_authoritative_key_inner(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<String>> {
        let records = self.read_lineage(agent_id).await?;
        if records.is_empty() {
            // Byte-identical legacy fall-through to the flat binding.
            return self.agent_pubkey(agent_id).await;
        }
        let witnesses = self.lineage_witness_hashes(agent_id).await?;
        let bound = self.agent_pubkey(agent_id).await?;
        // v1.0.0 #1831 (G17) — recovery-aware resolution (K3 parity with the
        // sqlite SSOT `crate::storage::current_authoritative_key`).
        let recovery_policy = ai_memory_security::identity::lineage::RecoveryPolicy::from_env();
        match ai_memory_security::identity::lineage::verify_lineage_with_recovery(
            &records,
            &witnesses,
            bound.as_deref(),
            recovery_policy.as_ref(),
        ) {
            Ok(verified) => Ok(Some(ai_memory_security::identity::lineage::pubkey_b64(
                &verified.head_key,
            ))),
            Err(e) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    agent_id,
                    error = %e,
                    "identity lineage failed verification — resolving NO authoritative key \
                     (fail-closed; the flat agent_pubkey is NOT trusted for an enrolled chain)"
                );
                Ok(None)
            }
        }
    }

    pub(super) async fn is_registered_agent_inner(&self, agent_id: &str) -> StoreResult<bool> {
        use ai_memory_core::models::AGENTS_NAMESPACE;
        let title = ai_memory_core::models::agent_registration_title(agent_id);
        let row: Option<(String,)> = sqlx::query_as(SQL_SELECT_ID_BY_NS_TITLE)
            .bind(AGENTS_NAMESPACE)
            .bind(&title)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("is_registered_agent", e))?;
        Ok(row.is_some())
    }

    pub(super) async fn list_agents_inner(&self) -> StoreResult<Vec<AgentRegistration>> {
        use ai_memory_core::models::AGENTS_NAMESPACE;
        let now_dt = Utc::now();
        let rows = sqlx::query(
            "SELECT metadata FROM memories
             WHERE namespace = $1
               AND (expires_at IS NULL OR expires_at > $2)
             ORDER BY (metadata->>'registered_at') ASC NULLS LAST",
        )
        .bind(AGENTS_NAMESPACE)
        .bind(now_dt)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err(ai_memory_core::models::mcp_site_labels::LIST_AGENTS, e))?;

        let mut agents = Vec::with_capacity(rows.len());
        for r in &rows {
            let meta: serde_json::Value = r
                .try_get::<serde_json::Value, _>("metadata")
                .map_err(|e| to_store_err("read agent metadata", e))?;
            let agent_id = meta
                .get("agent_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            let agent_type = meta
                .get(field_names::AGENT_TYPE)
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            let capabilities: Vec<String> = meta
                .get(field_names::CAPABILITIES)
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let registered_at = meta
                .get(field_names::REGISTERED_AT)
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            let last_seen_at = meta
                .get(field_names::LAST_SEEN_AT)
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            agents.push(AgentRegistration {
                agent_id,
                agent_type,
                capabilities,
                registered_at,
                last_seen_at,
            });
        }
        Ok(agents)
    }
}
