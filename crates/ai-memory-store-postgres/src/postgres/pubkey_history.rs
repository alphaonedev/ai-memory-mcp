// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Transactional schema-v97 key-history mutations.

use super::{PostgresStore, StoreError, StoreResult, to_store_err};

impl PostgresStore {
    /// Outer admission (bind/lineage here; `consolidate` for the #9018
    /// archive-first helper) already refreshed the durable stop state.
    /// Recheck its shared flag without checking out another connection while
    /// `tx` holds the pool's last available connection.
    pub(super) fn gate_record_stop_in_transaction(&self) -> StoreResult<()> {
        ai_memory_sal::record_stop::gate_flag(&self.record_stop)
    }

    /// #10231 / #10369 — insert the single version-1 backfill row into
    /// `agent_pubkey_history` for a flat-only legacy agent. Requires both
    /// `HistoryBackfillCap` and a validated `BackfillBoundAt` timestamp so no
    /// caller can insert an unvalidated metadata value or local wall-clock
    /// fallback.
    async fn backfill_flat_only_pubkey_version_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        agent_id: &str,
        pubkey_b64: &str,
        proof: &ai_memory_security::identity::pubkey_bind::PossessionProof,
        _backfill_cap: ai_memory_security::identity::pubkey_bind::HistoryBackfillCap,
        bound_at: &ai_memory_security::identity::pubkey_bind::BackfillBoundAt,
    ) -> StoreResult<ai_memory_security::identity::pubkey_bind::LineageKeySync> {
        use ai_memory_security::identity::pubkey_bind::{KeyUnchangedSource, LineageKeySync};
        let pg_ra_rt = self.row_attest_runtime();
        if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(tx).await?;
        }
        sqlx::query(
            "INSERT INTO agent_pubkey_history
                (agent_id, version, pubkey_b64, bind_authority, proof_nonce, bound_at, superseded_at)
             VALUES ($1, 1, $2, $3, $4, $5, NULL)",
        )
        .bind(agent_id)
        .bind(pubkey_b64)
        .bind(proof.authority().as_str())
        .bind(proof.nonce_b64())
        .bind(bound_at.as_str())
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err("backfill flat-only agent pubkey version", e))?;
        if let Some(ref rt) = pg_ra_rt
            && let Some(new_row) = super::row_attest_pg_helpers::read_pg_row_by_text_int_pk_in_tx(
                tx,
                super::row_attest_pg_helpers::TABLE_AGENT_PUBKEY_HISTORY,
                agent_id,
                1,
            )
            .await?
        {
            Self::attest_pg_row_upsert_in_tx(
                rt,
                tx,
                super::row_attest_pg_helpers::TABLE_AGENT_PUBKEY_HISTORY,
                None,
                &new_row,
            )
            .await?;
        }
        Ok(LineageKeySync::KeyUnchanged(
            KeyUnchangedSource::FlatOnlyBackfill,
        ))
    }

    /// Append the next key version in `tx`. Same-open-key returns
    /// `LineageKeySync::KeyUnchanged` without writing; flat-only same-key
    /// backfills one history row and returns `KeyUnchanged(FlatOnlyBackfill)`
    /// without authorizing an `_agents` rewrite (#10231); every distinct
    /// transition closes the open row and appends a dense version.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn append_pubkey_version_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        agent_id: &str,
        pubkey_b64: &str,
        flat_pubkey_b64: Option<&str>,
        flat_bound_at: Option<&serde_json::Value>,
        agent_created_at: Option<&str>,
        proof: &ai_memory_security::identity::pubkey_bind::PossessionProof,
        now: &str,
    ) -> StoreResult<ai_memory_security::identity::pubkey_bind::LineageKeySync> {
        use ai_memory_security::identity::pubkey_bind::{
            BackfillBoundAt, BindAuthorization, KeyUnchangedSource, LineageKeySync,
        };
        self.gate_record_stop_in_transaction()?;
        let latest: Option<(i64, String, String, Option<String>)> = sqlx::query_as(
            "SELECT version, pubkey_b64, bound_at, superseded_at FROM agent_pubkey_history
             WHERE agent_id = $1 ORDER BY version DESC LIMIT 1",
        )
        .bind(agent_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| to_store_err("read latest agent pubkey version", e))?;
        let write_cap = match proof
            .authorize_storage_state_with_cause(
                agent_id,
                pubkey_b64,
                flat_pubkey_b64,
                latest
                    .as_ref()
                    .map(|(_, key, _, superseded)| (key.as_str(), superseded.is_none())),
            )
            .map_err(|(_err, cause)| StoreError::PermissionDenied {
                action: ai_memory_core::models::layer_consts::BIND_AGENT_PUBKEY_ACTION.to_string(),
                target: agent_id.to_string(),
                reason: cause.audit_reason().to_string(),
            })? {
            BindAuthorization::AlreadyBound => {
                return Ok(LineageKeySync::KeyUnchanged(
                    KeyUnchangedSource::AuthorizedAlreadyBound,
                ));
            }
            BindAuthorization::BackfillHistoryOnly(backfill_cap) => {
                // #10231 / #10369 / #10370: validate `pubkey_bound_at` (or fall
                // back to `_agents.created_at` when absent, matching v97) via
                // the shared `BackfillBoundAt` type and backfill without
                // touching `_agents` or `memory_revisions`.
                let bound_at = BackfillBoundAt::resolve(flat_bound_at, agent_created_at, now)
                    .map_err(|err| StoreError::IntegrityFailed {
                        detail: err.to_string(),
                    })?;
                return self
                    .backfill_flat_only_pubkey_version_tx(
                        tx,
                        agent_id,
                        pubkey_b64,
                        proof,
                        backfill_cap,
                        &bound_at,
                    )
                    .await;
            }
            BindAuthorization::WriteRequired(cap) => cap,
        };
        let prior: Vec<(String,)> =
            sqlx::query_as("SELECT pubkey_b64 FROM agent_pubkey_history WHERE agent_id = $1")
                .bind(agent_id)
                .fetch_all(&mut **tx)
                .await
                .map_err(|e| to_store_err("read agent pubkey history for reuse check", e))?;
        let reused = ai_memory_security::identity::keypair::canonical_history_contains(
            pubkey_b64,
            prior.iter().map(|row| row.0.as_str()),
        )
        .map_err(|e| StoreError::IntegrityFailed {
            detail: e.to_string(),
        })?;
        if reused {
            if latest
                .as_ref()
                .is_some_and(|(_, live, _, end)| end.is_none() && live == pubkey_b64)
            {
                if flat_pubkey_b64 == Some(pubkey_b64) {
                    return Ok(LineageKeySync::KeyUnchanged(
                        KeyUnchangedSource::HistoryReuseDefenseInDepth,
                    ));
                }
                return Ok(LineageKeySync::KeyWritten(write_cap));
            }
            return Err(StoreError::InvalidInput {
                detail: "refusing to reactivate a superseded or revoked agent pubkey".to_string(),
            });
        }
        if let Some((_, _, bound_at, superseded_at)) = latest.as_ref() {
            ai_memory_sal::sal_types::validate_agent_pubkey_transition_time(
                bound_at,
                superseded_at.as_deref(),
                now,
            )
            .map_err(|error| StoreError::InvalidInput {
                detail: format!("refusing non-monotonic pubkey history transition: {error}"),
            })?;
        }
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_pkh = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(tx).await?;
            super::row_attest_pg_helpers::read_pg_rows_by_col_eq_in_tx(
                tx,
                super::row_attest_pg_helpers::TABLE_AGENT_PUBKEY_HISTORY,
                "agent_id",
                agent_id,
            )
            .await?
        } else {
            Vec::new()
        };
        if latest
            .as_ref()
            .is_some_and(|(_, _, _, superseded)| superseded.is_none())
        {
            sqlx::query(
                "UPDATE agent_pubkey_history SET superseded_at = $2
                 WHERE agent_id = $1 AND superseded_at IS NULL",
            )
            .bind(agent_id)
            .bind(now)
            .execute(&mut **tx)
            .await
            .map_err(|e| to_store_err("supersede agent pubkey version", e))?;
        }
        let (next,): (i64,) = sqlx::query_as(
            "SELECT COALESCE(MAX(version), 0) + 1 FROM agent_pubkey_history WHERE agent_id = $1",
        )
        .bind(agent_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| to_store_err("next agent pubkey version", e))?;
        sqlx::query(
            "INSERT INTO agent_pubkey_history
                (agent_id, version, pubkey_b64, bind_authority, proof_nonce, bound_at, superseded_at)
             VALUES ($1, $2, $3, $4, $5, $6, NULL)",
        )
        .bind(agent_id)
        .bind(next)
        .bind(pubkey_b64)
        .bind(proof.authority().as_str())
        .bind(proof.nonce_b64())
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err("append agent pubkey version", e))?;
        if let Some(ref rt) = pg_ra_rt {
            let new_pkh = super::row_attest_pg_helpers::read_pg_rows_by_col_eq_in_tx(
                tx,
                super::row_attest_pg_helpers::TABLE_AGENT_PUBKEY_HISTORY,
                "agent_id",
                agent_id,
            )
            .await?;
            super::row_attest_pg_helpers::attest_pg_diff_in_tx(
                rt,
                tx,
                super::row_attest_pg_helpers::TABLE_AGENT_PUBKEY_HISTORY,
                ra_old_pkh,
                new_pkh,
            )
            .await?;
        }
        Ok(LineageKeySync::KeyWritten(write_cap))
    }
}

#[cfg(test)]
mod tests {
    use super::super::PostgresStore;
    use ai_memory_sal::MemoryStoreIdentity;
    use ai_memory_sal::{CallerContext, PoolConfig};

    #[tokio::test]
    async fn history_write_gate_does_not_reacquire_exhausted_pool_3464() {
        // Self-skip without a cluster, the way every sibling pg cell does
        // (`bootstrap_ddl.rs`, `tx_retry.rs`): an `expect` here made the
        // whole `sal,sal-postgres` lib suite RED on any host without the env.
        let Ok(admin_url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
            assert!(
                std::env::var("AI_MEMORY_TEST_PG_ISOLATE").is_err()
                    && std::env::var("TIER").ok().as_deref() != Some("enterprise-fed"),
                "AI_MEMORY_TEST_POSTGRES_URL must be set under TIER=enterprise-fed / AI_MEMORY_TEST_PG_ISOLATE"
            );
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let db_name = format!("aim_pkh_10109_{}", uuid::Uuid::new_v4().simple());
        let admin_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&admin_url)
            .await
            .expect("admin PG connect");
        sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
            .execute(&admin_pool)
            .await
            .expect("create scratch DB");
        let scratch_url = {
            let (base, query) = admin_url
                .split_once('?')
                .map_or((admin_url.as_str(), ""), |(b, q)| (b, q));
            let prefix = base.rsplit_once('/').map_or(base, |(p, _)| p);
            if query.is_empty() {
                format!("{prefix}/{db_name}")
            } else {
                format!("{prefix}/{db_name}?{query}")
            }
        };
        let setup_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&scratch_url)
            .await
            .expect("connect scratch DB");
        for ext in ["age", "vector"] {
            let _ = sqlx::query(&format!("CREATE EXTENSION IF NOT EXISTS {ext}"))
                .execute(&setup_pool)
                .await;
        }
        setup_pool.close().await;
        let store = PostgresStore::connect(&scratch_url).await.expect("store");
        let agent = format!("ai:pool-gate-{}", uuid::Uuid::new_v4());
        let ctx = CallerContext::for_admin(&agent);
        let registered_at = chrono::Utc::now().to_rfc3339();
        store
            .register_agent(
                &ctx,
                &ai_memory_core::models::AgentRegistration {
                    agent_id: agent.clone(),
                    agent_type: "ai:generic".to_string(),
                    capabilities: Vec::new(),
                    registered_at: registered_at.clone(),
                    last_seen_at: registered_at,
                },
            )
            .await
            .expect("register");
        let key = ai_memory_security::identity::keypair::generate(&agent).expect("key");
        let proof = ai_memory_sal::prove_possession_via_store(
            &store,
            &ctx,
            &agent,
            key.private.as_ref().expect("private"),
        )
        .await
        .expect("possession");
        // Exhaust a supported pool after initialization. Schema initialization
        // itself needs more than one connection; that is outside this test.
        let mut occupied = Vec::new();
        for _ in 1..PoolConfig::default().max_connections {
            occupied.push(store.pool.acquire().await.expect("occupy spare connection"));
        }
        let mut tx = store.pool.begin().await.expect("occupy final connection");
        // Reproduce a TTL expiring while the outer operation waited for its
        // transaction. A second pool checkout would wait until acquire timeout.
        tokio::time::sleep(std::time::Duration::from_millis(
            super::super::RECORD_STOP_REFRESH_TTL_MS,
        ))
        .await;
        assert!(
            super::super::record_stop_refresh_now_ms() >= super::super::RECORD_STOP_REFRESH_TTL_MS
        );
        store
            .record_stop_refreshed_ms
            .store(0, std::sync::atomic::Ordering::Release);
        let stamp = chrono::Utc::now().to_rfc3339();
        let public = key.public_base64();
        let auth = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            store.append_pubkey_version_tx(
                &mut tx, &agent, &public, None, None, None, &proof, &stamp,
            ),
        )
        .await
        .expect("history write must not check out another pool connection")
        .expect("history append");
        assert!(matches!(
            auth,
            ai_memory_security::identity::pubkey_bind::LineageKeySync::KeyWritten(_)
        ));
        store
            .record_stop
            .engage(&agent, ai_memory_sal::record_stop::SCOPE_RECORD_PLANE);
        let refused = store
            .append_pubkey_version_tx(
                &mut tx,
                &agent,
                &public,
                Some(&public),
                None,
                None,
                &proof,
                &stamp,
            )
            .await;
        assert!(
            matches!(refused, Err(ai_memory_sal::StoreError::Stopped { .. })),
            "cached stop must still block the write"
        );
        tx.rollback()
            .await
            .expect("rollback isolated history probe");
        drop(occupied);
        store.pool.close().await;
        let _ = sqlx::query(&format!(
            "DROP DATABASE IF EXISTS \"{db_name}\" WITH (FORCE)"
        ))
        .execute(&admin_pool)
        .await;
        admin_pool.close().await;
    }

    /// #10109 r1 item 3: prove on live PostgreSQL that BOTH same-key HTTP
    /// rebind (`PossessionProof`) and same-key lineage genesis
    /// (`LineageSuccession`) are decided upfront by the primary
    /// `authorize_storage_state` gate (`KeyUnchangedSource::AuthorizedAlreadyBound`)
    /// rather than masked by the inner history-reuse defence-in-depth check.
    #[tokio::test]
    async fn append_pubkey_version_tx_same_key_decided_by_authorize_layer_10109() {
        use ai_memory_security::identity::pubkey_bind::{
            KeyUnchangedSource, LineageKeySync, PossessionProof,
        };

        let Ok(admin_url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
            assert!(
                std::env::var("AI_MEMORY_TEST_PG_ISOLATE").is_err()
                    && std::env::var("TIER").ok().as_deref() != Some("enterprise-fed"),
                "AI_MEMORY_TEST_POSTGRES_URL must be set under TIER=enterprise-fed / AI_MEMORY_TEST_PG_ISOLATE"
            );
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let db_name = format!("aim_pkh_10109_{}", uuid::Uuid::new_v4().simple());
        let admin_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&admin_url)
            .await
            .expect("admin PG connect");
        sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
            .execute(&admin_pool)
            .await
            .expect("create scratch DB");
        let scratch_url = {
            let (base, query) = admin_url
                .split_once('?')
                .map_or((admin_url.as_str(), ""), |(b, q)| (b, q));
            let prefix = base.rsplit_once('/').map_or(base, |(p, _)| p);
            if query.is_empty() {
                format!("{prefix}/{db_name}")
            } else {
                format!("{prefix}/{db_name}?{query}")
            }
        };
        let setup_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&scratch_url)
            .await
            .expect("connect scratch DB");
        for ext in ["age", "vector"] {
            let _ = sqlx::query(&format!("CREATE EXTENSION IF NOT EXISTS {ext}"))
                .execute(&setup_pool)
                .await;
        }
        setup_pool.close().await;
        let store = PostgresStore::connect(&scratch_url).await.expect("store");
        let agent = format!("ai:pg-auth-layer-10109-{}", uuid::Uuid::new_v4());
        let ctx = CallerContext::for_admin(&agent);
        let registered_at = chrono::Utc::now().to_rfc3339();
        store
            .register_agent(
                &ctx,
                &ai_memory_core::models::AgentRegistration {
                    agent_id: agent.clone(),
                    agent_type: "ai:generic".to_string(),
                    capabilities: Vec::new(),
                    registered_at: registered_at.clone(),
                    last_seen_at: registered_at,
                },
            )
            .await
            .expect("register");
        let key = ai_memory_security::identity::keypair::generate(&agent).expect("key");
        let proof = ai_memory_sal::prove_possession_via_store(
            &store,
            &ctx,
            &agent,
            key.private.as_ref().expect("private"),
        )
        .await
        .expect("possession");
        let public = key.public_base64();
        let stamp = chrono::Utc::now().to_rfc3339();

        let stamp_val = serde_json::Value::String(stamp.clone());
        let mut tx = store.pool.begin().await.expect("begin tx");
        // First bind writes history (KeyWritten).
        let first = store
            .append_pubkey_version_tx(&mut tx, &agent, &public, None, None, None, &proof, &stamp)
            .await
            .expect("first bind");
        assert!(matches!(first, LineageKeySync::KeyWritten(_)));

        // Same-key PossessionProof rebind must be decided by the primary authorize layer.
        let same_rebind = store
            .append_pubkey_version_tx(
                &mut tx,
                &agent,
                &public,
                Some(&public),
                Some(&stamp_val),
                Some(&stamp),
                &proof,
                &stamp,
            )
            .await
            .expect("same-key rebind");
        assert_eq!(
            same_rebind,
            LineageKeySync::KeyUnchanged(KeyUnchangedSource::AuthorizedAlreadyBound),
            "#10109 item 3: same-key rebind must be decided by authorize_storage_state (not inner reuse fallback)"
        );

        // Same-key LineageSuccession (genesis-after-bind) must ALSO be decided by authorize_storage_state.
        let genesis_proof =
            PossessionProof::from_verified_lineage_succession(&agent, &public, &public)
                .expect("lineage proof");
        let same_genesis = store
            .append_pubkey_version_tx(
                &mut tx,
                &agent,
                &public,
                Some(&public),
                Some(&stamp_val),
                Some(&stamp),
                &genesis_proof,
                &stamp,
            )
            .await
            .expect("same-key genesis");
        assert_eq!(
            same_genesis,
            LineageKeySync::KeyUnchanged(KeyUnchangedSource::AuthorizedAlreadyBound),
            "#10196/#10109: same-key genesis must be decided by authorize_storage_state"
        );

        // Same-key GuardianRecovery on open history must ALSO be decided by authorize_storage_state (#10368).
        let recovery_proof =
            PossessionProof::from_verified_guardian_recovery(&agent, &public, &public)
                .expect("recovery proof");
        let same_recovery = store
            .append_pubkey_version_tx(
                &mut tx,
                &agent,
                &public,
                Some(&public),
                Some(&stamp_val),
                Some(&stamp),
                &recovery_proof,
                &stamp,
            )
            .await
            .expect("same-key recovery");
        assert_eq!(
            same_recovery,
            LineageKeySync::KeyUnchanged(KeyUnchangedSource::AuthorizedAlreadyBound),
            "#10368: same-key GuardianRecovery on open history must be AuthorizedAlreadyBound"
        );

        tx.rollback().await.expect("rollback probe tx");
        store.pool.close().await;
        let _ = sqlx::query(&format!(
            "DROP DATABASE IF EXISTS \"{db_name}\" WITH (FORCE)"
        ))
        .execute(&admin_pool)
        .await;
        admin_pool.close().await;
    }

    /// #10231 / #10368 / #10369 / #10370: prove on live PostgreSQL that flat-only
    /// same-key PossessionProof, LineageSuccession, and GuardianRecovery backfill
    /// one history row and return `KeyUnchanged(KeyUnchangedSource::FlatOnlyBackfill)`
    /// with validated `BackfillBoundAt` (canonical metadata or `_agents.created_at`
    /// fallback, failing closed with `StoreError::IntegrityFailed` on bad metadata).
    #[tokio::test]
    async fn append_pubkey_version_tx_flat_only_same_key_returns_backfill_unchanged_10231() {
        use ai_memory_sal::StoreError;
        use ai_memory_security::identity::pubkey_bind::{
            KeyUnchangedSource, LineageKeySync, PossessionProof,
        };

        let Ok(admin_url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
            assert!(
                std::env::var("AI_MEMORY_TEST_PG_ISOLATE").is_err()
                    && std::env::var("TIER").ok().as_deref() != Some("enterprise-fed"),
                "AI_MEMORY_TEST_POSTGRES_URL must be set under TIER=enterprise-fed / AI_MEMORY_TEST_PG_ISOLATE"
            );
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let db_name = format!("aim_pkh_10231_{}", uuid::Uuid::new_v4().simple());
        let admin_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&admin_url)
            .await
            .expect("admin PG connect");
        sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
            .execute(&admin_pool)
            .await
            .expect("create scratch DB");
        let scratch_url = {
            let (base, query) = admin_url
                .split_once('?')
                .map_or((admin_url.as_str(), ""), |(b, q)| (b, q));
            let prefix = base.rsplit_once('/').map_or(base, |(p, _)| p);
            if query.is_empty() {
                format!("{prefix}/{db_name}")
            } else {
                format!("{prefix}/{db_name}?{query}")
            }
        };
        let setup_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&scratch_url)
            .await
            .expect("connect scratch DB for extensions");
        for ext in ["age", "vector"] {
            let _ = sqlx::query(&format!("CREATE EXTENSION IF NOT EXISTS {ext}"))
                .execute(&setup_pool)
                .await;
        }
        setup_pool.close().await;
        let store = PostgresStore::connect(&scratch_url).await.expect("store");
        let agent = format!("ai:pg-flat-backfill-10231-{}", uuid::Uuid::new_v4());
        let ctx = CallerContext::for_admin(&agent);
        let registered_at = chrono::Utc::now().to_rfc3339();
        store
            .register_agent(
                &ctx,
                &ai_memory_core::models::AgentRegistration {
                    agent_id: agent.clone(),
                    agent_type: "ai:generic".to_string(),
                    capabilities: Vec::new(),
                    registered_at: registered_at.clone(),
                    last_seen_at: registered_at,
                },
            )
            .await
            .expect("register");
        let key = ai_memory_security::identity::keypair::generate(&agent).expect("key");
        let proof = ai_memory_sal::prove_possession_via_store(
            &store,
            &ctx,
            &agent,
            key.private.as_ref().expect("private"),
        )
        .await
        .expect("possession");
        let public = key.public_base64();
        let legacy_bound_at = "2026-01-01T00:00:00Z";
        let legacy_bound_at_val = serde_json::json!(legacy_bound_at);
        let legacy_created_at = "2025-06-01T00:00:00+00:00";
        let now = chrono::Utc::now().to_rfc3339();

        // PossessionProof flat-only -> KeyUnchanged(FlatOnlyBackfill), preserves bound_at.
        let mut tx = store.pool.begin().await.expect("begin tx");
        let res = store
            .append_pubkey_version_tx(
                &mut tx,
                &agent,
                &public,
                Some(&public),
                Some(&legacy_bound_at_val),
                Some(legacy_created_at),
                &proof,
                &now,
            )
            .await
            .expect("flat-only PossessionProof backfill");
        assert_eq!(
            res,
            LineageKeySync::KeyUnchanged(KeyUnchangedSource::FlatOnlyBackfill)
        );
        let (v, pk, bound_at): (i64, String, String) = sqlx::query_as(
            "SELECT version, pubkey_b64, bound_at FROM agent_pubkey_history WHERE agent_id = $1",
        )
        .bind(&agent)
        .fetch_one(&mut *tx)
        .await
        .expect("backfilled row");
        assert_eq!(
            (v, pk, bound_at),
            (1, public.clone(), legacy_bound_at.to_string())
        );
        tx.rollback().await.expect("rollback possession tx");

        // LineageSuccession flat-only -> KeyUnchanged(FlatOnlyBackfill), falls back to created_at when meta absent (#10370).
        let mut tx = store.pool.begin().await.expect("begin tx 2");
        let genesis_proof =
            PossessionProof::from_verified_lineage_succession(&agent, &public, &public)
                .expect("lineage proof");
        let res = store
            .append_pubkey_version_tx(
                &mut tx,
                &agent,
                &public,
                Some(&public),
                None,
                Some(legacy_created_at),
                &genesis_proof,
                &now,
            )
            .await
            .expect("flat-only LineageSuccession backfill");
        assert_eq!(
            res,
            LineageKeySync::KeyUnchanged(KeyUnchangedSource::FlatOnlyBackfill)
        );
        let (bound_at_gen,): (String,) =
            sqlx::query_as("SELECT bound_at FROM agent_pubkey_history WHERE agent_id = $1")
                .bind(&agent)
                .fetch_one(&mut *tx)
                .await
                .expect("backfilled genesis row");
        assert_eq!(bound_at_gen, legacy_created_at);
        tx.rollback().await.expect("rollback lineage tx");

        // GuardianRecovery flat-only -> KeyUnchanged(FlatOnlyBackfill) (#10368).
        let mut tx = store.pool.begin().await.expect("begin tx 3");
        let recovery_proof =
            PossessionProof::from_verified_guardian_recovery(&agent, &public, &public)
                .expect("recovery proof");
        let res = store
            .append_pubkey_version_tx(
                &mut tx,
                &agent,
                &public,
                Some(&public),
                Some(&legacy_bound_at_val),
                Some(legacy_created_at),
                &recovery_proof,
                &now,
            )
            .await
            .expect("flat-only GuardianRecovery backfill");
        assert_eq!(
            res,
            LineageKeySync::KeyUnchanged(KeyUnchangedSource::FlatOnlyBackfill)
        );
        tx.rollback().await.expect("rollback recovery tx");

        // Invalid metadata (non-string, malformed, future) -> StoreError::IntegrityFailed (#10369).
        for bad in [
            serde_json::json!(12345),
            serde_json::json!("not-a-timestamp"),
            serde_json::json!("2026-01-01 00:00:00Z"),
            serde_json::json!("2099-01-01T00:00:00Z"),
        ] {
            let mut tx = store.pool.begin().await.expect("begin bad tx");
            let err = store
                .append_pubkey_version_tx(
                    &mut tx,
                    &agent,
                    &public,
                    Some(&public),
                    Some(&bad),
                    Some(legacy_created_at),
                    &proof,
                    &now,
                )
                .await
                .expect_err("invalid pubkey_bound_at must fail closed");
            assert!(
                matches!(err, StoreError::IntegrityFailed { .. }),
                "#10369: expected StoreError::IntegrityFailed for {bad}, got {err:?}"
            );
            tx.rollback().await.expect("rollback bad tx");
        }
        drop(store);
        let _ = sqlx::query(&format!(
            "DROP DATABASE IF EXISTS \"{db_name}\" WITH (FORCE)"
        ))
        .execute(&admin_pool)
        .await;
        admin_pool.close().await;
    }
}
