// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Transactional schema-v97 key-history mutations.

use super::{PostgresStore, StoreError, StoreResult, to_store_err};

impl PostgresStore {
    /// Outer bind/lineage admission already refreshed the durable stop state.
    /// Recheck its shared flag without checking out another connection while
    /// `tx` holds the pool's last available connection.
    fn gate_record_stop_in_transaction(&self) -> StoreResult<()> {
        crate::store::record_stop::gate_flag(&self.record_stop)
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
        flat_bound_at: Option<&str>,
        proof: &crate::identity::pubkey_bind::PossessionProof,
        now: &str,
    ) -> StoreResult<crate::identity::pubkey_bind::LineageKeySync> {
        use crate::identity::pubkey_bind::{BindAuthorization, KeyUnchangedSource, LineageKeySync};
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
                action: crate::handlers::BIND_AGENT_PUBKEY_ACTION.to_string(),
                target: agent_id.to_string(),
                reason: cause.audit_reason().to_string(),
            })? {
            BindAuthorization::AlreadyBound => {
                return Ok(LineageKeySync::KeyUnchanged(
                    KeyUnchangedSource::AuthorizedAlreadyBound,
                ));
            }
            BindAuthorization::BackfillHistoryOnly(_backfill_cap) => {
                // #10231: flat-only legacy agent — insert the single version-1
                // history row preserving recorded `pubkey_bound_at` (when
                // present) and return `KeyUnchanged(FlatOnlyBackfill)` so
                // callers leave `_agents` and `memory_revisions` untouched.
                let bound_at = flat_bound_at.filter(|s| !s.is_empty()).unwrap_or(now);
                sqlx::query(
                    "INSERT INTO agent_pubkey_history
                        (agent_id, version, pubkey_b64, bind_authority, proof_nonce, bound_at, superseded_at)
                     VALUES ($1, 1, $2, $3, $4, $5, NULL)",
                )
                .bind(agent_id)
                .bind(pubkey_b64)
                .bind(proof.authority().as_str())
                .bind(proof.nonce_b64())
                .bind(bound_at)
                .execute(&mut **tx)
                .await
                .map_err(|e| to_store_err("backfill flat-only agent pubkey version", e))?;
                return Ok(LineageKeySync::KeyUnchanged(
                    KeyUnchangedSource::FlatOnlyBackfill,
                ));
            }
            BindAuthorization::WriteRequired(cap) => cap,
        };
        let prior: Vec<(String,)> =
            sqlx::query_as("SELECT pubkey_b64 FROM agent_pubkey_history WHERE agent_id = $1")
                .bind(agent_id)
                .fetch_all(&mut **tx)
                .await
                .map_err(|e| to_store_err("read agent pubkey history for reuse check", e))?;
        let reused = crate::identity::keypair::canonical_history_contains(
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
            crate::storage::validate_agent_pubkey_transition_time(
                bound_at,
                superseded_at.as_deref(),
                now,
            )
            .map_err(|error| StoreError::InvalidInput {
                detail: format!("refusing non-monotonic pubkey history transition: {error}"),
            })?;
        }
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
        Ok(LineageKeySync::KeyWritten(write_cap))
    }
}

#[cfg(test)]
mod tests {
    use super::super::PostgresStore;
    use crate::store::{CallerContext, MemoryStore as _, PoolConfig};

    #[tokio::test]
    async fn history_write_gate_does_not_reacquire_exhausted_pool_3464() {
        // Self-skip without a cluster, the way every sibling pg cell does
        // (`bootstrap_ddl.rs`, `tx_retry.rs`): an `expect` here made the
        // whole `sal,sal-postgres` lib suite RED on any host without the env.
        let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("store");
        let agent = format!("ai:pool-gate-{}", uuid::Uuid::new_v4());
        let ctx = CallerContext::for_admin(&agent);
        let registered_at = chrono::Utc::now().to_rfc3339();
        store
            .register_agent(
                &ctx,
                &crate::models::AgentRegistration {
                    agent_id: agent.clone(),
                    agent_type: "ai:generic".to_string(),
                    capabilities: Vec::new(),
                    registered_at: registered_at.clone(),
                    last_seen_at: registered_at,
                },
            )
            .await
            .expect("register");
        let key = crate::identity::keypair::generate(&agent).expect("key");
        let proof = crate::store::prove_possession_via_store(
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
            store.append_pubkey_version_tx(&mut tx, &agent, &public, None, None, &proof, &stamp),
        )
        .await
        .expect("history write must not check out another pool connection")
        .expect("history append");
        assert!(matches!(
            auth,
            crate::identity::pubkey_bind::LineageKeySync::KeyWritten(_)
        ));
        store
            .record_stop
            .engage(&agent, crate::store::record_stop::SCOPE_RECORD_PLANE);
        let refused = store
            .append_pubkey_version_tx(
                &mut tx,
                &agent,
                &public,
                Some(&public),
                None,
                &proof,
                &stamp,
            )
            .await;
        assert!(
            matches!(refused, Err(crate::store::StoreError::Stopped { .. })),
            "cached stop must still block the write"
        );
        tx.rollback()
            .await
            .expect("rollback isolated history probe");
    }

    /// #10109 r1 item 3: prove on live PostgreSQL that BOTH same-key HTTP
    /// rebind (`PossessionProof`) and same-key lineage genesis
    /// (`LineageSuccession`) are decided upfront by the primary
    /// `authorize_storage_state` gate (`KeyUnchangedSource::AuthorizedAlreadyBound`)
    /// rather than masked by the inner history-reuse defence-in-depth check.
    #[tokio::test]
    async fn append_pubkey_version_tx_same_key_decided_by_authorize_layer_10109() {
        use crate::identity::pubkey_bind::{KeyUnchangedSource, LineageKeySync, PossessionProof};

        let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("store");
        let agent = format!("ai:pg-auth-layer-10109-{}", uuid::Uuid::new_v4());
        let ctx = CallerContext::for_admin(&agent);
        let registered_at = chrono::Utc::now().to_rfc3339();
        store
            .register_agent(
                &ctx,
                &crate::models::AgentRegistration {
                    agent_id: agent.clone(),
                    agent_type: "ai:generic".to_string(),
                    capabilities: Vec::new(),
                    registered_at: registered_at.clone(),
                    last_seen_at: registered_at,
                },
            )
            .await
            .expect("register");
        let key = crate::identity::keypair::generate(&agent).expect("key");
        let proof = crate::store::prove_possession_via_store(
            &store,
            &ctx,
            &agent,
            key.private.as_ref().expect("private"),
        )
        .await
        .expect("possession");
        let public = key.public_base64();
        let stamp = chrono::Utc::now().to_rfc3339();

        let mut tx = store.pool.begin().await.expect("begin tx");
        // First bind writes history (KeyWritten).
        let first = store
            .append_pubkey_version_tx(&mut tx, &agent, &public, None, None, &proof, &stamp)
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

        tx.rollback().await.expect("rollback probe tx");
    }

    /// #10231: prove on live PostgreSQL that flat-only same-key PossessionProof
    /// and LineageSuccession backfill one history row and return
    /// `KeyUnchanged(KeyUnchangedSource::FlatOnlyBackfill)` without authorizing
    /// an `_agents` rewrite.
    #[tokio::test]
    async fn append_pubkey_version_tx_flat_only_same_key_returns_backfill_unchanged_10231() {
        use crate::identity::pubkey_bind::{KeyUnchangedSource, LineageKeySync, PossessionProof};

        let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("store");
        let agent = format!("ai:pg-flat-backfill-10231-{}", uuid::Uuid::new_v4());
        let ctx = CallerContext::for_admin(&agent);
        let registered_at = chrono::Utc::now().to_rfc3339();
        store
            .register_agent(
                &ctx,
                &crate::models::AgentRegistration {
                    agent_id: agent.clone(),
                    agent_type: "ai:generic".to_string(),
                    capabilities: Vec::new(),
                    registered_at: registered_at.clone(),
                    last_seen_at: registered_at,
                },
            )
            .await
            .expect("register");
        let key = crate::identity::keypair::generate(&agent).expect("key");
        let proof = crate::store::prove_possession_via_store(
            &store,
            &ctx,
            &agent,
            key.private.as_ref().expect("private"),
        )
        .await
        .expect("possession");
        let public = key.public_base64();
        let legacy_bound_at = "2026-01-01T00:00:00Z";
        let now = chrono::Utc::now().to_rfc3339();

        // PossessionProof flat-only -> KeyUnchanged(FlatOnlyBackfill), preserves bound_at.
        let mut tx = store.pool.begin().await.expect("begin tx");
        let res = store
            .append_pubkey_version_tx(
                &mut tx,
                &agent,
                &public,
                Some(&public),
                Some(legacy_bound_at),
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

        // LineageSuccession flat-only -> KeyUnchanged(FlatOnlyBackfill), preserves bound_at.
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
                Some(legacy_bound_at),
                &genesis_proof,
                &now,
            )
            .await
            .expect("flat-only LineageSuccession backfill");
        assert_eq!(
            res,
            LineageKeySync::KeyUnchanged(KeyUnchangedSource::FlatOnlyBackfill)
        );
        tx.rollback().await.expect("rollback lineage tx");
    }
}
