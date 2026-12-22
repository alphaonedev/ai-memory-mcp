// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10813 (v1.1.0, CV-A3 Option B) — PostgreSQL v110 migration and SAL
//! implementation for the content-free append-only `a2a_delivery_events` log.
//!
//! Security & concurrency contract:
//! * `FORCE ROW LEVEL SECURITY` scopes every read/write to `app.agent_id`
//!   (set transaction-locally via `set_config('app.agent_id', $1, true)`).
//! * `a2a_delivery_append_pg` acquires `pg_advisory_xact_lock` before `INSERT`
//!   so commit order matches `BIGINT GENERATED ALWAYS AS IDENTITY` `seq` order
//!   and concurrent MVCC snapshots never skip an uncommitted lower `seq`.
//! * `a2a_delivery_prune_before_pg` sets transaction-local `app.is_admin = 'true'`
//!   for bounded retention sweeps and monotonically advances
//!   `a2a_delivery_meta.min_retained_seq`.

use ai_memory_sal::StoreResult;
use ai_memory_sal::sal_a2a::{
    A2A_DELIVERY_MAX_LIMIT, A2aDeliveryEvent, A2aDeliveryPage, NewA2aDeliveryEvent,
};

use super::{PostgresStore, to_store_err};

/// v110 (#10813): `a2a_delivery_events` (FORCE RLS) + `a2a_delivery_meta`.
const MIGRATION_V110_A2A_DELIVERY_EVENTS: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/postgres/0066_v110_a2a_delivery_events.sql"
));

/// Transaction-scoped advisory lock key serializing `a2a_delivery_events`
/// appends and prunes so `seq` assignment, prune, and commit order stay linearizable.
const APPEND_LOCK_KEY: &str = "ai_memory_a2a_delivery_events_append";
/// SQL acquiring a transaction-scoped advisory lock keyed by hashtext($1).
const SQL_ADVISORY_XACT_LOCK: &str = "SELECT pg_advisory_xact_lock(hashtext($1))";

type DeliveryTuple = (i64, String, String, String, String, String, String);

fn tuple_to_event(t: DeliveryTuple) -> A2aDeliveryEvent {
    A2aDeliveryEvent {
        seq: t.0,
        message_id: t.1,
        task_id: t.2,
        recipient_agent_id: t.3,
        namespace: t.4,
        event_kind: t.5,
        created_at: t.6,
    }
}

/// Apply schema migration v110 on PostgreSQL (idempotent DDL + FORCE RLS).
///
/// # Errors
///
/// Propagates any `sqlx` transaction or DDL error.
pub(super) async fn migrate_v110(pool: &sqlx::PgPool) -> StoreResult<()> {
    debug_assert!(
        MIGRATION_V110_A2A_DELIVERY_EVENTS.contains("FORCE ROW LEVEL SECURITY"),
        "v110 doc twin must enforce FORCE ROW LEVEL SECURITY"
    );
    debug_assert!(
        MIGRATION_V110_A2A_DELIVERY_EVENTS.contains("ON DELETE CASCADE"),
        "v110 doc twin must cascade deletes from a2a_tasks"
    );
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| to_store_err("begin v110 a2a-delivery-events migration tx", e))?;

    sqlx::raw_sql(MIGRATION_V110_A2A_DELIVERY_EVENTS)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err("apply v110 a2a-delivery-events migration", e))?;

    super::record_schema_version(&mut tx, 110).await?;
    tx.commit()
        .await
        .map_err(|e| to_store_err("commit v110 migration", e))?;

    tracing::info!(
        target: super::TRACE_TARGET,
        "schema migration v110 applied (#10813: a2a_delivery_events + FORCE RLS + a2a_delivery_meta)"
    );
    Ok(())
}

impl PostgresStore {
    /// Append one content-free delivery event under an advisory xact lock and
    /// transaction-local `app.agent_id` RLS binding.
    ///
    /// # Errors
    ///
    /// Surfaces record-stop refusals and any SQL failure.
    pub(super) async fn a2a_delivery_append_pg(
        &self,
        event: &NewA2aDeliveryEvent,
    ) -> StoreResult<A2aDeliveryEvent> {
        const CTX: &str = "a2a_delivery_append";
        self.gate_record_stop().await?;
        let mut tx = self.pool.begin().await.map_err(|e| to_store_err(CTX, e))?;
        sqlx::query(SQL_ADVISORY_XACT_LOCK)
            .bind(APPEND_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err(CTX, e))?;
        sqlx::query("SELECT set_config('app.agent_id', $1, true)")
            .bind(&event.recipient_agent_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err(CTX, e))?;
        let kind = event.event_kind.as_str();
        let (seq,): (i64,) = sqlx::query_as(
            "INSERT INTO a2a_delivery_events \
             (message_id, task_id, recipient_agent_id, namespace, event_kind, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             RETURNING seq",
        )
        .bind(&event.message_id)
        .bind(&event.task_id)
        .bind(&event.recipient_agent_id)
        .bind(&event.namespace)
        .bind(kind)
        .bind(&event.created_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| to_store_err(CTX, e))?;
        tx.commit().await.map_err(|e| to_store_err(CTX, e))?;
        Ok(A2aDeliveryEvent {
            seq,
            message_id: event.message_id.clone(),
            task_id: event.task_id.clone(),
            recipient_agent_id: event.recipient_agent_id.clone(),
            namespace: event.namespace.clone(),
            event_kind: kind.to_string(),
            created_at: event.created_at.clone(),
        })
    }

    /// Read the bounded-retention watermark `min_retained_seq`.
    ///
    /// # Errors
    ///
    /// Propagates any SQL failure.
    pub(super) async fn a2a_delivery_min_retained_seq_pg(&self) -> StoreResult<i64> {
        const CTX: &str = "a2a_delivery_min_retained_seq";
        let row: Option<(i64,)> =
            sqlx::query_as(ai_memory_sal::sal_a2a::SQL_SELECT_MIN_RETAINED_SEQ)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err(CTX, e))?;
        Ok(row.map_or(0, |r| r.0))
    }

    /// Replay delivery events for `recipient_agent_id` strictly after
    /// `since_seq` under a transaction-local `app.agent_id` RLS binding.
    ///
    /// # Errors
    ///
    /// Propagates any SQL failure.
    pub(super) async fn a2a_delivery_query_since_pg(
        &self,
        recipient_agent_id: &str,
        since_seq: i64,
        namespace: Option<&str>,
        limit: usize,
    ) -> StoreResult<A2aDeliveryPage> {
        const CTX: &str = "a2a_delivery_query_since";
        let clamped_since = since_seq.max(0);
        let effective_limit = i64::try_from(limit.clamp(1, A2A_DELIVERY_MAX_LIMIT))
            .unwrap_or(i64::try_from(A2A_DELIVERY_MAX_LIMIT).unwrap_or(500));
        let mut tx = self.pool.begin().await.map_err(|e| to_store_err(CTX, e))?;
        sqlx::query("SELECT set_config('app.agent_id', $1, true)")
            .bind(recipient_agent_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err(CTX, e))?;
        let min_retained_seq: i64 =
            sqlx::query_as::<_, (i64,)>(ai_memory_sal::sal_a2a::SQL_SELECT_MIN_RETAINED_SEQ)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| to_store_err(CTX, e))?
                .map_or(0, |r| r.0);
        let lagged = min_retained_seq > 0 && clamped_since < min_retained_seq;
        let rows: Vec<DeliveryTuple> = sqlx::query_as(
            "SELECT seq, message_id, task_id, recipient_agent_id, namespace, event_kind, created_at \
             FROM a2a_delivery_events \
             WHERE recipient_agent_id = $1 \
               AND seq > $2 \
               AND ($3::text IS NULL OR namespace = $3) \
             ORDER BY seq ASC \
             LIMIT $4",
        )
        .bind(recipient_agent_id)
        .bind(clamped_since)
        .bind(namespace)
        .bind(effective_limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| to_store_err(CTX, e))?;
        tx.commit().await.map_err(|e| to_store_err(CTX, e))?;
        Ok(A2aDeliveryPage {
            events: rows.into_iter().map(tuple_to_event).collect(),
            min_retained_seq,
            lagged,
        })
    }

    /// Delete delivery events with `seq < cutoff_seq` and advance
    /// `a2a_delivery_meta.min_retained_seq` monotonically to at least `cutoff_seq`.
    ///
    /// # Errors
    ///
    /// Surfaces record-stop refusals and any SQL failure.
    pub(super) async fn a2a_delivery_prune_before_pg(&self, cutoff_seq: i64) -> StoreResult<usize> {
        const CTX: &str = "a2a_delivery_prune_before";
        self.gate_record_stop().await?;
        let cutoff = cutoff_seq.max(0);
        let mut tx = self.pool.begin().await.map_err(|e| to_store_err(CTX, e))?;
        sqlx::query(SQL_ADVISORY_XACT_LOCK)
            .bind(APPEND_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err(CTX, e))?;
        sqlx::query("SELECT set_config('app.is_admin', 'true', true)")
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err(CTX, e))?;
        let res = sqlx::query("DELETE FROM a2a_delivery_events WHERE seq < $1")
            .bind(cutoff)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err(CTX, e))?;
        sqlx::query(
            "INSERT INTO a2a_delivery_meta (singleton, min_retained_seq) VALUES (1, $1) \
             ON CONFLICT (singleton) DO UPDATE SET \
                 min_retained_seq = GREATEST(a2a_delivery_meta.min_retained_seq, EXCLUDED.min_retained_seq)",
        )
        .bind(cutoff)
        .execute(&mut *tx)
        .await
        .map_err(|e| to_store_err(CTX, e))?;
        tx.commit().await.map_err(|e| to_store_err(CTX, e))?;
        Ok(usize::try_from(res.rows_affected()).unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_ddl_enforces_rls_cascade_and_content_free_shape() {
        assert!(MIGRATION_V110_A2A_DELIVERY_EVENTS.contains("GENERATED ALWAYS AS IDENTITY"));
        assert!(MIGRATION_V110_A2A_DELIVERY_EVENTS.contains("ON DELETE CASCADE"));
        assert!(MIGRATION_V110_A2A_DELIVERY_EVENTS.contains("ENABLE ROW LEVEL SECURITY"));
        assert!(MIGRATION_V110_A2A_DELIVERY_EVENTS.contains("FORCE ROW LEVEL SECURITY"));
        assert!(MIGRATION_V110_A2A_DELIVERY_EVENTS.contains("app.agent_id"));
        assert!(MIGRATION_V110_A2A_DELIVERY_EVENTS.contains("a2a_delivery_meta"));
        assert!(MIGRATION_V110_A2A_DELIVERY_EVENTS.contains("trg_a2a_delivery_events_no_update"));
        let create_body = MIGRATION_V110_A2A_DELIVERY_EVENTS
            .split("CREATE TABLE IF NOT EXISTS a2a_delivery_events (")
            .nth(1)
            .and_then(|s| s.split(");").next())
            .expect("a2a_delivery_events CREATE TABLE body");
        assert!(!create_body.contains("payload"));
        assert!(!create_body.contains("content"));
        assert!(!create_body.contains("title"));
        assert!(!create_body.contains("body"));
    }
}
