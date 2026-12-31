// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL SAL parity implementations for `#10830` (`ARCH-02`, `ARCH-03`,
//! `ARCH-05`):
//! - Fleet control-plane ledger + advisory lock (`fleet_control_*`)
//! - Agent-action governance rules + dry-run check (`list_governance_rules`,
//!   `check_agent_action`)
//! - Webhook subscription DLQ listing + event replay (`list_subscription_dlq`,
//!   `list_subscription_events_for_replay`)
//! - Background maintenance sweeps (`prune_confidence_shadow`,
//!   `reset_daily_agent_quotas`, `sweep_transcript_lifecycle`)

use ai_memory_sal::{
    FleetControlLock, SalSubscriptionDlqEntry, SalSubscriptionEventEntry,
    SalSubscriptionReplayResult, SalTranscriptSweepReport,
};
use ai_memory_security::governance::agent_action::{AgentAction, Decision, RuleEngine};
use ai_memory_security::governance::rules_store::{self, Rule};

use super::*;

const CONTROL_DIR_APPLIED: &str = "applied";
const CONTROL_DIR_OUTBOUND: &str = "outbound";

const PG_FLEET_CONTROL_DDL_TABLE: &str = "\
CREATE TABLE IF NOT EXISTS fleet_control_ledger (\
  entry_kind TEXT NOT NULL,\
  entry_id TEXT NOT NULL,\
  direction TEXT NOT NULL,\
  issued_at TEXT NOT NULL,\
  root_namespace TEXT,\
  envelope_json TEXT NOT NULL,\
  recorded_at TEXT NOT NULL,\
  PRIMARY KEY (entry_kind, entry_id, direction)\
)";

const PG_FLEET_CONTROL_DDL_INDEX: &str = "\
CREATE INDEX IF NOT EXISTS idx_fleet_control_ledger_dir_kind_issued \
  ON fleet_control_ledger (direction, entry_kind, issued_at DESC)";

fn is_pg_undefined_table(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db) => db.code().as_deref() == Some("42P01"),
        _ => false,
    }
}

/// Cancel-safe PostgreSQL transaction-scoped advisory lock guard.
pub(super) struct PgFleetControlLock {
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
}

#[async_trait::async_trait]
impl FleetControlLock for PgFleetControlLock {
    async fn release(self: Box<Self>) {
        if let Err(e) = self.tx.rollback().await {
            tracing::warn!(
                error = %e,
                "fleet_control_ledger: pg_advisory_xact_lock rollback failed"
            );
        }
    }
}

impl PostgresStore {
    async fn ensure_fleet_control_ledger_pg(&self) -> StoreResult<()> {
        sqlx::query(PG_FLEET_CONTROL_DDL_TABLE)
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err("ensure fleet_control_ledger table", e))?;
        sqlx::query(PG_FLEET_CONTROL_DDL_INDEX)
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err("ensure fleet_control_ledger index", e))?;
        Ok(())
    }

    pub(super) async fn fleet_control_acquire_lock_inner(
        &self,
        entry_kind: &str,
        entry_id: &str,
    ) -> StoreResult<Option<Box<dyn FleetControlLock>>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("fleet_control_acquire_lock begin", e))?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))")
            .bind(entry_kind)
            .bind(entry_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("fleet_control_acquire_lock", e))?;
        Ok(Some(Box::new(PgFleetControlLock { tx })))
    }

    pub(super) async fn fleet_control_is_applied_inner(
        &self,
        entry_kind: &str,
        entry_id: &str,
    ) -> StoreResult<bool> {
        let res: std::result::Result<Option<(i32,)>, sqlx::Error> = sqlx::query_as(
            "SELECT 1 FROM fleet_control_ledger \
             WHERE entry_kind = $1 AND entry_id = $2 AND direction = $3",
        )
        .bind(entry_kind)
        .bind(entry_id)
        .bind(CONTROL_DIR_APPLIED)
        .fetch_optional(&self.pool)
        .await;
        match res {
            Ok(row) => Ok(row.is_some()),
            Err(ref e) if is_pg_undefined_table(e) => Ok(false),
            Err(e) => Err(to_store_err("fleet_control_is_applied", e)),
        }
    }

    pub(super) async fn fleet_control_record_applied_inner(
        &self,
        entry_kind: &str,
        entry_id: &str,
        issued_at: &str,
        root_namespace: Option<&str>,
        envelope_json: &str,
    ) -> StoreResult<bool> {
        let now = chrono::Utc::now().to_rfc3339();
        let sql = "INSERT INTO fleet_control_ledger \
             (entry_kind, entry_id, direction, issued_at, root_namespace, envelope_json, recorded_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (entry_kind, entry_id, direction) DO NOTHING";
        let res = match sqlx::query(sql)
            .bind(entry_kind)
            .bind(entry_id)
            .bind(CONTROL_DIR_APPLIED)
            .bind(issued_at)
            .bind(root_namespace)
            .bind(envelope_json)
            .bind(&now)
            .execute(&self.pool)
            .await
        {
            Ok(r) => r,
            Err(ref e) if is_pg_undefined_table(e) => {
                self.ensure_fleet_control_ledger_pg().await?;
                sqlx::query(sql)
                    .bind(entry_kind)
                    .bind(entry_id)
                    .bind(CONTROL_DIR_APPLIED)
                    .bind(issued_at)
                    .bind(root_namespace)
                    .bind(envelope_json)
                    .bind(&now)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| to_store_err("fleet_control_record_applied", e))?
            }
            Err(e) => return Err(to_store_err("fleet_control_record_applied", e)),
        };
        Ok(res.rows_affected() == 1)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn fleet_control_record_outbound_inner(
        &self,
        entry_kind: &str,
        entry_id: &str,
        issued_at: &str,
        root_namespace: Option<&str>,
        envelope_json: &str,
        cutoff_rfc3339: &str,
        max_entries: usize,
    ) -> StoreResult<()> {
        let now = chrono::Utc::now().to_rfc3339();
        let sql = "INSERT INTO fleet_control_ledger \
             (entry_kind, entry_id, direction, issued_at, root_namespace, envelope_json, recorded_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (entry_kind, entry_id, direction) DO NOTHING";
        match sqlx::query(sql)
            .bind(entry_kind)
            .bind(entry_id)
            .bind(CONTROL_DIR_OUTBOUND)
            .bind(issued_at)
            .bind(root_namespace)
            .bind(envelope_json)
            .bind(&now)
            .execute(&self.pool)
            .await
        {
            Ok(_) => {}
            Err(ref e) if is_pg_undefined_table(e) => {
                self.ensure_fleet_control_ledger_pg().await?;
                sqlx::query(sql)
                    .bind(entry_kind)
                    .bind(entry_id)
                    .bind(CONTROL_DIR_OUTBOUND)
                    .bind(issued_at)
                    .bind(root_namespace)
                    .bind(envelope_json)
                    .bind(&now)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| to_store_err("fleet_control_record_outbound", e))?;
            }
            Err(e) => return Err(to_store_err("fleet_control_record_outbound", e)),
        }
        let cap = i64::try_from(max_entries).unwrap_or(256);
        sqlx::query(
            "DELETE FROM fleet_control_ledger \
             WHERE entry_kind = $1 AND direction = $2 \
               AND (issued_at < $3 OR entry_id NOT IN ( \
                 SELECT entry_id FROM fleet_control_ledger \
                 WHERE entry_kind = $1 AND direction = $2 \
                 ORDER BY issued_at DESC, recorded_at DESC \
                 LIMIT $4 \
               ))",
        )
        .bind(entry_kind)
        .bind(CONTROL_DIR_OUTBOUND)
        .bind(cutoff_rfc3339)
        .bind(cap)
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err("fleet_control_prune_outbound", e))?;
        Ok(())
    }

    pub(super) async fn fleet_control_recent_outbound_inner(
        &self,
        entry_kind: &str,
        since: Option<&str>,
        cutoff_rfc3339: &str,
        max_entries: usize,
    ) -> StoreResult<Vec<(String, Option<String>)>> {
        let cap = i64::try_from(max_entries).unwrap_or(256);
        let res: std::result::Result<Vec<(String, Option<String>)>, sqlx::Error> =
            if let Some(since_ts) = since {
                sqlx::query_as(
                    "SELECT envelope_json, root_namespace FROM fleet_control_ledger \
                     WHERE entry_kind = $1 AND direction = $2 \
                       AND issued_at >= $3 AND issued_at > $4 \
                     ORDER BY issued_at ASC \
                     LIMIT $5",
                )
                .bind(entry_kind)
                .bind(CONTROL_DIR_OUTBOUND)
                .bind(cutoff_rfc3339)
                .bind(since_ts)
                .bind(cap)
                .fetch_all(&self.pool)
                .await
            } else {
                sqlx::query_as(
                    "SELECT envelope_json, root_namespace FROM fleet_control_ledger \
                     WHERE entry_kind = $1 AND direction = $2 \
                       AND issued_at >= $3 \
                     ORDER BY issued_at ASC \
                     LIMIT $4",
                )
                .bind(entry_kind)
                .bind(CONTROL_DIR_OUTBOUND)
                .bind(cutoff_rfc3339)
                .bind(cap)
                .fetch_all(&self.pool)
                .await
            };
        match res {
            Ok(rows) => Ok(rows),
            Err(ref e) if is_pg_undefined_table(e) => Ok(Vec::new()),
            Err(e) => Err(to_store_err("fleet_control_recent_outbound", e)),
        }
    }

    async fn query_governance_rules_pg(&self, kind: Option<&str>) -> StoreResult<Vec<Rule>> {
        let sql_all = "SELECT id, kind, matcher, severity, reason, namespace, \
                              created_by, created_at, (enabled::text IN ('1', 'true', 't')), \
                              signature, attest_level, COALESCE(pinned, FALSE) \
                       FROM governance_rules ORDER BY id ASC";
        let sql_kind = "SELECT id, kind, matcher, severity, reason, namespace, \
                               created_by, created_at, (enabled::text IN ('1', 'true', 't')), \
                               signature, attest_level, COALESCE(pinned, FALSE) \
                        FROM governance_rules WHERE kind = $1 ORDER BY id ASC";
        type RowTuple = (
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            i64,
            bool,
            Option<Vec<u8>>,
            String,
            bool,
        );
        let res: std::result::Result<Vec<RowTuple>, sqlx::Error> = if let Some(k) = kind {
            sqlx::query_as(sql_kind).bind(k).fetch_all(&self.pool).await
        } else {
            sqlx::query_as(sql_all).fetch_all(&self.pool).await
        };
        let rows = match res {
            Ok(r) => r,
            Err(ref e) if is_pg_undefined_table(e) => {
                // Read paths never execute DDL (`CREATE TABLE`); if `governance_rules`
                // has not been created yet on a pre-migration schema, treat as empty.
                return Ok(Vec::new());
            }
            Err(e) => return Err(to_store_err("list_governance_rules", e)),
        };
        Ok(rows
            .into_iter()
            .map(
                |(
                    id,
                    kind,
                    matcher,
                    severity,
                    reason,
                    namespace,
                    created_by,
                    created_at,
                    enabled,
                    signature,
                    attest_level,
                    pinned,
                )| Rule {
                    id,
                    kind,
                    matcher,
                    severity,
                    reason,
                    namespace,
                    created_by,
                    created_at,
                    enabled,
                    signature,
                    attest_level,
                    pinned,
                },
            )
            .collect())
    }

    pub(super) async fn list_pinned_governance_rules_inner(
        &self,
        namespaces: &[String],
    ) -> StoreResult<Vec<Rule>> {
        let rules = self.query_governance_rules_pg(None).await?;
        Ok(rules
            .into_iter()
            .filter(|r| {
                r.enabled
                    && r.pinned
                    && (r.namespace.is_empty()
                        || r.namespace == "*"
                        || namespaces.iter().any(|ns| ns == &r.namespace))
            })
            .collect())
    }

    /// `#2807` — Idempotently import `governance_rules` rows into PostgreSQL
    /// (`ON CONFLICT (id) DO NOTHING`), preserving `enabled`, `signature`,
    /// `attest_level`, and `pinned` byte-for-byte.
    pub(super) async fn import_governance_rules_inner(
        &self,
        rules: &[Rule],
    ) -> StoreResult<(usize, usize)> {
        self.gate_record_stop().await?;
        if rules.is_empty() {
            return Ok((0, 0));
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("import_governance_rules begin", e))?;
        let mut written = 0usize;
        let mut skipped = 0usize;
        for rule in rules {
            let res = sqlx::query(
                "INSERT INTO governance_rules \
                    (id, kind, matcher, severity, reason, namespace, created_by, \
                     created_at, enabled, signature, attest_level, pinned) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
                 ON CONFLICT (id) DO NOTHING",
            )
            .bind(&rule.id)
            .bind(&rule.kind)
            .bind(&rule.matcher)
            .bind(&rule.severity)
            .bind(&rule.reason)
            .bind(&rule.namespace)
            .bind(&rule.created_by)
            .bind(rule.created_at)
            .bind(rule.enabled)
            .bind(&rule.signature)
            .bind(&rule.attest_level)
            .bind(rule.pinned)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("import_governance_rules insert", e))?;
            if res.rows_affected() > 0 {
                written += 1;
            } else {
                skipped += 1;
            }
        }
        tx.commit()
            .await
            .map_err(|e| to_store_err("import_governance_rules commit", e))?;
        Ok((written, skipped))
    }

    pub(super) async fn list_governance_rules_inner(
        &self,
        kind: Option<&str>,
        enabled_only: bool,
    ) -> StoreResult<Vec<Rule>> {
        let operator_pubkey = rules_store::resolve_operator_pubkey();
        let rules = self.query_governance_rules_pg(kind).await?;
        if enabled_only {
            Ok(rules
                .into_iter()
                .filter(|r| {
                    r.enabled && rules_store::enforced_rule_passes(r, operator_pubkey.as_ref())
                })
                .collect())
        } else {
            Ok(rules)
        }
    }

    pub(super) async fn check_agent_action_inner(
        &self,
        agent_id: &str,
        action: &AgentAction,
    ) -> StoreResult<Decision> {
        let rules = self
            .list_governance_rules_inner(Some(action.kind()), true)
            .await?;
        let decision = RuleEngine::from_rules(rules).evaluate(agent_id, action);
        // `#3818` / `#10830`: match SQLite `audit_emit.rs` — under record-stop
        // (or audit-trail-unavailable / indeterminate gate), suppress the
        // `governance.check` `signed_events` write with counter + WARN and
        // still return the evaluated verdict.
        if let Err(e) = self.gate_record_stop().await {
            ai_memory_security::metrics::inc_governance_check_audit_suppressed();
            tracing::warn!(
                target: ai_memory_security::governance::GOVERNANCE_RULES_TRACE_TARGET,
                agent_id,
                kind = action.kind(),
                error = %e,
                "#3818: governance.check audit row SUPPRESSED on postgres under \
                 record-stop / fail-closed write gate (verdict returned; resume clears)"
            );
            return Ok(decision);
        }
        // Append the `governance.check` signed audit row atomically in PG and
        // emit its `#7241` post-commit audit anchor via `pg_commit_and_emit`.
        let payload = serde_json::json!({
            "agent_id": agent_id,
            "kind": action.kind(),
            "decision": &decision,
        });
        let payload_bytes = serde_json::to_vec(&payload).unwrap_or_default();
        let now = chrono::Utc::now();
        let now_str = now.to_rfc3339();
        let payload_hash = ai_memory_security::signed_events::payload_hash(&payload_bytes);
        let event = ai_memory_security::signed_events::with_daemon_signature(
            payload_hash,
            agent_id.to_string(),
            ai_memory_security::signed_events::event_types::GOVERNANCE_CHECK.to_string(),
            now_str,
            None,
        );
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("check_agent_action audit begin", e))?;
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
                cause_hash: None,
            },
        )
        .await
        .map_err(|e| to_store_err("check_agent_action audit append", e))?;
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("check_agent_action audit commit", e))?;
        Ok(decision)
    }

    pub(super) async fn list_subscription_dlq_inner(
        &self,
        sub_id: Option<&str>,
        limit: usize,
        caller: &str,
        is_admin: bool,
    ) -> StoreResult<Vec<SalSubscriptionDlqEntry>> {
        let cap = i64::try_from(limit.clamp(1, 1_000)).unwrap_or(100);
        type DlqRow = (
            i64,
            String,
            String,
            String,
            String,
            i64,
            String,
            String,
            String,
        );
        let rows: Vec<DlqRow> = match (sub_id, is_admin) {
            (Some(sid), true) => sqlx::query_as(
                "SELECT d.id, d.subscription_id, d.correlation_id, d.event_type, \
                        d.payload::text, d.retry_count::bigint, d.last_error, \
                        to_char(d.first_failed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), \
                        to_char(d.last_failed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') \
                 FROM subscription_dlq d \
                 WHERE d.subscription_id = $1 \
                 ORDER BY d.last_failed_at DESC, d.id DESC \
                 LIMIT $2",
            )
            .bind(sid)
            .bind(cap)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("list_subscription_dlq admin by sub", e))?,
            (None, true) => sqlx::query_as(
                "SELECT d.id, d.subscription_id, d.correlation_id, d.event_type, \
                        d.payload::text, d.retry_count::bigint, d.last_error, \
                        to_char(d.first_failed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), \
                        to_char(d.last_failed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') \
                 FROM subscription_dlq d \
                 ORDER BY d.last_failed_at DESC, d.id DESC \
                 LIMIT $1",
            )
            .bind(cap)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("list_subscription_dlq admin all", e))?,
            (Some(sid), false) => sqlx::query_as(
                "SELECT d.id, d.subscription_id, d.correlation_id, d.event_type, \
                        d.payload::text, d.retry_count::bigint, d.last_error, \
                        to_char(d.first_failed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), \
                        to_char(d.last_failed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') \
                 FROM subscription_dlq d \
                 INNER JOIN subscriptions s ON s.id = d.subscription_id \
                 WHERE d.subscription_id = $1 AND s.created_by = $2 \
                 ORDER BY d.last_failed_at DESC, d.id DESC \
                 LIMIT $3",
            )
            .bind(sid)
            .bind(caller)
            .bind(cap)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("list_subscription_dlq caller by sub", e))?,
            (None, false) => sqlx::query_as(
                "SELECT d.id, d.subscription_id, d.correlation_id, d.event_type, \
                        d.payload::text, d.retry_count::bigint, d.last_error, \
                        to_char(d.first_failed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), \
                        to_char(d.last_failed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') \
                 FROM subscription_dlq d \
                 INNER JOIN subscriptions s ON s.id = d.subscription_id \
                 WHERE s.created_by = $1 \
                 ORDER BY d.last_failed_at DESC, d.id DESC \
                 LIMIT $2",
            )
            .bind(caller)
            .bind(cap)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| to_store_err("list_subscription_dlq caller all", e))?,
        };
        Ok(rows
            .into_iter()
            .map(
                |(
                    id,
                    subscription_id,
                    correlation_id,
                    event_type,
                    payload,
                    retry_count,
                    last_error,
                    first_failed_at,
                    last_failed_at,
                )| SalSubscriptionDlqEntry {
                    id,
                    subscription_id,
                    correlation_id,
                    event_type,
                    payload,
                    retry_count,
                    last_error,
                    first_failed_at,
                    last_failed_at,
                },
            )
            .collect())
    }

    pub(super) async fn list_subscription_events_for_replay_inner(
        &self,
        sub_id: &str,
        since_rfc3339: &str,
        limit: usize,
        caller: &str,
    ) -> StoreResult<SalSubscriptionReplayResult> {
        let owner_opt: Option<(Option<String>,)> =
            sqlx::query_as("SELECT created_by FROM subscriptions WHERE id = $1")
                .bind(sub_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err("list_subscription_events_for_replay owner", e))?;
        let Some((created_by,)) = owner_opt else {
            return Ok(SalSubscriptionReplayResult::NotFound);
        };
        if created_by.as_deref() != Some(caller) {
            return Ok(SalSubscriptionReplayResult::Forbidden);
        }
        let since_dt = chrono::DateTime::parse_from_rfc3339(since_rfc3339)
            .map(|dt| dt.with_timezone(&chrono::Utc))
            .map_err(|e| StoreError::InvalidInput {
                detail: format!("invalid RFC3339 since timestamp: {e}"),
            })?;
        let cap = i64::try_from(limit.clamp(1, 500)).unwrap_or(100);
        let rows: Vec<(i64, String, String, String, String, String, String)> = sqlx::query_as(
            "SELECT id, subscription_id, correlation_id, event_type, payload::text, \
                    to_char(delivered_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), \
                    delivery_status \
             FROM subscription_events \
             WHERE subscription_id = $1 AND delivered_at >= $2 \
             ORDER BY delivered_at ASC, id ASC \
             LIMIT $3",
        )
        .bind(sub_id)
        .bind(since_dt)
        .bind(cap)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("list_subscription_events_for_replay query", e))?;
        Ok(SalSubscriptionReplayResult::Events(
            rows.into_iter()
                .map(
                    |(
                        id,
                        subscription_id,
                        correlation_id,
                        event_type,
                        payload,
                        delivered_at,
                        delivery_status,
                    )| SalSubscriptionEventEntry {
                        id,
                        subscription_id,
                        correlation_id,
                        event_type,
                        payload,
                        delivered_at,
                        delivery_status,
                    },
                )
                .collect(),
        ))
    }

    pub(super) async fn prune_confidence_shadow_inner(
        &self,
        retention_days: i64,
    ) -> StoreResult<usize> {
        self.gate_record_stop().await?;
        if retention_days <= 0 {
            return Ok(0);
        }
        let cutoff = (chrono::Utc::now() - chrono::Duration::days(retention_days)).to_rfc3339();
        let res = sqlx::query(
            "DELETE FROM confidence_shadow_observations \
             WHERE observed_at < $1",
        )
        .bind(&cutoff)
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err("prune_confidence_shadow", e))?;
        Ok(usize::try_from(res.rows_affected()).unwrap_or(usize::MAX))
    }

    pub(super) async fn reset_daily_agent_quotas_inner(&self) -> StoreResult<usize> {
        self.gate_record_stop().await?;
        let now = chrono::Utc::now();
        let today_start = now
            .date_naive()
            .and_hms_opt(0, 0, 0)
            .map_or(now, |dt| dt.and_utc());
        if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("reset_daily_agent_quotas begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let before = row_attest_pg_helpers::read_pg_all_rows_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_AGENT_QUOTAS,
            )
            .await?;
            let res = sqlx::query(
                "UPDATE agent_quotas \
                 SET current_memories_today = 0, \
                     current_links_today = 0, \
                     day_started_at = $1, \
                     updated_at = $2 \
                 WHERE day_started_at < $1",
            )
            .bind(today_start)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err("reset_daily_agent_quotas", e))?;
            if res.rows_affected() > 0 {
                let after = row_attest_pg_helpers::read_pg_all_rows_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_AGENT_QUOTAS,
                )
                .await?;
                row_attest_pg_helpers::attest_pg_diff_in_tx(
                    &rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_AGENT_QUOTAS,
                    before,
                    after,
                )
                .await?;
            }
            tx.commit()
                .await
                .map_err(|e| to_store_err("reset_daily_agent_quotas commit", e))?;
            return Ok(usize::try_from(res.rows_affected()).unwrap_or(usize::MAX));
        }
        let res = sqlx::query(
            "UPDATE agent_quotas \
             SET current_memories_today = 0, \
                 current_links_today = 0, \
                 day_started_at = $1, \
                 updated_at = $2 \
             WHERE day_started_at < $1",
        )
        .bind(today_start)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| to_store_err("reset_daily_agent_quotas", e))?;
        Ok(usize::try_from(res.rows_affected()).unwrap_or(usize::MAX))
    }

    pub(super) async fn sweep_transcript_lifecycle_inner(
        &self,
        cfg: &ai_memory_security::config::TranscriptsConfig,
    ) -> StoreResult<SalTranscriptSweepReport> {
        self.gate_record_stop().await?;
        let now = chrono::Utc::now();
        let mut report = SalTranscriptSweepReport::default();

        // Phase 1: archive live transcripts past their namespace TTL whose
        // linked memories are no longer live.
        let live_namespaces: Vec<(String,)> = sqlx::query_as(
            "SELECT DISTINCT namespace FROM memory_transcripts WHERE archived_at IS NULL",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("sweep_transcript_lifecycle namespaces", e))?;
        let pg_ra_rt = self.row_attest_runtime();
        for (ns,) in live_namespaces {
            let resolved = cfg.resolve(&ns);
            if resolved.default_ttl_secs <= 0 {
                continue;
            }
            let cutoff = now - chrono::Duration::seconds(resolved.default_ttl_secs);
            if let Some(ref rt) = pg_ra_rt {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| to_store_err("sweep_transcript_lifecycle archive begin", e))?;
                Self::mark_tx_row_attest_armed(&mut tx).await?;
                let before = row_attest_pg_helpers::read_pg_rows_by_col_eq_in_tx(
                    &mut tx,
                    row_attest_pg_helpers::TABLE_MEMORY_TRANSCRIPTS,
                    "namespace",
                    &ns,
                )
                .await?;
                let res = sqlx::query(
                    "UPDATE memory_transcripts t \
                     SET archived_at = $1 \
                     WHERE t.namespace = $2 \
                       AND t.archived_at IS NULL \
                       AND t.created_at < $3 \
                       AND NOT EXISTS ( \
                         SELECT 1 FROM memory_transcript_links l \
                         INNER JOIN memories m ON m.id = l.memory_id \
                         WHERE l.transcript_id = t.id \
                           AND (m.expires_at IS NULL OR m.expires_at > $1) \
                       )",
                )
                .bind(now)
                .bind(&ns)
                .bind(cutoff)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("sweep_transcript_lifecycle archive", e))?;
                if res.rows_affected() > 0 {
                    let after = row_attest_pg_helpers::read_pg_rows_by_col_eq_in_tx(
                        &mut tx,
                        row_attest_pg_helpers::TABLE_MEMORY_TRANSCRIPTS,
                        "namespace",
                        &ns,
                    )
                    .await?;
                    row_attest_pg_helpers::attest_pg_diff_in_tx(
                        rt,
                        &mut tx,
                        row_attest_pg_helpers::TABLE_MEMORY_TRANSCRIPTS,
                        before,
                        after,
                    )
                    .await?;
                }
                tx.commit()
                    .await
                    .map_err(|e| to_store_err("sweep_transcript_lifecycle archive commit", e))?;
                report.archived += usize::try_from(res.rows_affected()).unwrap_or(0);
            } else {
                let res = sqlx::query(
                    "UPDATE memory_transcripts t \
                     SET archived_at = $1 \
                     WHERE t.namespace = $2 \
                       AND t.archived_at IS NULL \
                       AND t.created_at < $3 \
                       AND NOT EXISTS ( \
                         SELECT 1 FROM memory_transcript_links l \
                         INNER JOIN memories m ON m.id = l.memory_id \
                         WHERE l.transcript_id = t.id \
                           AND (m.expires_at IS NULL OR m.expires_at > $1) \
                       )",
                )
                .bind(now)
                .bind(&ns)
                .bind(cutoff)
                .execute(&self.pool)
                .await
                .map_err(|e| to_store_err("sweep_transcript_lifecycle archive", e))?;
                report.archived += usize::try_from(res.rows_affected()).unwrap_or(0);
            }
        }

        // Phase 2: prune archived transcripts past their namespace grace window.
        let archived_namespaces: Vec<(String,)> = sqlx::query_as(
            "SELECT DISTINCT namespace FROM memory_transcripts WHERE archived_at IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("sweep_transcript_lifecycle archived namespaces", e))?;
        for (ns,) in archived_namespaces {
            let resolved = cfg.resolve(&ns);
            if resolved.archive_grace_secs <= 0 {
                continue;
            }
            let cutoff = now - chrono::Duration::seconds(resolved.archive_grace_secs);
            if let Some(ref rt) = pg_ra_rt {
                let mut tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| to_store_err("sweep_transcript_lifecycle prune begin", e))?;
                Self::mark_tx_row_attest_armed(&mut tx).await?;
                let before_t = row_attest_pg_helpers::read_pg_rows_by_col_eq_in_tx(
                    &mut tx,
                    row_attest_pg_helpers::TABLE_MEMORY_TRANSCRIPTS,
                    "namespace",
                    &ns,
                )
                .await?;
                let t_ids: Vec<String> = before_t
                    .iter()
                    .filter_map(|r| match r.first() {
                        Some(ai_memory_sal::row_attest::Cell::Text(s)) => Some(s.clone()),
                        _ => None,
                    })
                    .collect();
                let before_tl = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_MEMORY_TRANSCRIPT_LINKS,
                    "transcript_id",
                    &t_ids,
                )
                .await?;
                let res = sqlx::query(
                    "DELETE FROM memory_transcripts \
                     WHERE namespace = $1 \
                       AND archived_at IS NOT NULL \
                       AND archived_at < $2",
                )
                .bind(&ns)
                .bind(cutoff)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("sweep_transcript_lifecycle prune", e))?;
                if res.rows_affected() > 0 {
                    let after_t = row_attest_pg_helpers::read_pg_rows_by_col_eq_in_tx(
                        &mut tx,
                        row_attest_pg_helpers::TABLE_MEMORY_TRANSCRIPTS,
                        "namespace",
                        &ns,
                    )
                    .await?;
                    row_attest_pg_helpers::attest_pg_diff_in_tx(
                        rt,
                        &mut tx,
                        row_attest_pg_helpers::TABLE_MEMORY_TRANSCRIPTS,
                        before_t,
                        after_t,
                    )
                    .await?;
                    let after_tl = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORY_TRANSCRIPT_LINKS,
                        "transcript_id",
                        &t_ids,
                    )
                    .await?;
                    row_attest_pg_helpers::attest_pg_diff_in_tx(
                        rt,
                        &mut tx,
                        ai_memory_sal::row_attest::TABLE_MEMORY_TRANSCRIPT_LINKS,
                        before_tl,
                        after_tl,
                    )
                    .await?;
                }
                tx.commit()
                    .await
                    .map_err(|e| to_store_err("sweep_transcript_lifecycle prune commit", e))?;
                report.pruned += usize::try_from(res.rows_affected()).unwrap_or(0);
            } else {
                let res = sqlx::query(
                    "DELETE FROM memory_transcripts \
                     WHERE namespace = $1 \
                       AND archived_at IS NOT NULL \
                       AND archived_at < $2",
                )
                .bind(&ns)
                .bind(cutoff)
                .execute(&self.pool)
                .await
                .map_err(|e| to_store_err("sweep_transcript_lifecycle prune", e))?;
                report.pruned += usize::try_from(res.rows_affected()).unwrap_or(0);
            }
        }

        Ok(report)
    }
}
