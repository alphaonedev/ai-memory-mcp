// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` (`ARCH-02` / `ARCH-03` / `ARCH-05`) — SQLite SAL parity methods
//! (`MemoryStoreOffload`, fleet-control ledger, governance rules, subscription
//! DLQ/replay, maintenance sweeps, and downcast-free helpers).

use rusqlite::OptionalExtension as _;

use crate::db;
use crate::models::{Memory, Tier};
use crate::store::{
    CallerContext, OffloadDerefResult, OffloadPutRequest, OffloadPutResult,
    SalSubscriptionDlqEntry, SalSubscriptionEventEntry, SalSubscriptionReplayResult,
    SalTranscriptSweepReport, StoreError, StoreResult, UpdatePatch,
};

use super::SqliteStore;
use super::errors::{box_err, write_funnel_err};
use super::owner_gate::assert_caller_owns_for_mutation;

const SQL_SUBSCRIPTION_OWNER_BY_ID: &str =
    "SELECT created_by FROM subscriptions WHERE id = ?1 LIMIT 1";

const SQLITE_DDL_FLEET_CONTROL_LEDGER: &str = "\
CREATE TABLE IF NOT EXISTS fleet_control_ledger ( \
    entry_kind     TEXT NOT NULL, \
    entry_id       TEXT NOT NULL, \
    direction      TEXT NOT NULL, \
    issued_at      TEXT NOT NULL, \
    recorded_at    TEXT NOT NULL, \
    root_namespace TEXT, \
    envelope_json  TEXT NOT NULL, \
    PRIMARY KEY (entry_kind, entry_id, direction) \
); \
CREATE INDEX IF NOT EXISTS idx_fleet_control_outbound \
    ON fleet_control_ledger (entry_kind, direction, recorded_at);";

impl SqliteStore {
    pub(super) async fn get_any_impl(&self, id: &str) -> StoreResult<Option<Memory>> {
        let id = id.to_string();
        self.with_read(move |conn| db::get_any(conn, &id).map_err(box_err))
            .await
    }

    pub(super) async fn update_with_expected_version_impl(
        &self,
        ctx: &CallerContext,
        id: &str,
        patch: UpdatePatch,
        expected_version: Option<i64>,
    ) -> StoreResult<i64> {
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_write(move |conn| {
            let txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            assert_caller_owns_for_mutation(
                conn,
                &ctx,
                &id,
                "update",
                false,
                crate::identity::owner_stamp::funnel::UPDATE,
            )?;
            let is_operator = patch.authority_origin_operator_verified.unwrap_or_else(|| {
                ctx.bypass_visibility || crate::identity::is_admin_agent(&ctx.agent_id)
            });
            let found = db::in_write_txn(conn, || {
                let (found, _) = db::update_with_continuity_fields(
                    conn,
                    &id,
                    patch.title.as_deref(),
                    patch.content.as_deref(),
                    patch.tier.as_ref(),
                    patch.namespace.as_deref(),
                    patch.tags.as_ref(),
                    patch.priority,
                    patch.confidence,
                    patch.expires_at.as_deref(),
                    patch.metadata.as_ref(),
                    patch.source_uri.as_deref(),
                    expected_version,
                    patch.valid_until.as_deref(),
                    patch.authority_origin,
                    patch.falsifiers.as_deref(),
                    is_operator,
                )?;
                if found && let Some(target) = patch.lifecycle_state {
                    db::set_lifecycle_state(conn, &id, target)?;
                }
                Ok(found)
            })
            .map_err(|e| {
                match e.downcast_ref::<crate::storage::InvalidTransition>() {
                    Some(it) => StoreError::InvalidTransition {
                        detail: it.to_string(),
                    },
                    None => write_funnel_err(e),
                }
            })?;
            if !found {
                return Err(StoreError::NotFound { id });
            }
            let version: i64 = conn
                .query_row(
                    "SELECT version FROM memories WHERE id = ?1 LIMIT 1",
                    rusqlite::params![&id],
                    |r| r.get(0),
                )
                .map_err(box_err)?;
            txn.commit().map_err(box_err)?;
            Ok(version)
        })
        .await
    }

    pub(super) async fn forget_returning_ids_impl(
        &self,
        ctx: &CallerContext,
        namespace: Option<&str>,
        pattern: Option<&str>,
        tier: Option<&Tier>,
        archive: bool,
    ) -> StoreResult<Vec<(String, String)>> {
        let ctx = ctx.clone();
        let namespace = namespace.map(str::to_string);
        let pattern = pattern.map(str::to_string);
        let tier = tier.cloned();
        self.with_write(move |conn| {
            let matches = if ctx.bypass_visibility {
                crate::storage::forget_matches(
                    conn,
                    namespace.as_deref(),
                    pattern.as_deref(),
                    tier.as_ref(),
                    usize::MAX,
                )
                .map_err(write_funnel_err)?
            } else {
                crate::storage::forget_matches_for_caller(
                    conn,
                    namespace.as_deref(),
                    pattern.as_deref(),
                    tier.as_ref(),
                    usize::MAX,
                    ctx.effective_principal(),
                )
                .map_err(write_funnel_err)?
            };
            if ctx.bypass_visibility {
                db::forget(
                    conn,
                    namespace.as_deref(),
                    pattern.as_deref(),
                    tier.as_ref(),
                    archive,
                )
                .map_err(write_funnel_err)?;
            } else {
                db::forget_for_caller(
                    conn,
                    namespace.as_deref(),
                    pattern.as_deref(),
                    tier.as_ref(),
                    archive,
                    ctx.effective_principal(),
                )
                .map_err(write_funnel_err)?;
            }
            Ok(matches.into_iter().map(|m| (m.id, m.namespace)).collect())
        })
        .await
    }

    pub(super) async fn taxonomy_namespaces_impl(
        &self,
        prefix: Option<&str>,
    ) -> StoreResult<Vec<(String, i64)>> {
        let prefix = prefix.map(str::to_string);
        self.with_read(move |conn| {
            let all = db::list_namespaces(conn).map_err(box_err)?;
            Ok(all
                .into_iter()
                .filter(|nc| {
                    prefix
                        .as_deref()
                        .is_none_or(|p| nc.namespace.starts_with(p))
                })
                .map(|nc| (nc.namespace, i64::try_from(nc.count).unwrap_or(i64::MAX)))
                .collect())
        })
        .await
    }

    pub(super) async fn conserve_contradiction_impl(
        &self,
        loser_id: &str,
        winner_id: &str,
        _confidence: Option<f64>,
    ) -> StoreResult<bool> {
        let loser_id = loser_id.to_string();
        let winner_id = winner_id.to_string();
        self.with_write(move |conn| {
            let Some(loser) = db::get(conn, &loser_id).map_err(box_err)? else {
                return Ok(false);
            };
            crate::storage::conserve_contradiction(conn, &loser, &winner_id, None)
                .map_err(write_funnel_err)?;
            Ok(true)
        })
        .await
    }

    pub(super) async fn cost_execute_query_impl(
        &self,
        query: &crate::cost::CostQuery,
    ) -> StoreResult<crate::cost::CostReport> {
        let query = query.clone();
        self.with_read(move |conn| {
            crate::storage::cost_sqlite::execute_query_sqlite(conn, &query).map_err(box_err)
        })
        .await
    }

    pub(super) async fn cost_lineage_rollup_impl(
        &self,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<crate::cost::CostRollup> {
        let root_id = root_id.to_string();
        self.with_read(move |conn| {
            crate::storage::cost_sqlite::lineage_rollup(conn, &root_id, max_depth).map_err(box_err)
        })
        .await
    }

    pub(super) async fn cost_lineage_descendant_ids_impl(
        &self,
        root_id: &str,
        max_depth: usize,
    ) -> StoreResult<Vec<String>> {
        let root_id = root_id.to_string();
        self.with_read(move |conn| {
            let walk =
                crate::storage::lineage_descendants(conn, &root_id, max_depth).map_err(box_err)?;
            let mut ids = Vec::with_capacity(walk.len() + 1);
            ids.push(root_id);
            for node in walk {
                if !ids.contains(&node.id) {
                    ids.push(node.id);
                }
            }
            Ok(ids)
        })
        .await
    }

    pub(super) async fn cost_lineage_nodes_rollup_impl(
        &self,
        root_id: &str,
        node_ids: &[&str],
    ) -> StoreResult<crate::cost::CostRollup> {
        let root_id = root_id.to_string();
        let owned: std::collections::BTreeSet<String> =
            node_ids.iter().map(|s| (*s).to_string()).collect();
        self.with_read(move |conn| {
            ai_memory_security::cost::lineage_nodes_rollup(conn, &root_id, &owned).map_err(box_err)
        })
        .await
    }

    pub(super) async fn refresh_cost_metrics_impl(
        &self,
        metrics: &crate::metrics::Metrics,
        now_unix: i64,
    ) -> StoreResult<()> {
        let _ = metrics;
        self.with_read(move |conn| {
            let _ = ai_memory_security::cost::refresh_metrics_sqlite(conn, now_unix);
            Ok(())
        })
        .await
    }

    pub(super) async fn list_pending_actions_filtered_impl(
        &self,
        status: Option<&str>,
        namespace: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<serde_json::Value>> {
        let status = status.map(str::to_string);
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let rows = db::list_pending_actions(conn, status.as_deref(), limit).map_err(box_err)?;
            let filtered = rows
                .into_iter()
                .filter(|pa| namespace.as_deref().is_none_or(|ns| pa.namespace == ns))
                .map(|pa| serde_json::to_value(pa).map_err(box_err))
                .collect::<StoreResult<Vec<_>>>()?;
            Ok(filtered)
        })
        .await
    }

    pub(super) async fn get_namespace_meta_entry_impl(
        &self,
        namespace: &str,
    ) -> StoreResult<Option<crate::models::NamespaceMetaEntry>> {
        let namespace = namespace.to_string();
        self.with_read(move |conn| db::get_namespace_meta_entry(conn, &namespace).map_err(box_err))
            .await
    }

    pub(super) async fn set_namespace_standard_federated_impl(
        &self,
        actor_for: &(dyn for<'a> Fn(Option<&'a str>) -> Option<String> + Send + Sync),
        namespace: &str,
        standard_id: &str,
        parent: Option<&str>,
    ) -> StoreResult<()> {
        let binding = self
            .with_read({
                let ns = namespace.to_string();
                move |conn| db::namespace_standard_binding(conn, &ns).map_err(box_err)
            })
            .await?;
        let current_owner = match &binding {
            crate::visibility::NamespaceStandardBinding::Resolved(owner) => owner.as_deref(),
            _ => None,
        };
        if actor_for(current_owner).is_none() {
            return Err(StoreError::PermissionDenied {
                action: "set_namespace_standard_federated".to_string(),
                target: namespace.to_string(),
                reason: format!("federated namespace_meta bind refused for {namespace}"),
            });
        }
        let namespace = namespace.to_string();
        let standard_id = standard_id.to_string();
        let parent = parent.map(str::to_string);
        self.with_write(move |conn| {
            db::set_namespace_standard(conn, &namespace, &standard_id, parent.as_deref())
                .map_err(write_funnel_err)
        })
        .await
    }

    pub(super) async fn list_governance_rules_impl(
        &self,
        kind: Option<&str>,
        enabled_only: bool,
    ) -> StoreResult<Vec<crate::governance::rules_store::Rule>> {
        let kind = kind.map(str::to_string);
        self.with_read(move |conn| {
            let operator_pubkey = crate::governance::rules_store::resolve_operator_pubkey();
            let all = crate::governance::rules_store::list(conn).map_err(box_err)?;
            Ok(all
                .into_iter()
                .filter(|r| kind.as_deref().is_none_or(|k| r.kind == k))
                .filter(|r| {
                    !enabled_only
                        || (r.enabled
                            && crate::governance::rules_store::enforced_rule_passes(
                                r,
                                operator_pubkey.as_ref(),
                            ))
                })
                .collect())
        })
        .await
    }

    pub(super) async fn list_pinned_governance_rules_impl(
        &self,
        namespaces: &[String],
    ) -> StoreResult<Vec<crate::governance::rules_store::Rule>> {
        let namespaces = namespaces.to_vec();
        self.with_read(move |conn| {
            crate::governance::rules_store::list_pinned_for_namespaces(conn, &namespaces)
                .map_err(box_err)
        })
        .await
    }

    pub(super) async fn check_agent_action_impl(
        &self,
        agent_id: &str,
        action: &crate::governance::agent_action::AgentAction,
    ) -> StoreResult<crate::governance::agent_action::Decision> {
        let agent_id = agent_id.to_string();
        let action = action.clone();
        self.with_write(move |conn| {
            crate::governance::agent_action::check_agent_action_attributed(
                conn, None, &agent_id, &action,
            )
            .map(|(decision, _)| decision)
            .map_err(box_err)
        })
        .await
    }

    pub(super) async fn list_subscription_dlq_impl(
        &self,
        sub_id: Option<&str>,
        limit: usize,
        caller: &str,
        is_admin: bool,
    ) -> StoreResult<Vec<SalSubscriptionDlqEntry>> {
        let sub_id = sub_id.map(str::to_string);
        let caller = caller.to_string();
        let limit = limit.clamp(1, 1000) as i64;
        self.with_read(move |conn| {
            if let Some(ref sid) = sub_id
                && !is_admin
            {
                let owner: Option<Option<String>> = conn
                    .query_row(SQL_SUBSCRIPTION_OWNER_BY_ID, rusqlite::params![sid], |r| {
                        r.get(0)
                    })
                    .optional()
                    .map_err(box_err)?;
                if let Some(owner) = owner
                    && owner.as_deref() != Some(caller.as_str())
                {
                    return Err(StoreError::PermissionDenied {
                        action: "list_subscription_dlq".to_string(),
                        target: sid.clone(),
                        reason: format!("subscription {sid} is owned by another caller"),
                    });
                }
            }
            let (sql, bind_sub) = match (sub_id.as_deref(), is_admin) {
                (Some(_), _) => (
                    "SELECT id, subscription_id, correlation_id, event_type, payload, \
                            retry_count, last_error, first_failed_at, last_failed_at \
                     FROM subscription_dlq WHERE subscription_id = ?1 \
                     ORDER BY id DESC LIMIT ?2",
                    true,
                ),
                (None, true) => (
                    "SELECT id, subscription_id, correlation_id, event_type, payload, \
                            retry_count, last_error, first_failed_at, last_failed_at \
                     FROM subscription_dlq ORDER BY id DESC LIMIT ?1",
                    false,
                ),
                (None, false) => (
                    "SELECT d.id, d.subscription_id, d.correlation_id, d.event_type, d.payload, \
                            d.retry_count, d.last_error, d.first_failed_at, d.last_failed_at \
                     FROM subscription_dlq d \
                     JOIN subscriptions s ON s.id = d.subscription_id \
                     WHERE s.created_by = ?1 \
                     ORDER BY d.id DESC LIMIT ?2",
                    false,
                ),
            };
            let mut stmt = conn.prepare(sql).map_err(box_err)?;
            let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<SalSubscriptionDlqEntry> {
                Ok(SalSubscriptionDlqEntry {
                    id: r.get(0)?,
                    subscription_id: r.get(1)?,
                    correlation_id: r.get(2)?,
                    event_type: r.get(3)?,
                    payload: r.get(4)?,
                    retry_count: r.get(5)?,
                    last_error: r.get(6)?,
                    first_failed_at: r.get(7)?,
                    last_failed_at: r.get(8)?,
                })
            };
            let rows = if bind_sub {
                stmt.query_map(
                    rusqlite::params![sub_id.as_deref().unwrap_or(""), limit],
                    map_row,
                )
                .map_err(box_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(box_err)?
            } else if is_admin {
                stmt.query_map(rusqlite::params![limit], map_row)
                    .map_err(box_err)?
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(box_err)?
            } else {
                stmt.query_map(rusqlite::params![&caller, limit], map_row)
                    .map_err(box_err)?
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(box_err)?
            };
            Ok(rows)
        })
        .await
    }

    pub(super) async fn list_subscription_events_for_replay_impl(
        &self,
        sub_id: &str,
        since_rfc3339: &str,
        limit: usize,
        caller: &str,
    ) -> StoreResult<SalSubscriptionReplayResult> {
        let sub_id = sub_id.to_string();
        let since_rfc3339 = since_rfc3339.to_string();
        let caller = caller.to_string();
        let limit = limit.clamp(1, 1000) as i64;
        self.with_read(move |conn| {
            let owner: Option<Option<String>> = conn
                .query_row(
                    SQL_SUBSCRIPTION_OWNER_BY_ID,
                    rusqlite::params![&sub_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(box_err)?;
            let Some(owner) = owner else {
                return Ok(SalSubscriptionReplayResult::NotFound);
            };
            if owner.as_deref() != Some(caller.as_str()) {
                return Ok(SalSubscriptionReplayResult::Forbidden);
            }
            let mut stmt = conn
                .prepare(
                    "SELECT id, subscription_id, correlation_id, event_type, payload, \
                            delivered_at, delivery_status \
                     FROM subscription_events \
                     WHERE subscription_id = ?1 AND delivered_at >= ?2 \
                     ORDER BY delivered_at ASC, id ASC LIMIT ?3",
                )
                .map_err(box_err)?;
            let events = stmt
                .query_map(rusqlite::params![&sub_id, &since_rfc3339, limit], |r| {
                    Ok(SalSubscriptionEventEntry {
                        id: r.get(0)?,
                        subscription_id: r.get(1)?,
                        correlation_id: r.get(2)?,
                        event_type: r.get(3)?,
                        payload: r.get(4)?,
                        delivered_at: r.get(5)?,
                        delivery_status: r.get(6)?,
                    })
                })
                .map_err(box_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(box_err)?;
            Ok(SalSubscriptionReplayResult::Events(events))
        })
        .await
    }

    pub(super) async fn prune_confidence_shadow_impl(
        &self,
        retention_days: i64,
    ) -> StoreResult<usize> {
        self.with_write(move |conn| {
            crate::confidence::shadow::gc_observations(conn, retention_days)
                .map_err(write_funnel_err)
        })
        .await
    }

    pub(super) async fn reset_daily_agent_quotas_impl(&self) -> StoreResult<usize> {
        self.with_write(move |conn| crate::quotas::reset_daily(conn).map_err(write_funnel_err))
            .await
    }

    pub(super) async fn sweep_transcript_lifecycle_impl(
        &self,
        cfg: &crate::config::TranscriptsConfig,
    ) -> StoreResult<SalTranscriptSweepReport> {
        self.gate_record_stop()?;
        let cfg = cfg.clone();
        self.with_write(move |conn| {
            let now = chrono::Utc::now();
            let now_str = now.to_rfc3339();
            let mut report = SalTranscriptSweepReport::default();

            let live_namespaces: Vec<String> = {
                let mut stmt = conn
                    .prepare(
                        "SELECT DISTINCT namespace FROM memory_transcripts WHERE archived_at IS NULL",
                    )
                    .map_err(box_err)?;
                stmt.query_map([], |r| r.get::<_, String>(0))
                    .map_err(box_err)?
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(box_err)?
            };
            for ns in live_namespaces {
                let resolved = cfg.resolve(&ns);
                if resolved.default_ttl_secs <= 0 {
                    continue;
                }
                let cutoff = (now - chrono::Duration::seconds(resolved.default_ttl_secs)).to_rfc3339();
                let n = conn
                    .execute(
                        "UPDATE memory_transcripts \
                         SET archived_at = ?1 \
                         WHERE namespace = ?2 \
                           AND archived_at IS NULL \
                           AND created_at < ?3 \
                           AND NOT EXISTS ( \
                             SELECT 1 FROM memory_transcript_links l \
                             INNER JOIN memories m ON m.id = l.memory_id \
                             WHERE l.transcript_id = memory_transcripts.id \
                           )",
                        rusqlite::params![&now_str, &ns, &cutoff],
                    )
                    .map_err(box_err)?;
                report.archived += n;
            }

            let archived_namespaces: Vec<String> = {
                let mut stmt = conn
                    .prepare(
                        "SELECT DISTINCT namespace FROM memory_transcripts WHERE archived_at IS NOT NULL",
                    )
                    .map_err(box_err)?;
                stmt.query_map([], |r| r.get::<_, String>(0))
                    .map_err(box_err)?
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(box_err)?
            };
            for ns in archived_namespaces {
                let resolved = cfg.resolve(&ns);
                if resolved.archive_grace_secs <= 0 {
                    continue;
                }
                let cutoff =
                    (now - chrono::Duration::seconds(resolved.archive_grace_secs)).to_rfc3339();
                let n = conn
                    .execute(
                        "DELETE FROM memory_transcripts \
                         WHERE namespace = ?1 \
                           AND archived_at IS NOT NULL \
                           AND archived_at < ?2",
                        rusqlite::params![&ns, &cutoff],
                    )
                    .map_err(box_err)?;
                report.pruned += n;
            }

            Ok(report)
        })
        .await
    }

    pub(super) async fn fleet_control_is_applied_impl(
        &self,
        entry_kind: &str,
        entry_id: &str,
    ) -> StoreResult<bool> {
        let entry_kind = entry_kind.to_string();
        let entry_id = entry_id.to_string();
        self.with_write(move |conn| {
            conn.execute_batch(SQLITE_DDL_FLEET_CONTROL_LEDGER)
                .map_err(box_err)?;
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM fleet_control_ledger \
                     WHERE entry_kind = ?1 AND entry_id = ?2 AND direction = 'applied'",
                    rusqlite::params![&entry_kind, &entry_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(box_err)?;
            Ok(exists.is_some())
        })
        .await
    }

    pub(super) async fn fleet_control_record_applied_impl(
        &self,
        entry_kind: &str,
        entry_id: &str,
        issued_at: &str,
        root_namespace: Option<&str>,
        envelope_json: &str,
    ) -> StoreResult<bool> {
        let entry_kind = entry_kind.to_string();
        let entry_id = entry_id.to_string();
        let issued_at = issued_at.to_string();
        let root_namespace = root_namespace.map(str::to_string);
        let envelope_json = envelope_json.to_string();
        self.with_write(move |conn| {
            conn.execute_batch(SQLITE_DDL_FLEET_CONTROL_LEDGER)
                .map_err(box_err)?;
            let now = chrono::Utc::now().to_rfc3339();
            let rows = conn
                .execute(
                    "INSERT OR IGNORE INTO fleet_control_ledger \
                     (entry_kind, entry_id, direction, issued_at, recorded_at, root_namespace, envelope_json) \
                     VALUES (?1, ?2, 'applied', ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        &entry_kind,
                        &entry_id,
                        &issued_at,
                        &now,
                        root_namespace.as_deref(),
                        &envelope_json,
                    ],
                )
                .map_err(box_err)?;
            Ok(rows > 0)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn fleet_control_record_outbound_impl(
        &self,
        entry_kind: &str,
        entry_id: &str,
        issued_at: &str,
        root_namespace: Option<&str>,
        envelope_json: &str,
        cutoff_rfc3339: &str,
        max_entries: usize,
    ) -> StoreResult<()> {
        let entry_kind = entry_kind.to_string();
        let entry_id = entry_id.to_string();
        let issued_at = issued_at.to_string();
        let root_namespace = root_namespace.map(str::to_string);
        let envelope_json = envelope_json.to_string();
        let cutoff_rfc3339 = cutoff_rfc3339.to_string();
        let max_entries = i64::try_from(max_entries).unwrap_or(i64::MAX);
        self.with_write(move |conn| {
            conn.execute_batch(SQLITE_DDL_FLEET_CONTROL_LEDGER)
                .map_err(box_err)?;
            let now = chrono::Utc::now().to_rfc3339();
            conn.execute(
                "INSERT OR IGNORE INTO fleet_control_ledger \
                 (entry_kind, entry_id, direction, issued_at, recorded_at, root_namespace, envelope_json) \
                 VALUES (?1, ?2, 'outbound', ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    &entry_kind,
                    &entry_id,
                    &issued_at,
                    &now,
                    root_namespace.as_deref(),
                    &envelope_json,
                ],
            )
            .map_err(box_err)?;
            conn.execute(
                "DELETE FROM fleet_control_ledger \
                 WHERE entry_kind = ?1 AND direction = 'outbound' AND recorded_at < ?2",
                rusqlite::params![&entry_kind, &cutoff_rfc3339],
            )
            .map_err(box_err)?;
            conn.execute(
                "DELETE FROM fleet_control_ledger \
                 WHERE entry_kind = ?1 AND direction = 'outbound' \
                   AND rowid NOT IN ( \
                     SELECT rowid FROM fleet_control_ledger \
                     WHERE entry_kind = ?1 AND direction = 'outbound' \
                     ORDER BY recorded_at DESC LIMIT ?2 \
                   )",
                rusqlite::params![&entry_kind, max_entries],
            )
            .map_err(box_err)?;
            Ok(())
        })
        .await
    }

    pub(super) async fn fleet_control_recent_outbound_impl(
        &self,
        entry_kind: &str,
        since: Option<&str>,
        cutoff_rfc3339: &str,
        max_entries: usize,
    ) -> StoreResult<Vec<(String, Option<String>)>> {
        let entry_kind = entry_kind.to_string();
        let since = since.map(str::to_string);
        let cutoff_rfc3339 = cutoff_rfc3339.to_string();
        let max_entries = i64::try_from(max_entries).unwrap_or(i64::MAX);
        self.with_write(move |conn| {
            conn.execute_batch(SQLITE_DDL_FLEET_CONTROL_LEDGER)
                .map_err(box_err)?;
            let mut stmt = if since.is_some() {
                conn.prepare(
                    "SELECT envelope_json, root_namespace FROM fleet_control_ledger \
                     WHERE entry_kind = ?1 AND direction = 'outbound' \
                       AND recorded_at >= ?2 AND recorded_at > ?3 \
                     ORDER BY recorded_at ASC LIMIT ?4",
                )
            } else {
                conn.prepare(
                    "SELECT envelope_json, root_namespace FROM fleet_control_ledger \
                     WHERE entry_kind = ?1 AND direction = 'outbound' \
                       AND recorded_at >= ?2 \
                     ORDER BY recorded_at ASC LIMIT ?3",
                )
            }
            .map_err(box_err)?;
            let rows = if let Some(ref s) = since {
                stmt.query_map(
                    rusqlite::params![&entry_kind, &cutoff_rfc3339, s, max_entries],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
                )
                .map_err(box_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(box_err)?
            } else {
                stmt.query_map(
                    rusqlite::params![&entry_kind, &cutoff_rfc3339, max_entries],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
                )
                .map_err(box_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(box_err)?
            };
            Ok(rows)
        })
        .await
    }

    pub(super) async fn offload_put_impl(
        &self,
        req: &OffloadPutRequest,
    ) -> StoreResult<OffloadPutResult> {
        self.gate_record_stop()?;
        let req = req.clone();
        self.with_write(move |conn| {
            let limit = req.max_blob_bytes as usize;
            if req.content.len() > limit {
                return Err(StoreError::InvalidInput {
                    detail: format!(
                        "offload content length {} exceeds max_offload_blob_bytes {}",
                        req.content.len(),
                        limit
                    ),
                });
            }
            let ttl_param = match req.ttl_seconds {
                Some(n) => Some(i64::try_from(n).map_err(|_| StoreError::InvalidInput {
                    detail: format!("offload ttl_seconds ({n}) exceeds i64::MAX"),
                })?),
                None => None,
            };
            let write_txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            let tx_res = (|| -> anyhow::Result<()> {
                conn.execute(
                    "INSERT INTO offloaded_blobs
                         (agent_id, namespace, ref_id, content_zstd, content_sha256, stored_at, ttl_seconds, signature_b64)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(agent_id, namespace, ref_id) DO UPDATE SET
                         content_zstd   = excluded.content_zstd,
                         content_sha256 = excluded.content_sha256,
                         stored_at      = excluded.stored_at,
                         ttl_seconds    = excluded.ttl_seconds,
                         signature_b64  = excluded.signature_b64",
                    rusqlite::params![
                        &req.agent_id,
                        &req.namespace,
                        &req.ref_id,
                        &req.content_zstd,
                        &req.content_sha256,
                        req.stored_at,
                        ttl_param,
                        &req.signature_b64,
                    ],
                )?;
                let now_str = chrono::Utc::now().to_rfc3339();
                let payload_hash = crate::signed_events::payload_hash(&req.audit_payload);
                let mut event = crate::signed_events::with_daemon_signature(
                    payload_hash,
                    req.agent_id.clone(),
                    crate::signed_events::event_types::CONTEXT_OFFLOADED.to_string(),
                    now_str,
                    None,
                );
                if !req.signature_b64.is_empty() {
                    use base64::Engine as _;
                    if let Ok(raw) = base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(req.signature_b64.as_bytes())
                    {
                        event.signature = Some(raw);
                        event.attest_level = crate::models::AttestLevel::SelfSigned.as_str().to_string();
                    }
                }
                let anchor = crate::signed_events::append_signed_event_no_tx(conn, &event)?;
                crate::storage::escalation_deferral::defer_audit_anchor(conn, anchor);
                Ok(())
            })();
            match tx_res {
                Ok(()) => write_txn.commit().map_err(box_err)?,
                Err(e) => {
                    write_txn.rollback();
                    return Err(write_funnel_err(e));
                }
            }
            Ok(OffloadPutResult {
                ref_id: req.ref_id,
                content_sha256: req.content_sha256,
                stored_at: req.stored_at,
            })
        })
        .await
    }

    pub(super) async fn offload_deref_impl(
        &self,
        ref_id: &str,
        namespace: &str,
        agent_id: &str,
        verify_keys: &[ed25519_dalek::VerifyingKey],
    ) -> StoreResult<OffloadDerefResult> {
        let ref_id = ref_id.to_string();
        let namespace = namespace.to_string();
        let agent_id = agent_id.to_string();
        let verify_keys = verify_keys.to_vec();
        self.with_write(move |conn| {
            let row: Option<(Vec<u8>, String, i64, String, String, String, Option<i64>)> = conn
                .query_row(
                    "SELECT content_zstd, content_sha256, stored_at, agent_id, namespace, signature_b64, ttl_seconds \
                     FROM offloaded_blobs \
                     WHERE agent_id = ?1 AND namespace = ?2 AND ref_id = ?3",
                    rusqlite::params![&agent_id, &namespace, &ref_id],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                        ))
                    },
                )
                .optional()
                .map_err(box_err)?;
            let Some((blob, stored_sha, stored_at, row_agent, row_ns, signature_b64, ttl_seconds)) =
                row
            else {
                return Err(StoreError::NotFound { id: ref_id });
            };
            let payload_v2 = crate::offload::canonical_payload_v2(
                &ref_id,
                &stored_sha,
                stored_at,
                &row_ns,
                &row_agent,
                ttl_seconds,
            )
            .map_err(box_err)?;
            if !verify_keys.is_empty() {
                if signature_b64.is_empty() {
                    return Err(StoreError::IntegrityFailed {
                        detail: format!("offloaded blob {ref_id} missing signature"),
                    });
                }
                use base64::Engine as _;
                let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(signature_b64.as_bytes())
                    .map_err(|_| StoreError::IntegrityFailed {
                        detail: format!("offloaded blob {ref_id} malformed signature"),
                    })?;
                let v2_ok = crate::identity::verify::verify_strict_with_any_key(
                    &verify_keys,
                    &payload_v2,
                    &sig_bytes,
                )
                .is_some();
                let verified = if v2_ok {
                    true
                } else {
                    let payload_v1 = crate::offload::canonical_payload(
                        &ref_id,
                        &stored_sha,
                        stored_at,
                        &row_ns,
                    )
                    .map_err(box_err)?;
                    crate::identity::verify::verify_strict_with_any_key(
                        &verify_keys,
                        &payload_v1,
                        &sig_bytes,
                    )
                    .is_some()
                };
                if !verified {
                    return Err(StoreError::IntegrityFailed {
                        detail: format!("offloaded blob {ref_id} signature verification failed"),
                    });
                }
            }
            const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
            let bytes = {
                use std::io::Read as _;
                let decoder = zstd::stream::read::Decoder::new(std::io::Cursor::new(&blob))
                    .map_err(|e| StoreError::IntegrityFailed {
                        detail: format!("offloaded blob {ref_id} zstd init failed: {e}"),
                    })?;
                let mut out = Vec::new();
                let cap = (MAX_DECOMPRESSED_BYTES as u64).saturating_add(1);
                decoder
                    .take(cap)
                    .read_to_end(&mut out)
                    .map_err(|e| StoreError::IntegrityFailed {
                        detail: format!("offloaded blob {ref_id} decompression failed: {e}"),
                    })?;
                if out.len() > MAX_DECOMPRESSED_BYTES {
                    return Err(StoreError::IntegrityFailed {
                        detail: format!(
                            "offloaded blob {ref_id} exceeded decompressed limit ({MAX_DECOMPRESSED_BYTES} bytes)"
                        ),
                    });
                }
                out
            };
            let content = String::from_utf8(bytes).map_err(|_| StoreError::IntegrityFailed {
                detail: format!("offloaded blob {ref_id} invalid utf8"),
            })?;
            use sha2::Digest as _;
            let mut hasher = sha2::Sha256::new();
            hasher.update(content.as_bytes());
            let recomputed = hex::encode(hasher.finalize());
            if recomputed != stored_sha {
                return Err(StoreError::IntegrityFailed {
                    detail: format!("offloaded blob {ref_id} sha256 mismatch"),
                });
            }
            // Match `OffloadStore::deref` and PG `offload_deref_inner`: stay
            // live under `record_stop`, and when the record plane is live emit
            // the `context_dereferenced` audit row atomically inside `WriteTxn`.
            if crate::storage::record_stop::gate_storage_conn(conn).is_ok() {
                let write_txn =
                    crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
                let audit_res = (|| -> anyhow::Result<()> {
                    let now_str = chrono::Utc::now().to_rfc3339();
                    let payload_hash = crate::signed_events::payload_hash(&payload_v2);
                    let mut event = crate::signed_events::with_daemon_signature(
                        payload_hash,
                        row_agent.clone(),
                        crate::signed_events::event_types::CONTEXT_DEREFERENCED.to_string(),
                        now_str,
                        None,
                    );
                    if !signature_b64.is_empty() {
                        use base64::Engine as _;
                        if let Ok(raw) = base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(signature_b64.as_bytes())
                        {
                            event.signature = Some(raw);
                            event.attest_level =
                                crate::models::AttestLevel::SelfSigned.as_str().to_string();
                        }
                    }
                    let anchor = crate::signed_events::append_signed_event_no_tx(conn, &event)?;
                    crate::storage::escalation_deferral::defer_audit_anchor(conn, anchor);
                    Ok(())
                })();
                match audit_res {
                    Ok(()) => write_txn.commit().map_err(box_err)?,
                    Err(e) => {
                        write_txn.rollback();
                        return Err(write_funnel_err(e));
                    }
                }
            }
            Ok(OffloadDerefResult {
                content,
                stored_at,
                sha256: stored_sha,
                agent_id: row_agent,
                namespace: row_ns,
                signature_b64,
                ttl_seconds,
            })
        })
        .await
    }

    pub(super) async fn offload_sweep_expired_impl(
        &self,
        now: i64,
        orphan_max_age_secs: i64,
    ) -> StoreResult<usize> {
        self.with_write(move |conn| {
            const SWEEP_MAX_PER_RUN: usize = 1_000;
            let expired = crate::offload::sweep_expired(
                conn,
                now,
                SWEEP_MAX_PER_RUN,
                std::time::Duration::ZERO,
            )
            .map_err(write_funnel_err)?;
            let orphans = crate::offload::sweep_orphans(
                conn,
                now,
                orphan_max_age_secs,
                SWEEP_MAX_PER_RUN,
                std::time::Duration::ZERO,
            )
            .map_err(write_funnel_err)?;
            Ok(expired + orphans)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        ConfidenceSource, LifecycleState, MemoryKind, MemoryLink, MemoryLinkRelation, Tier,
    };
    use crate::store::{
        MemoryStoreCore, MemoryStoreFederation, MemoryStoreGovernance, MemoryStoreIdentity,
        MemoryStoreIntrospectionKg, MemoryStoreOffload,
    };
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    use serde_json::json;
    use sha2::Digest as _;

    fn temp_store() -> (tempfile::TempDir, std::path::PathBuf, SqliteStore) {
        let base = std::env::var_os("TMPDIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let dir = tempfile::tempdir_in(base).expect("disk-backed tempdir");
        let path = dir.path().join("arch_parity.db");
        let store = SqliteStore::open(&path).expect("open sqlite store");
        (dir, path, store)
    }

    fn make_memory(id: &str, ns: &str, title: &str, content: &str, owner: &str) -> Memory {
        let now = chrono::Utc::now().to_rfc3339();
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: id.to_string(),
            tier: Tier::Long,
            namespace: ns.to_string(),
            title: title.to_string(),
            content: content.to_string(),
            tags: vec!["tag1".to_string()],
            priority: 5,
            confidence: 0.9,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({"agent_id": owner}),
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
            lifecycle_state: LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        }
    }

    #[tokio::test]
    async fn core_arch_parity_get_any_update_version_forget_taxonomy_contradiction() {
        let (_dir, _path, store) = temp_store();
        let admin = CallerContext::for_admin("ai:admin");
        let alice = CallerContext::for_agent("ai:alice");
        let bob = CallerContext::for_agent("ai:bob");

        let m1_id = uuid::Uuid::new_v4().to_string();
        let m2_id = uuid::Uuid::new_v4().to_string();
        let m3_id = uuid::Uuid::new_v4().to_string();
        store
            .store(
                &alice,
                &make_memory(&m1_id, "proj/a", "t1", "body one", "ai:alice"),
            )
            .await
            .expect("store m1");
        store
            .store(
                &alice,
                &make_memory(&m2_id, "proj/b", "t2", "body two", "ai:alice"),
            )
            .await
            .expect("store m2");
        store
            .store(
                &bob,
                &make_memory(&m3_id, "other/c", "t3", "body three", "ai:bob"),
            )
            .await
            .expect("store m3");

        // get_any
        assert!(store.get_any(&m1_id).await.expect("get_any").is_some());
        assert!(
            store
                .get_any("00000000-0000-0000-0000-000000000000")
                .await
                .expect("get_any missing")
                .is_none()
        );

        // update_with_expected_version: happy path + lifecycle_state transition
        let patch = UpdatePatch {
            title: Some("t1-updated".to_string()),
            lifecycle_state: Some(LifecycleState::Active),
            ..Default::default()
        };
        let ver = store
            .update_with_expected_version(&alice, &m1_id, patch, Some(1))
            .await
            .expect("update version 1");
        assert!(ver >= 2);

        // Transition to terminal Done, then invalid transition back to Open -> InvalidTransition
        let done_patch = UpdatePatch {
            lifecycle_state: Some(LifecycleState::Done),
            ..Default::default()
        };
        let _ = store
            .update_with_expected_version(&alice, &m1_id, done_patch, None)
            .await
            .expect("mark done");
        let bad_trans = UpdatePatch {
            lifecycle_state: Some(LifecycleState::Open),
            ..Default::default()
        };
        let trans_err = store
            .update_with_expected_version(&alice, &m1_id, bad_trans, None)
            .await
            .expect_err("terminal Done -> Open must fail");
        assert!(matches!(trans_err, StoreError::InvalidTransition { .. }));

        // invalid lifecycle transition (Closed -> Archived? or check NotFound)
        let missing_err = store
            .update_with_expected_version(
                &admin,
                "00000000-0000-0000-0000-000000000000",
                UpdatePatch::default(),
                None,
            )
            .await
            .expect_err("missing id must error");
        assert!(matches!(missing_err, StoreError::NotFound { .. }));

        // taxonomy_namespaces: with and without prefix
        let all_ns = store.taxonomy_namespaces(None).await.expect("all ns");
        assert!(all_ns.len() >= 3);
        let proj_ns = store
            .taxonomy_namespaces(Some("proj/"))
            .await
            .expect("proj ns");
        assert_eq!(proj_ns.len(), 2);

        // conserve_contradiction: missing loser -> false; existing loser -> true
        assert!(
            !store
                .conserve_contradiction("00000000-0000-0000-0000-000000000000", &m1_id, None)
                .await
                .expect("missing loser")
        );
        assert!(
            store
                .conserve_contradiction(&m2_id, &m1_id, Some(0.9))
                .await
                .expect("conserve contradiction")
        );

        // forget_returning_ids: non-admin (bypass_visibility = false)
        let forgotten_alice = store
            .forget_returning_ids(&alice, Some("proj/b"), None, None, true)
            .await
            .expect("forget alice");
        assert_eq!(forgotten_alice.len(), 1);
        assert_eq!(forgotten_alice[0].0, m2_id);

        // forget_returning_ids: admin (bypass_visibility = true)
        let forgotten_admin = store
            .forget_returning_ids(&admin, Some("other/c"), None, None, false)
            .await
            .expect("forget admin");
        assert_eq!(forgotten_admin.len(), 1);
        assert_eq!(forgotten_admin[0].0, m3_id);
    }

    #[tokio::test]
    async fn cost_governance_and_namespace_arch_parity() {
        let (_dir, _path, store) = temp_store();
        let admin = CallerContext::for_admin("ai:admin");

        let root_id = uuid::Uuid::new_v4().to_string();
        let child_id = uuid::Uuid::new_v4().to_string();
        store
            .store(
                &admin,
                &make_memory(&root_id, "cost-ns", "root", "root body", "ai:admin"),
            )
            .await
            .expect("store root");
        store
            .store(
                &admin,
                &make_memory(&child_id, "cost-ns", "child", "child body", "ai:admin"),
            )
            .await
            .expect("store child");
        store
            .link(
                &admin,
                &MemoryLink {
                    source_id: child_id.clone(),
                    target_id: root_id.clone(),
                    relation: MemoryLinkRelation::DerivedFrom,
                    created_at: chrono::Utc::now().to_rfc3339(),
                    valid_from: None,
                    valid_until: None,
                    observed_by: None,
                    signature: None,
                    attest_level: None,
                    source_cid: None,
                    target_cid: None,
                },
            )
            .await
            .expect("link derived_from");

        // cost queries & lineage rollups & metrics
        let report = store
            .cost_execute_query(&crate::cost::CostQuery::AllNamespaces)
            .await
            .expect("cost_execute_query");
        assert_eq!(report.mode, "all_namespaces");

        let rollup = store
            .cost_lineage_rollup(&root_id, 4)
            .await
            .expect("cost_lineage_rollup");
        assert_eq!(rollup.scope_key, root_id);

        let desc = store
            .cost_lineage_descendant_ids(&root_id, 4)
            .await
            .expect("cost_lineage_descendant_ids");
        assert!(desc.contains(&root_id));

        let nodes_rollup = store
            .cost_lineage_nodes_rollup(&root_id, &[root_id.as_str(), child_id.as_str()])
            .await
            .expect("cost_lineage_nodes_rollup");
        assert_eq!(nodes_rollup.scope_key, root_id);

        let metrics = crate::metrics::Metrics::try_new_for_test().expect("metrics");
        store
            .refresh_cost_metrics(&metrics, chrono::Utc::now().timestamp())
            .await
            .expect("refresh_cost_metrics");

        // pending actions filtered
        let pending = store
            .list_pending_actions_filtered(Some("pending"), Some("cost-ns"), 10)
            .await
            .expect("list_pending_actions_filtered");
        assert!(pending.is_empty());

        // namespace meta entry + set_namespace_standard_federated (refused & allowed)
        assert!(
            store
                .get_namespace_meta_entry("fed-ns")
                .await
                .expect("meta none")
                .is_none()
        );
        let refused = store
            .set_namespace_standard_federated(&|_| None, "fed-ns", &root_id, None)
            .await
            .expect_err("actor_for None must refuse");
        assert!(matches!(refused, StoreError::PermissionDenied { .. }));

        store
            .set_namespace_standard_federated(
                &|_| Some("ai:admin".to_string()),
                "fed-ns",
                &root_id,
                Some("root-parent"),
            )
            .await
            .expect("set_namespace_standard_federated");
        let meta = store
            .get_namespace_meta_entry("fed-ns")
            .await
            .expect("meta some");
        assert!(meta.is_some());

        // governance rules & check_agent_action
        let rules_all = store
            .list_governance_rules(None, false)
            .await
            .expect("rules all");
        let rules_filtered = store
            .list_governance_rules(Some("custom"), true)
            .await
            .expect("rules filtered");
        assert!(rules_filtered.len() <= rules_all.len());

        let decision = store
            .check_agent_action(
                "ai:admin",
                &crate::governance::agent_action::AgentAction::Custom {
                    custom_kind: "memory_write".to_string(),
                    payload: json!({"namespace": "cost-ns"}),
                },
            )
            .await
            .expect("check_agent_action");
        assert!(matches!(
            decision,
            crate::governance::agent_action::Decision::Allow
        ));

        // maintenance sweeps
        let _ = store
            .prune_confidence_shadow(30)
            .await
            .expect("prune_confidence_shadow");
        let _ = store
            .reset_daily_agent_quotas()
            .await
            .expect("reset_daily_agent_quotas");
    }

    #[tokio::test]
    async fn subscriptions_transcripts_and_fleet_control_arch_parity() {
        let (_dir, path, store) = temp_store();
        let now = chrono::Utc::now().to_rfc3339();
        let old = (chrono::Utc::now() - chrono::Duration::days(60)).to_rfc3339();
        {
            let conn = db::open(&path).expect("open raw conn");
            conn.execute(
                "INSERT INTO subscriptions (id, url, events, namespace_filter, created_by, created_at) \
                 VALUES ('sub-alice', 'https://example.invalid/cb', 'store', 'ns/*', 'ai:alice', ?1)",
                rusqlite::params![&now],
            )
            .expect("insert sub");
            conn.execute(
                "INSERT INTO subscription_dlq \
                 (subscription_id, correlation_id, event_type, payload, retry_count, last_error, first_failed_at, last_failed_at) \
                 VALUES ('sub-alice', 'corr-1', 'store', '{}', 2, 'timeout', ?1, ?1)",
                rusqlite::params![&now],
            )
            .expect("insert dlq");
            conn.execute(
                "INSERT INTO subscription_events \
                 (subscription_id, correlation_id, event_type, payload, delivered_at, delivery_status) \
                 VALUES ('sub-alice', 'corr-2', 'store', '{\"ok\":true}', ?1, 'delivered')",
                rusqlite::params![&now],
            )
            .expect("insert sub event");

            // Transcript rows for lifecycle sweep: one expired live row, one old archived row, two zero-ttl ns rows
            let t_live = crate::storage::sqlite_transcripts::store(
                &conn,
                "ns-sweep",
                "hello transcript live",
                None,
            )
            .expect("store live transcript");
            let t_arch = crate::storage::sqlite_transcripts::store(
                &conn,
                "ns-sweep",
                "hello transcript arch",
                None,
            )
            .expect("store arch transcript");
            let t_zero = crate::storage::sqlite_transcripts::store(
                &conn,
                "ns-zero",
                "hello transcript zero",
                None,
            )
            .expect("store zero transcript");
            let t_zero_arch = crate::storage::sqlite_transcripts::store(
                &conn,
                "ns-zero",
                "hello transcript zero arch",
                None,
            )
            .expect("store zero arch transcript");
            conn.execute(
                "UPDATE memory_transcripts SET created_at = ?1 WHERE id IN (?2, ?3, ?4, ?5)",
                rusqlite::params![&old, &t_live.id, &t_arch.id, &t_zero.id, &t_zero_arch.id],
            )
            .expect("backdate transcripts");
            conn.execute(
                "UPDATE memory_transcripts SET archived_at = ?1 WHERE id IN (?2, ?3)",
                rusqlite::params![&old, &t_arch.id, &t_zero_arch.id],
            )
            .expect("mark archived transcripts");
        }

        // list_subscription_dlq: non-owner denied, owner ok, admin all, non-admin all
        let denied = store
            .list_subscription_dlq(Some("sub-alice"), 10, "ai:bob", false)
            .await
            .expect_err("bob must be denied");
        assert!(matches!(denied, StoreError::PermissionDenied { .. }));

        let by_sub = store
            .list_subscription_dlq(Some("sub-alice"), 10, "ai:alice", false)
            .await
            .expect("alice dlq");
        assert_eq!(by_sub.len(), 1);
        assert_eq!(by_sub[0].correlation_id, "corr-1");

        let admin_all = store
            .list_subscription_dlq(None, 10, "ai:admin", true)
            .await
            .expect("admin all dlq");
        assert_eq!(admin_all.len(), 1);

        let alice_all = store
            .list_subscription_dlq(None, 10, "ai:alice", false)
            .await
            .expect("alice all dlq");
        assert_eq!(alice_all.len(), 1);

        let bob_all = store
            .list_subscription_dlq(None, 10, "ai:bob", false)
            .await
            .expect("bob all dlq");
        assert!(bob_all.is_empty());

        // list_subscription_events_for_replay: NotFound, Forbidden, Events
        assert!(matches!(
            store
                .list_subscription_events_for_replay("sub-missing", &old, 10, "ai:alice")
                .await
                .expect("replay missing"),
            SalSubscriptionReplayResult::NotFound
        ));
        assert!(matches!(
            store
                .list_subscription_events_for_replay("sub-alice", &old, 10, "ai:bob")
                .await
                .expect("replay forbidden"),
            SalSubscriptionReplayResult::Forbidden
        ));
        match store
            .list_subscription_events_for_replay("sub-alice", &old, 10, "ai:alice")
            .await
            .expect("replay events")
        {
            SalSubscriptionReplayResult::Events(ev) => {
                assert_eq!(ev.len(), 1);
                assert_eq!(ev[0].correlation_id, "corr-2");
            }
            other => panic!("expected Events, got {other:?}"),
        }

        // sweep_transcript_lifecycle: archives tr-live, prunes tr-arch, skips zero-ttl ns-zero
        let mut ns_map = std::collections::HashMap::new();
        ns_map.insert(
            "ns-zero".to_string(),
            crate::config::TranscriptNamespaceConfig {
                default_ttl_secs: Some(0),
                archive_grace_secs: Some(0),
                auto_extract: None,
            },
        );
        let cfg = crate::config::TranscriptsConfig {
            default_ttl_secs: Some(3600),
            archive_grace_secs: Some(3600),
            namespaces: Some(ns_map),
            max_decompressed_bytes: None,
        };
        let sweep = store
            .sweep_transcript_lifecycle(&cfg)
            .await
            .expect("sweep_transcript_lifecycle");
        assert_eq!(sweep.archived, 2);
        assert_eq!(sweep.pruned, 2);

        // fleet_control_*: applied, outbound, recent_outbound (with and without since)
        assert!(
            !store
                .fleet_control_is_applied("rewind", "entry-1")
                .await
                .expect("is_applied false")
        );
        assert!(
            store
                .fleet_control_record_applied("rewind", "entry-1", &now, Some("ns-a"), "{\"a\":1}")
                .await
                .expect("record_applied first")
        );
        assert!(
            !store
                .fleet_control_record_applied("rewind", "entry-1", &now, Some("ns-a"), "{\"a\":1}")
                .await
                .expect("record_applied dup")
        );
        assert!(
            store
                .fleet_control_is_applied("rewind", "entry-1")
                .await
                .expect("is_applied true")
        );

        let cutoff = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
        store
            .fleet_control_record_outbound(
                "rewind",
                "out-1",
                &now,
                Some("ns-a"),
                "{\"out\":1}",
                &cutoff,
                5,
            )
            .await
            .expect("record_outbound 1");
        store
            .fleet_control_record_outbound("rewind", "out-2", &now, None, "{\"out\":2}", &cutoff, 5)
            .await
            .expect("record_outbound 2");

        let recent_all = store
            .fleet_control_recent_outbound("rewind", None, &cutoff, 10)
            .await
            .expect("recent_outbound None");
        assert_eq!(recent_all.len(), 2);

        let recent_since = store
            .fleet_control_recent_outbound("rewind", Some(&old), &cutoff, 10)
            .await
            .expect("recent_outbound Some");
        assert_eq!(recent_since.len(), 2);
    }

    #[tokio::test]
    async fn offload_put_deref_and_sweep_arch_parity() {
        let (_dir, path, store) = temp_store();
        let admin = CallerContext::for_admin("ai:admin");
        let kp = crate::identity::keypair::generate("ai:offload-agent").expect("kp");
        let other_kp = crate::identity::keypair::generate("ai:other-agent").expect("other kp");
        let signing = kp.private.as_ref().expect("private key");

        let content = "offloaded payload body".to_string();
        let content_zstd = zstd::bulk::compress(content.as_bytes(), 1).expect("zstd");
        let sha = hex::encode(sha2::Sha256::digest(content.as_bytes()));
        let stored_at = chrono::Utc::now().timestamp();
        let payload_v2 = crate::offload::canonical_payload_v2(
            "ref-signed",
            &sha,
            stored_at,
            "ns-off",
            "ai:offload-agent",
            Some(3600),
        )
        .expect("payload v2");
        let sig_v2 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing.sign(&payload_v2).to_bytes());

        // 1. Validation errors: content > max_blob_bytes, ttl > i64::MAX
        let mut too_big = OffloadPutRequest {
            namespace: "ns-off".to_string(),
            content: content.clone(),
            agent_id: "ai:offload-agent".to_string(),
            ttl_seconds: Some(3600),
            max_blob_bytes: 4,
            signature_b64: String::new(),
            stored_at,
            ref_id: "ref-big".to_string(),
            content_sha256: sha.clone(),
            content_zstd: content_zstd.clone(),
            audit_payload: payload_v2.clone(),
        };
        assert!(matches!(
            store.offload_put(&too_big).await.expect_err("too big"),
            StoreError::InvalidInput { .. }
        ));
        too_big.max_blob_bytes = 4096;
        too_big.ttl_seconds = Some(u64::MAX);
        assert!(matches!(
            store.offload_put(&too_big).await.expect_err("ttl overflow"),
            StoreError::InvalidInput { .. }
        ));

        // 2. Signed v2 put + deref with valid key, wrong key, and unsigned check
        let signed_req = OffloadPutRequest {
            namespace: "ns-off".to_string(),
            content: content.clone(),
            agent_id: "ai:offload-agent".to_string(),
            ttl_seconds: Some(3600),
            max_blob_bytes: 4096,
            signature_b64: sig_v2.clone(),
            stored_at,
            ref_id: "ref-signed".to_string(),
            content_sha256: sha.clone(),
            content_zstd: content_zstd.clone(),
            audit_payload: payload_v2,
        };
        let put_res = store
            .offload_put(&signed_req)
            .await
            .expect("put signed blob");
        assert_eq!(put_res.ref_id, "ref-signed");

        let deref_ok = store
            .offload_deref("ref-signed", "ns-off", "ai:offload-agent", &[kp.public])
            .await
            .expect("deref signed v2");
        assert_eq!(deref_ok.content, content);

        let wrong_key = store
            .offload_deref(
                "ref-signed",
                "ns-off",
                "ai:offload-agent",
                &[other_kp.public],
            )
            .await
            .expect_err("wrong verify key must fail");
        assert!(matches!(wrong_key, StoreError::IntegrityFailed { .. }));

        // 3. v1 fallback signature verification
        let payload_v1 =
            crate::offload::canonical_payload("ref-v1", &sha, stored_at, "ns-off").expect("v1");
        let sig_v1 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing.sign(&payload_v1).to_bytes());
        let v1_req = OffloadPutRequest {
            ref_id: "ref-v1".to_string(),
            ttl_seconds: None,
            signature_b64: sig_v1,
            audit_payload: payload_v1,
            ..signed_req.clone()
        };
        store.offload_put(&v1_req).await.expect("put v1");
        let deref_v1 = store
            .offload_deref("ref-v1", "ns-off", "ai:offload-agent", &[kp.public])
            .await
            .expect("deref v1 fallback");
        assert_eq!(deref_v1.content, content);

        // 4. NotFound, missing signature, malformed signature, bad zstd, invalid utf8, sha256 mismatch
        assert!(matches!(
            store
                .offload_deref("ref-missing", "ns-off", "ai:offload-agent", &[])
                .await
                .expect_err("missing"),
            StoreError::NotFound { .. }
        ));

        let unsigned_req = OffloadPutRequest {
            ref_id: "ref-unsigned".to_string(),
            signature_b64: String::new(),
            ..signed_req.clone()
        };
        store
            .offload_put(&unsigned_req)
            .await
            .expect("put unsigned");
        assert!(matches!(
            store
                .offload_deref("ref-unsigned", "ns-off", "ai:offload-agent", &[kp.public])
                .await
                .expect_err("missing sig"),
            StoreError::IntegrityFailed { .. }
        ));

        let bad_sig_req = OffloadPutRequest {
            ref_id: "ref-badsig".to_string(),
            signature_b64: "!!!not-base64!!!".to_string(),
            ..signed_req.clone()
        };
        store.offload_put(&bad_sig_req).await.expect("put badsig");
        assert!(matches!(
            store
                .offload_deref("ref-badsig", "ns-off", "ai:offload-agent", &[kp.public])
                .await
                .expect_err("malformed sig"),
            StoreError::IntegrityFailed { .. }
        ));

        let bad_zstd_req = OffloadPutRequest {
            ref_id: "ref-badzstd".to_string(),
            signature_b64: String::new(),
            content_zstd: vec![0xde, 0xad, 0xbe, 0xef],
            ..signed_req.clone()
        };
        store.offload_put(&bad_zstd_req).await.expect("put badzstd");
        assert!(matches!(
            store
                .offload_deref("ref-badzstd", "ns-off", "ai:offload-agent", &[])
                .await
                .expect_err("bad zstd"),
            StoreError::IntegrityFailed { .. }
        ));

        let bad_utf8_zstd = zstd::bulk::compress(&[0xff, 0xfe, 0xfd], 1).expect("zstd");
        let bad_utf8_req = OffloadPutRequest {
            ref_id: "ref-badutf8".to_string(),
            signature_b64: String::new(),
            content_zstd: bad_utf8_zstd,
            ..signed_req.clone()
        };
        store.offload_put(&bad_utf8_req).await.expect("put badutf8");
        assert!(matches!(
            store
                .offload_deref("ref-badutf8", "ns-off", "ai:offload-agent", &[])
                .await
                .expect_err("bad utf8"),
            StoreError::IntegrityFailed { .. }
        ));

        let bad_sha_req = OffloadPutRequest {
            ref_id: "ref-badsha".to_string(),
            signature_b64: String::new(),
            content_sha256: "0".repeat(64),
            ..signed_req.clone()
        };
        store.offload_put(&bad_sha_req).await.expect("put badsha");
        assert!(matches!(
            store
                .offload_deref("ref-badsha", "ns-off", "ai:offload-agent", &[])
                .await
                .expect_err("bad sha"),
            StoreError::IntegrityFailed { .. }
        ));

        // 5. Deref stays live under record_stop (and skips audit row write)
        store
            .record_stop(
                &admin,
                true,
                "ai:admin",
                crate::storage::record_stop::SCOPE_RECORD_PLANE,
            )
            .await
            .expect("engage record_stop");
        let deref_stopped = store
            .offload_deref("ref-unsigned", "ns-off", "ai:offload-agent", &[])
            .await
            .expect("deref stays live under record_stop");
        assert_eq!(deref_stopped.content, content);
        store
            .record_stop(
                &admin,
                false,
                "ai:admin",
                crate::storage::record_stop::SCOPE_RECORD_PLANE,
            )
            .await
            .expect("resume record_stop");

        // 6. offload_sweep_expired sweeps expired rows
        {
            let conn = db::open(&path).expect("raw conn");
            conn.execute(
                "UPDATE offloaded_blobs SET stored_at = 1, ttl_seconds = 10 WHERE ref_id = 'ref-badsha'",
                [],
            )
            .expect("backdate blob");
        }
        let swept = store
            .offload_sweep_expired(stored_at + 1000, 86_400)
            .await
            .expect("offload_sweep_expired");
        assert!(swept >= 1);
    }
}
