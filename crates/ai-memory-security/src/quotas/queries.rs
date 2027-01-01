// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

use super::{QuotaCheckError, QuotaError, QuotaLimit, QuotaStatus, quota_defaults};

/// Load a quota row by `(agent_id, namespace)`, returning `None` if
/// the row does not exist. Pure read — does not insert defaults.
pub fn load_row(conn: &Connection, agent_id: &str, namespace: &str) -> Result<Option<QuotaStatus>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT agent_id, namespace,
                    max_memories_per_day, max_storage_bytes, max_links_per_day,
                    current_memories_today, current_storage_bytes, current_links_today,
                    day_started_at, created_at, updated_at
             FROM agent_quotas
             WHERE agent_id = ?1 AND namespace = ?2",
        )
        .context("failed to prepare agent quota row load")?;
    stmt.query_row(params![agent_id, namespace], |r| {
        Ok(QuotaStatus {
            agent_id: r.get(0)?,
            namespace: r.get(1)?,
            max_memories_per_day: r.get(2)?,
            max_storage_bytes: r.get(3)?,
            max_links_per_day: r.get(4)?,
            current_memories_today: r.get(5)?,
            current_storage_bytes: r.get(6)?,
            current_links_today: r.get(7)?,
            day_started_at: r.get(8)?,
            created_at: r.get(9)?,
            updated_at: r.get(10)?,
        })
    })
    .optional()
    .context("failed to load agent quota row")
}

/// Return the YYYY-MM-DD bucket for an RFC3339 UTC timestamp. Used to
/// compare `day_started_at` against "today" without crossing into a
/// chrono date type — the SQL column is RFC3339 string-typed.
pub fn day_bucket(rfc3339: &str) -> String {
    rfc3339.get(..10).unwrap_or(rfc3339).to_string()
}

/// #1558 batch 5 wave 2 — canonical `"update failed: {e}"` →
/// [`QuotaCheckError::Sql`] mapping for the four `agent_quotas`
/// UPDATE statements in [`check_and_record`], preserving the underlying error
/// source chain so callers can inspect typed `rusqlite::Error` causes.
pub fn quota_update_failed(e: impl std::error::Error + Send + Sync + 'static) -> QuotaCheckError {
    QuotaCheckError::Sql(anyhow::Error::new(e).context("update failed"))
}

/// #3181 — READ-ONLY, MULTI-ROW quota pre-check: the sqlite twin of
/// `PostgresStore::check_memory_quota`, backing
/// [`crate::store::MemoryStoreGovernance::check_memory_quota`] on the sqlite adapter.
///
/// The SAL trait method's default body was a silent no-op `Ok(())`, so any
/// TRAIT-routed sqlite caller got NO quota gate at all while the postgres twin
/// enforced one — the sqlite enforcement lived only in the HTTP/MCP handlers
/// (via [`check_and_record`]). This restores the documented contract on the
/// sqlite side with the SAME arithmetic postgres uses.
///
/// Differences from [`check_quota`], and why:
/// * **Read-only.** No `ensure_row` — a *check* must not create a quota row as
///   a side effect (the postgres twin uses `fetch_optional` and falls back to
///   the compiled/operator defaults the record path would seed). A missing row
///   is "0 used".
/// * **Multi-row.** Charges `additional_count` memories and `additional_bytes`
///   bytes, not a fixed single memory, because the bulk/consolidate callers
///   pre-check a whole batch.
/// * The daily memory counter is DAY-ROLLED (a stale-day row counts 0) while
///   storage bytes are CUMULATIVE — identical to both `check_quota` and the
///   postgres twin.
///
/// `saturating_add` keeps the comparison honest against an adversarial
/// `i64::MAX` input that an unchecked `+` would wrap negative (#1256).
///
/// # Errors
///
/// [`QuotaCheckError::Quota`] when the projected total would exceed
/// `max_memories_per_day` or `max_storage_bytes`; [`QuotaCheckError::Sql`]
/// when the quota row cannot be read.
pub fn check_memory_quota(
    conn: &Connection,
    agent_id: &str,
    namespace: &str,
    additional_count: i64,
    additional_bytes: i64,
) -> std::result::Result<(), QuotaCheckError> {
    let row = load_row(conn, agent_id, namespace).map_err(QuotaCheckError::Sql)?;
    let defaults = quota_defaults();
    let (memories_today, max_memories, current_bytes, max_bytes) = match row {
        Some(r) => {
            let today = day_bucket(&chrono::Utc::now().to_rfc3339());
            let effective = if day_bucket(&r.day_started_at) == today {
                r.current_memories_today
            } else {
                0
            };
            (
                effective,
                r.max_memories_per_day,
                r.current_storage_bytes,
                r.max_storage_bytes,
            )
        }
        // No row yet (first write for this agent+ns) → effective 0 against the
        // compiled/operator defaults the record path would seed.
        None => (
            0,
            defaults.max_memories_per_day,
            0,
            defaults.max_storage_bytes,
        ),
    };
    if !ai_memory_core::trust_kernel::replay_and_backoff::evaluate_quota_admission(
        memories_today,
        additional_count,
        max_memories,
    ) {
        return Err(QuotaCheckError::Quota(QuotaError {
            agent_id: agent_id.to_string(),
            namespace: namespace.to_string(),
            limit: QuotaLimit::MemoriesPerDay,
            current: memories_today,
            max: max_memories,
        }));
    }
    if !ai_memory_core::trust_kernel::replay_and_backoff::evaluate_quota_admission(
        current_bytes,
        additional_bytes,
        max_bytes,
    ) {
        return Err(QuotaCheckError::Quota(QuotaError {
            agent_id: agent_id.to_string(),
            namespace: namespace.to_string(),
            limit: QuotaLimit::StorageBytes,
            current: current_bytes,
            max: max_bytes,
        }));
    }
    Ok(())
}

/// #7561 — the single storage charge for one memory: the UTF-8 byte length of
/// its title plus its content (tags and metadata are not charged), clamped to
/// `i64::MAX` instead of wrapping (per PERF-03, PERF-07). Every backend's batch
/// charge calls this so the sqlite and postgres byte accounting cannot drift.
#[must_use]
pub fn memory_charge_bytes(memory: &crate::models::Memory) -> i64 {
    i64::try_from(memory.title.len().saturating_add(memory.content.len())).unwrap_or(i64::MAX)
}

/// #3171 — NON-MATERIALISING twin of [`get_status`] for pure REPORTING
/// surfaces. `get_status` calls [`ensure_row`], so a *read* WRITES: an
/// ungated `memory_quota_status` call with an arbitrary
/// `(agent_id, namespace)` pair INSERTs a row, giving any MCP caller an
/// unbounded row-injection primitive into `agent_quotas` (fleet-manageability
/// hazard: the operator's quota census fills with rows for principals that
/// never existed). This variant returns the SAME wire shape from a
/// synthesised default when no row exists, and writes nothing. The real
/// write paths (`check_and_record` / `record_*`) still materialise the row on
/// the first actual write, so no accounting is lost.
///
/// # Errors
/// Wrapped SQL errors on read failure.
pub fn peek_status(conn: &Connection, agent_id: &str, namespace: &str) -> Result<QuotaStatus> {
    if let Some(row) = load_row(conn, agent_id, namespace)? {
        return Ok(row);
    }
    Ok(default_status(agent_id, namespace))
}

/// #3171 — the unwritten default row [`peek_status`] reports for an
/// `(agent_id, namespace)` tuple that has never been written to. Byte-identical
/// to the row [`ensure_row`] would have INSERTed, minus the INSERT.
#[must_use]
pub fn default_status(agent_id: &str, namespace: &str) -> QuotaStatus {
    let now = chrono::Utc::now().to_rfc3339();
    let defaults = quota_defaults();
    QuotaStatus {
        agent_id: agent_id.to_string(),
        namespace: namespace.to_string(),
        max_memories_per_day: defaults.max_memories_per_day,
        max_storage_bytes: defaults.max_storage_bytes,
        max_links_per_day: defaults.max_links_per_day,
        current_memories_today: 0,
        current_storage_bytes: 0,
        current_links_today: 0,
        day_started_at: day_bucket(&now),
        created_at: now.clone(),
        updated_at: now,
    }
}

/// v0.7 K8 — read every quota row in the substrate. Backs the
/// `memory_quota_status` MCP tool when the operator omits the
/// `agent_id` parameter (operator-facing surface).
///
/// ## v0.7.0 #1156 — per-namespace dimension
///
/// When `namespace_filter` is `Some(ns)`, only rows in that namespace
/// are returned (drives the `?namespace=` HTTP query param + the
/// MCP tool's optional `namespace` arg). When `None`, every row in
/// the substrate is returned, ordered by `(agent_id ASC, namespace ASC)`
/// for stable output across calls.
///
/// # Errors
///
/// Wrapped SQL errors on read failure.
pub fn list_status(conn: &Connection, namespace_filter: Option<&str>) -> Result<Vec<QuotaStatus>> {
    let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<QuotaStatus> {
        Ok(QuotaStatus {
            agent_id: r.get(0)?,
            namespace: r.get(1)?,
            max_memories_per_day: r.get(2)?,
            max_storage_bytes: r.get(3)?,
            max_links_per_day: r.get(4)?,
            current_memories_today: r.get(5)?,
            current_storage_bytes: r.get(6)?,
            current_links_today: r.get(7)?,
            day_started_at: r.get(8)?,
            created_at: r.get(9)?,
            updated_at: r.get(10)?,
        })
    };
    let mut out = Vec::new();
    if let Some(ns) = namespace_filter {
        let mut stmt = conn
            .prepare(
                "SELECT agent_id, namespace,
                        max_memories_per_day, max_storage_bytes, max_links_per_day,
                        current_memories_today, current_storage_bytes, current_links_today,
                        day_started_at, created_at, updated_at
                 FROM agent_quotas
                 WHERE namespace = ?1
                 ORDER BY agent_id ASC, namespace ASC",
            )
            .context("failed to prepare per-namespace quota list query")?;
        let rows = stmt
            .query_map(params![ns], map_row)
            .context("failed to query per-namespace quota rows")?;
        for row in rows {
            out.push(row.context("failed to materialize quota row")?);
        }
    } else {
        let mut stmt = conn
            .prepare(
                "SELECT agent_id, namespace,
                        max_memories_per_day, max_storage_bytes, max_links_per_day,
                        current_memories_today, current_storage_bytes, current_links_today,
                        day_started_at, created_at, updated_at
                 FROM agent_quotas
                 ORDER BY agent_id ASC, namespace ASC",
            )
            .context("failed to prepare quota list query")?;
        let rows = stmt
            .query_map([], map_row)
            .context("failed to query quota rows")?;
        for row in rows {
            out.push(row.context("failed to materialize quota row")?);
        }
    }
    Ok(out)
}
