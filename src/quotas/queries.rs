// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

use super::{
    GLOBAL_NAMESPACE, NOTIFY_AGGREGATE_NAMESPACE, QuotaCheckError, QuotaError, QuotaLimit, QuotaOp,
    QuotaStatus, quota_defaults,
};

/// Auto-insert a default quota row for an `(agent_id, namespace)`
/// tuple that doesn't have one yet, then return the row. Idempotent —
/// concurrent calls converge on a single row because
/// `(agent_id, namespace)` is the PRIMARY KEY.
pub(super) fn ensure_row(
    conn: &Connection,
    agent_id: &str,
    namespace: &str,
) -> Result<QuotaStatus> {
    if let Some(row) = load_row(conn, agent_id, namespace)? {
        return Ok(row);
    }
    // Wave-2 B7 — the lazy default-row INSERT is a record-plane write.
    // Existing-row reads stay live (ERRORS-09).
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let now = chrono::Utc::now().to_rfc3339();
    let day = day_bucket(&now);
    let defaults = quota_defaults();
    conn.execute(
        "INSERT OR IGNORE INTO agent_quotas
         (agent_id, namespace,
          max_memories_per_day, max_storage_bytes, max_links_per_day,
          current_memories_today, current_storage_bytes, current_links_today,
          day_started_at, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, 0, ?6, ?7, ?7)",
        params![
            agent_id,
            namespace,
            defaults.max_memories_per_day,
            defaults.max_storage_bytes,
            defaults.max_links_per_day,
            day,
            now,
        ],
    )
    .context("failed to insert default quota row")?;
    load_row(conn, agent_id, namespace)?
        .context("quota row missing immediately after insert (concurrent delete?)")
}

/// Load a quota row by `(agent_id, namespace)`, returning `None` if
/// the row does not exist. Pure read — does not insert defaults.
pub(super) fn load_row(
    conn: &Connection,
    agent_id: &str,
    namespace: &str,
) -> Result<Option<QuotaStatus>> {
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
pub(super) fn day_bucket(rfc3339: &str) -> String {
    rfc3339.get(..10).unwrap_or(rfc3339).to_string()
}

/// v0.7 K8 — pre-write quota check.
///
/// Auto-inserts the default row on first call for an `(agent_id,
/// namespace)` tuple. If the row's `day_started_at` rolled over since
/// the last write, the counters are zeroed inline (the sweeper is the
/// bulk path; this path keeps the per-write quota honest even if the
/// sweeper hasn't fired yet).
///
/// On a clean check, returns `Ok(())`. On a quota breach, returns
/// `Err(QuotaError)` naming the limit that was hit and the
/// counter/ceiling values at the moment of the check.
///
/// ## v0.7.0 #1156 — per-namespace dimension
///
/// `namespace` keys the per-namespace accounting row. Callers that
/// lack a per-namespace context (boundary layers, daily reset)
/// pass [`GLOBAL_NAMESPACE`].
///
/// # Errors
///
/// - [`QuotaError`] when one of the three limits would be exceeded by
///   the pending op.
/// - Wrapped SQL errors when the substrate read fails.
pub fn check_quota(
    conn: &Connection,
    agent_id: &str,
    namespace: &str,
    op: QuotaOp,
) -> std::result::Result<(), QuotaCheckError> {
    let row = ensure_row(conn, agent_id, namespace).map_err(QuotaCheckError::Sql)?;

    // Inline daily-bucket roll: if the stored bucket isn't today, treat
    // the daily counters as 0 for this check. The sweeper performs the
    // matching SQL UPDATE so a downstream `get_status` reports zeros
    // even if no further writes happen until midnight.
    let today = day_bucket(&chrono::Utc::now().to_rfc3339());
    let stored_day = day_bucket(&row.day_started_at);
    let (memories_today, links_today) = if stored_day == today {
        (row.current_memories_today, row.current_links_today)
    } else {
        (0, 0)
    };

    match op {
        QuotaOp::Memory { bytes } => {
            // #1256 (LOW, 2026-05-25) — `saturating_add` keeps the cap
            // check honest even when a synthetic `i64::MAX` bytes (or
            // any other adversarial input that crossed the
            // saturating-cast boundary upstream) would otherwise wrap
            // the unchecked `+` to a negative and bypass the
            // `> max_storage_bytes` comparison. The clamp at
            // `i64::MAX` is fine for the comparison because the
            // ceiling fields themselves are bounded by
            // `DEFAULT_MAX_STORAGE_BYTES` (100 MB) — `i64::MAX` is
            // unambiguously over cap.
            if memories_today.saturating_add(1) > row.max_memories_per_day {
                return Err(QuotaCheckError::Quota(QuotaError {
                    agent_id: agent_id.to_string(),
                    namespace: namespace.to_string(),
                    limit: QuotaLimit::MemoriesPerDay,
                    current: memories_today,
                    max: row.max_memories_per_day,
                }));
            }
            if row.current_storage_bytes.saturating_add(bytes) > row.max_storage_bytes {
                return Err(QuotaCheckError::Quota(QuotaError {
                    agent_id: agent_id.to_string(),
                    namespace: namespace.to_string(),
                    limit: QuotaLimit::StorageBytes,
                    current: row.current_storage_bytes,
                    max: row.max_storage_bytes,
                }));
            }
        }
        QuotaOp::Link => {
            // #1256 — same saturating-add safety net for the daily
            // links counter.
            if links_today.saturating_add(1) > row.max_links_per_day {
                return Err(QuotaCheckError::Quota(QuotaError {
                    agent_id: agent_id.to_string(),
                    namespace: namespace.to_string(),
                    limit: QuotaLimit::LinksPerDay,
                    current: links_today,
                    max: row.max_links_per_day,
                }));
            }
        }
    }

    Ok(())
}

/// #1558 batch 5 wave 2 — canonical `"update failed: {e}"` →
/// [`QuotaCheckError::Sql`] mapping for the four `agent_quotas`
/// UPDATE statements in [`check_and_record`]. Byte-identical detail.
pub(super) fn quota_update_failed(e: impl std::fmt::Display) -> QuotaCheckError {
    QuotaCheckError::Sql(anyhow::anyhow!("update failed: {e}"))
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
    if memories_today.saturating_add(additional_count) > max_memories {
        return Err(QuotaCheckError::Quota(QuotaError {
            agent_id: agent_id.to_string(),
            namespace: namespace.to_string(),
            limit: QuotaLimit::MemoriesPerDay,
            current: memories_today,
            max: max_memories,
        }));
    }
    if current_bytes.saturating_add(additional_bytes) > max_bytes {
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

/// v0.7 K8 — read the current quota row for an
/// `(agent_id, namespace)` tuple, auto-inserting a default row if
/// none exists. Backs the namespace-scoped form of the
/// `memory_quota_status` MCP tool.
///
/// ## v0.7.0 #1156 — per-namespace dimension
///
/// Callers that lack a per-namespace context (boundary layer with no
/// `namespace` arg supplied, legacy tests) pass [`GLOBAL_NAMESPACE`]
/// to land on the historically-shaped row.
///
/// # Errors
///
/// Wrapped SQL errors on read failure.
pub fn get_status(conn: &Connection, agent_id: &str, namespace: &str) -> Result<QuotaStatus> {
    ensure_row(conn, agent_id, namespace)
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

/// v0.7 K8 / #1156 — read the aggregate quota row for an agent,
/// summing every per-namespace row. Returns a synthesised
/// [`QuotaStatus`] with `namespace = "_global"` and the *summed*
/// daily counters + summed lifetime storage bytes; the ceiling
/// columns report the maximum observed across every namespace row
/// (so the surfaced numbers don't lie about the per-namespace caps).
///
/// When the agent has no rows at all, falls back to
/// [`ensure_row`] against [`GLOBAL_NAMESPACE`] — the same shape
/// pre-v50 callers expected (auto-inserts a default `_global` row).
///
/// Backs the namespace-omitted form of `memory_quota_status` so the
/// pre-#1156 tool shape continues to make sense even after the
/// per-namespace dimension lands.
///
/// # Errors
///
/// Wrapped SQL errors on read failure.
pub fn get_aggregate_status(conn: &Connection, agent_id: &str) -> Result<QuotaStatus> {
    let mut stmt = conn
        .prepare(
            "SELECT
                COALESCE(MAX(max_memories_per_day), 0),
                COALESCE(MAX(max_storage_bytes), 0),
                COALESCE(MAX(max_links_per_day), 0),
                COALESCE(SUM(current_memories_today), 0),
                COALESCE(SUM(current_storage_bytes), 0),
                COALESCE(SUM(current_links_today), 0),
                COALESCE(MIN(day_started_at), ''),
                COALESCE(MIN(created_at), ''),
                COALESCE(MAX(updated_at), '')
             FROM agent_quotas WHERE agent_id = ?1 AND namespace <> ?2",
        )
        .context("failed to prepare aggregate quota query")?;
    let row: Option<(i64, i64, i64, i64, i64, i64, String, String, String)> = stmt
        .query_row(params![agent_id, NOTIFY_AGGREGATE_NAMESPACE], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ))
        })
        .optional()
        .context("failed to read aggregate quota row")?;
    drop(stmt);
    if let Some((mm, ms, ml, cm, cs, cl, day, created, updated)) = row {
        if !created.is_empty() {
            return Ok(QuotaStatus {
                agent_id: agent_id.to_string(),
                namespace: GLOBAL_NAMESPACE.to_string(),
                max_memories_per_day: mm,
                max_storage_bytes: ms,
                max_links_per_day: ml,
                current_memories_today: cm,
                current_storage_bytes: cs,
                current_links_today: cl,
                day_started_at: day,
                created_at: created,
                updated_at: updated,
            });
        }
    }
    // No rows at all: fall back to ensure_row at the global sentinel.
    ensure_row(conn, agent_id, GLOBAL_NAMESPACE)
}

/// #3171 — NON-MATERIALISING twin of [`get_aggregate_status`] (see
/// [`peek_status`] for the rationale): identical rollup, but an agent with no
/// rows at all reports the synthesised `_global` default instead of INSERTing
/// one.
///
/// # Errors
/// Wrapped SQL errors on read failure.
pub fn peek_aggregate_status(conn: &Connection, agent_id: &str) -> Result<QuotaStatus> {
    let has_row: bool = conn
        .query_row(
            "SELECT 1 FROM agent_quotas WHERE agent_id = ?1 LIMIT 1",
            params![agent_id],
            |_| Ok(1i32),
        )
        .optional()?
        .is_some();
    if has_row {
        return get_aggregate_status(conn, agent_id);
    }
    Ok(default_status(agent_id, GLOBAL_NAMESPACE))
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
