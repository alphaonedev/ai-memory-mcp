// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite quota enforcement and row-materialising query helpers.
//!
//! Lifted out of L1 `crate::quotas` so `quotas` carries zero upward edges into
//! L3 `crate::storage` (`WriteTxn`, `record_stop::gate_storage_conn`). Pure
//! types, defaults, errors, byte-accounting math, read-only queries, refunds,
//! and the out-of-plane daily reset stay in `crate::quotas`.

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

use crate::quotas::{
    GLOBAL_NAMESPACE, NOTIFY_AGGREGATE_NAMESPACE, QuotaCheckError, QuotaError, QuotaLimit, QuotaOp,
    QuotaStatus, day_bucket, default_status, load_row, log_refund_op_failed, quota_defaults,
    quota_update_failed, refund_op,
};

/// Auto-insert a default quota row for an `(agent_id, namespace)`
/// tuple that doesn't have one yet, then return the row. Idempotent —
/// concurrent calls converge on a single row because
/// `(agent_id, namespace)` is the PRIMARY KEY.
pub fn ensure_row(conn: &Connection, agent_id: &str, namespace: &str) -> Result<QuotaStatus> {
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
            if !ai_memory_core::trust_kernel::replay_and_backoff::evaluate_quota_admission(
                memories_today,
                1,
                row.max_memories_per_day,
            ) {
                return Err(QuotaCheckError::Quota(QuotaError {
                    agent_id: agent_id.to_string(),
                    namespace: namespace.to_string(),
                    limit: QuotaLimit::MemoriesPerDay,
                    current: memories_today,
                    max: row.max_memories_per_day,
                }));
            }
            if !ai_memory_core::trust_kernel::replay_and_backoff::evaluate_quota_admission(
                row.current_storage_bytes,
                bytes,
                row.max_storage_bytes,
            ) {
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
            if !ai_memory_core::trust_kernel::replay_and_backoff::evaluate_quota_admission(
                links_today,
                1,
                row.max_links_per_day,
            ) {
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
    if let Some((mm, ms, ml, cm, cs, cl, day, created, updated)) = row
        && !created.is_empty()
    {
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

/// #7090 — in-transaction, multi-row sibling of [`check_and_record`]: the
/// sqlite twin of `PostgresStore::record_memory_quota_batch_in_tx`, backing
/// [`crate::store::MemoryStoreBatchEmbed::store_batch`] on the sqlite adapter.
///
/// `store_batch` writes N rows under ONE `WriteTxn`, so this function must
/// NOT open its own transaction (no nesting): it runs inside the caller's
/// frame, and the caller's commit or rollback decides whether the counter
/// increment lands. It increments `current_memories_today` by `count` and
/// `current_storage_bytes` by `bytes` in one UPDATE, rolling the daily
/// counters at the UTC day boundary exactly like [`check_and_record`].
///
/// `enforce_ceilings` mirrors postgres `!ctx.bypass_visibility`: a TENANT
/// caller is refused (typed [`QuotaError`], the caller rolls the batch back)
/// when the projected totals pass `max_memories_per_day` or
/// `max_storage_bytes`; an admin / curator context stays record-only. The
/// check and the UPDATE share the caller's `BEGIN IMMEDIATE` write lock, so
/// concurrent batches cannot both pass the check and overrun the cap
/// (#628 H12 posture).
///
/// # Errors
///
/// [`QuotaCheckError::Quota`] when `enforce_ceilings` and a limit would be
/// exceeded; [`QuotaCheckError::Sql`] when the quota row cannot be read or
/// written.
pub fn record_memory_batch_in_tx(
    conn: &Connection,
    agent_id: &str,
    namespace: &str,
    count: i64,
    bytes: i64,
    enforce_ceilings: bool,
) -> std::result::Result<(), QuotaCheckError> {
    let row = ensure_row(conn, agent_id, namespace).map_err(QuotaCheckError::Sql)?;
    let now = chrono::Utc::now().to_rfc3339();
    let day_rolled = day_bucket(&row.day_started_at) != day_bucket(&now);
    let memories_today = if day_rolled {
        0
    } else {
        row.current_memories_today
    };
    if enforce_ceilings {
        if !ai_memory_core::trust_kernel::replay_and_backoff::evaluate_quota_admission(
            memories_today,
            count,
            row.max_memories_per_day,
        ) {
            return Err(QuotaCheckError::Quota(QuotaError {
                agent_id: agent_id.to_string(),
                namespace: namespace.to_string(),
                limit: QuotaLimit::MemoriesPerDay,
                current: memories_today,
                max: row.max_memories_per_day,
            }));
        }
        if !ai_memory_core::trust_kernel::replay_and_backoff::evaluate_quota_admission(
            row.current_storage_bytes,
            bytes,
            row.max_storage_bytes,
        ) {
            return Err(QuotaCheckError::Quota(QuotaError {
                agent_id: agent_id.to_string(),
                namespace: namespace.to_string(),
                limit: QuotaLimit::StorageBytes,
                current: row.current_storage_bytes,
                max: row.max_storage_bytes,
            }));
        }
    }
    if day_rolled {
        conn.execute(
            "UPDATE agent_quotas SET
               current_memories_today = ?1,
               current_links_today = 0,
               current_storage_bytes = current_storage_bytes + ?2,
               day_started_at = ?3,
               updated_at = ?3
             WHERE agent_id = ?4 AND namespace = ?5",
            params![count, bytes, now, agent_id, namespace],
        )
        .map_err(quota_update_failed)?;
    } else {
        conn.execute(
            "UPDATE agent_quotas SET
               current_memories_today = current_memories_today + ?1,
               current_storage_bytes = current_storage_bytes + ?2,
               updated_at = ?3
             WHERE agent_id = ?4 AND namespace = ?5",
            params![count, bytes, now, agent_id, namespace],
        )
        .map_err(quota_update_failed)?;
    }
    Ok(())
}

/// v0.7 K8 / H12 (#628 blocker) — atomic check + record. Combines the
/// quota check with the counter increment under a single
/// `BEGIN IMMEDIATE` SQLite transaction so concurrent writers cannot
/// each pass the check and then both increment the counter past the
/// cap. `BEGIN IMMEDIATE` acquires a `RESERVED` lock on the database
/// at the start of the transaction; SQLite serialises every other
/// would-be writer behind the lock until COMMIT/ROLLBACK, which is
/// the SQLite analogue of `SELECT ... FOR UPDATE` against the
/// `(agent_id, namespace)` `agent_quotas` row.
///
/// On a clean check + increment, returns `Ok(())`. On a quota breach,
/// returns `Err(QuotaError)` naming the limit that was hit and the
/// counter / ceiling values at the moment of the check; the
/// transaction is rolled back so no counter mutation persists.
///
/// ## v0.7.0 #1156 — per-namespace dimension
///
/// `namespace` keys the per-namespace accounting row. The K8 write
/// paths (`store_memory`, `memory_link`) supply the target memory's
/// namespace so per-namespace allotments hold even when one agent
/// writes across many namespaces.
///
/// # Errors
///
/// - [`QuotaCheckError::Quota`] when one of the three limits would be
///   exceeded by the pending op.
/// - [`QuotaCheckError::Sql`] when the substrate read or write fails.
pub fn check_and_record(
    conn: &Connection,
    agent_id: &str,
    namespace: &str,
    op: QuotaOp,
) -> std::result::Result<(), QuotaCheckError> {
    // BEGIN IMMEDIATE — acquires a RESERVED lock immediately. This is
    // the SQLite shape of "SELECT ... FOR UPDATE": no other connection
    // can begin a write transaction until we COMMIT or ROLLBACK. The
    // window between SELECT/ensure_row and UPDATE inside the transaction is
    // therefore safe from another writer's UPDATE racing past us, and
    // coalescing `ensure_row` inside the same `WriteTxn` (#10733 PERF-4B)
    // eliminates a separate autocommit transaction + redundant SELECT.
    let write_txn = crate::storage::connection::WriteTxn::begin(conn)
        .map_err(|e| QuotaCheckError::Sql(anyhow::anyhow!("BEGIN IMMEDIATE failed: {e}")))?;

    let result: std::result::Result<(), QuotaCheckError> = (|| {
        let row = ensure_row(conn, agent_id, namespace).map_err(QuotaCheckError::Sql)?;

        // Inline daily-bucket roll: if the stored bucket isn't today,
        // the daily counters are treated as zero for the check AND
        // the UPDATE below resets them.
        let now = chrono::Utc::now().to_rfc3339();
        let today = day_bucket(&now);
        let stored_day = day_bucket(&row.day_started_at);
        let day_rolled = stored_day != today;
        let (memories_today, links_today) = if day_rolled {
            (0, 0)
        } else {
            (row.current_memories_today, row.current_links_today)
        };

        match op {
            QuotaOp::Memory { bytes } => {
                // #1256 / #10874 — fail-closed Trust Kernel quota admission
                // (`checked_add` overflow & negative-delta rejection) matching
                // `check_quota` and the PostgreSQL twin.
                if !ai_memory_core::trust_kernel::replay_and_backoff::evaluate_quota_admission(
                    memories_today,
                    1,
                    row.max_memories_per_day,
                ) {
                    return Err(QuotaCheckError::Quota(QuotaError {
                        agent_id: agent_id.to_string(),
                        namespace: namespace.to_string(),
                        limit: QuotaLimit::MemoriesPerDay,
                        current: memories_today,
                        max: row.max_memories_per_day,
                    }));
                }
                if !ai_memory_core::trust_kernel::replay_and_backoff::evaluate_quota_admission(
                    row.current_storage_bytes,
                    bytes,
                    row.max_storage_bytes,
                ) {
                    return Err(QuotaCheckError::Quota(QuotaError {
                        agent_id: agent_id.to_string(),
                        namespace: namespace.to_string(),
                        limit: QuotaLimit::StorageBytes,
                        current: row.current_storage_bytes,
                        max: row.max_storage_bytes,
                    }));
                }
                if day_rolled {
                    conn.prepare_cached(
                        "UPDATE agent_quotas SET
                           current_memories_today = 1,
                           current_links_today = 0,
                           current_storage_bytes = current_storage_bytes + ?1,
                           day_started_at = ?2,
                           updated_at = ?2
                         WHERE agent_id = ?3 AND namespace = ?4",
                    )
                    .map_err(quota_update_failed)?
                    .execute(params![bytes, now, agent_id, namespace])
                    .map_err(quota_update_failed)?;
                } else {
                    conn.prepare_cached(
                        "UPDATE agent_quotas SET
                           current_memories_today = current_memories_today + 1,
                           current_storage_bytes = current_storage_bytes + ?1,
                           updated_at = ?2
                         WHERE agent_id = ?3 AND namespace = ?4",
                    )
                    .map_err(quota_update_failed)?
                    .execute(params![bytes, now, agent_id, namespace])
                    .map_err(quota_update_failed)?;
                }
            }
            QuotaOp::Link => {
                // #1256 / #10874 — fail-closed Trust Kernel quota admission
                // on the daily-link counter check.
                if !ai_memory_core::trust_kernel::replay_and_backoff::evaluate_quota_admission(
                    links_today,
                    1,
                    row.max_links_per_day,
                ) {
                    return Err(QuotaCheckError::Quota(QuotaError {
                        agent_id: agent_id.to_string(),
                        namespace: namespace.to_string(),
                        limit: QuotaLimit::LinksPerDay,
                        current: links_today,
                        max: row.max_links_per_day,
                    }));
                }
                if day_rolled {
                    conn.execute(
                        "UPDATE agent_quotas SET
                           current_memories_today = 0,
                           current_links_today = 1,
                           day_started_at = ?1,
                           updated_at = ?1
                         WHERE agent_id = ?2 AND namespace = ?3",
                        params![now, agent_id, namespace],
                    )
                    .map_err(quota_update_failed)?;
                } else {
                    conn.execute(
                        "UPDATE agent_quotas SET
                           current_links_today = current_links_today + 1,
                           updated_at = ?1
                         WHERE agent_id = ?2 AND namespace = ?3",
                        params![now, agent_id, namespace],
                    )
                    .map_err(quota_update_failed)?;
                }
            }
        }
        Ok(())
    })();

    match result {
        Ok(()) => {
            write_txn
                .commit()
                .map_err(|e| QuotaCheckError::Sql(anyhow::anyhow!("quota commit failed: {e}")))?;
            Ok(())
        }
        Err(e) => {
            // #3163 — the guard rolls back here and, unlike the old
            // hand-written arm, on an unwind too.
            write_txn.rollback();
            Err(e)
        }
    }
}

/// #4359 — charge a notify to BOTH the per-sender aggregate row
/// ([`NOTIFY_AGGREGATE_NAMESPACE`], count-only) and the recipient-inbox
/// namespace row (count + bytes, the #3358 charge). The aggregate is checked
/// first so a distinct-recipient flood surfaces the sender-wide refusal; if
/// the per-namespace charge then refuses, the aggregate charge is refunded so
/// a refused notify consumes nothing.
///
/// # Errors
/// As [`check_and_record`]; the refusal names the row that tripped.
pub fn check_and_record_notify(
    conn: &Connection,
    sender: &str,
    namespace: &str,
    bytes: i64,
) -> std::result::Result<(), QuotaCheckError> {
    let agg = QuotaOp::Memory { bytes: 0 };
    check_and_record(conn, sender, NOTIFY_AGGREGATE_NAMESPACE, agg)?;
    if let Err(e) = check_and_record(conn, sender, namespace, QuotaOp::Memory { bytes }) {
        if let Err(re) = refund_op(conn, sender, NOTIFY_AGGREGATE_NAMESPACE, agg) {
            log_refund_op_failed(sender, &re);
        }
        return Err(e);
    }
    Ok(())
}

/// #1544 — charge ONLY the per-agent storage-bytes ceiling, NOT the
/// daily memory WRITE-COUNT.
///
/// Used by the federation RECEIVE path (`sync_push` /
/// `sync_push_via_store`). Replicating an already-attested peer memory is
/// not net-new authorship by the receiver's accounting: charging the
/// ORIGINAL author's daily write-count both double-counts a memory that
/// already cleared the author's quota at its origin AND lets an enrolled
/// peer exhaust an absent author's daily cap — 503-ing that author's OWN
/// local writes (a cross-tenant DoS). The storage-bytes ceiling stays
/// enforced so a flood still can't exhaust disk; the daily write-count
/// quota remains the right control on the AUTHORING node's write path,
/// where it already lives. Decision: 5-agent vote (memory `4d3ea1c5`).
///
/// Atomic `BEGIN IMMEDIATE` check+record, the same shape as
/// [`check_and_record`] minus the `MemoriesPerDay` dimension.
///
/// # Errors
///
/// [`QuotaCheckError::Quota`] with [`QuotaLimit::StorageBytes`] when the
/// op would exceed `max_storage_bytes`; [`QuotaCheckError::Sql`] on a
/// substrate error.
pub fn check_and_record_storage_only(
    conn: &Connection,
    agent_id: &str,
    namespace: &str,
    bytes: i64,
) -> std::result::Result<(), QuotaCheckError> {
    // #10733 (PERF-4B): `check_and_record_storage_only_in_transaction` already
    // calls `ensure_row` inside this `WriteTxn`; skip the duplicate pre-txn
    // `ensure_row` call so first-time charges take 1 WriteTxn instead of 2.
    let write_txn = crate::storage::connection::WriteTxn::begin(conn)
        .map_err(|e| QuotaCheckError::Sql(anyhow::anyhow!("BEGIN IMMEDIATE failed: {e}")))?;
    let result = check_and_record_storage_only_in_transaction(conn, agent_id, namespace, bytes);
    match result {
        Ok(()) => {
            write_txn
                .commit()
                .map_err(|e| QuotaCheckError::Sql(anyhow::anyhow!("quota commit failed: {e}")))?;
            Ok(())
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}

/// Charge storage inside a caller-owned transaction so a later DAG failure
/// rolls back the charge as well as the actions. Shared with the standalone gate.
///
/// # Errors
/// Returns a quota refusal or a database error. Requires an active transaction.
pub fn check_and_record_storage_only_in_transaction(
    conn: &Connection,
    agent_id: &str,
    namespace: &str,
    bytes: i64,
) -> std::result::Result<(), QuotaCheckError> {
    crate::storage::record_stop::gate_storage_conn(conn)
        .map_err(|e| QuotaCheckError::Sql(e.into()))?;
    if conn.is_autocommit() {
        return Err(QuotaCheckError::Sql(anyhow::anyhow!(
            "storage charge requires a transaction"
        )));
    }
    let row = ensure_row(conn, agent_id, namespace).map_err(QuotaCheckError::Sql)?;
    if !ai_memory_core::trust_kernel::replay_and_backoff::evaluate_quota_admission(
        row.current_storage_bytes,
        bytes,
        row.max_storage_bytes,
    ) {
        return Err(QuotaCheckError::Quota(QuotaError {
            agent_id: agent_id.to_string(),
            namespace: namespace.to_string(),
            limit: QuotaLimit::StorageBytes,
            current: row.current_storage_bytes,
            max: row.max_storage_bytes,
        }));
    }
    // Storage bytes are cumulative (never daily-reset), so no
    // day-roll branch is needed — just accumulate.
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "UPDATE agent_quotas SET
               current_storage_bytes = current_storage_bytes + ?1,
               updated_at = ?2
             WHERE agent_id = ?3 AND namespace = ?4",
        params![bytes, now, agent_id, namespace],
    )
    .map_err(quota_update_failed)?;
    Ok(())
}

/// Test-only wrapper around [`check_and_record_storage_only_in_transaction`].
///
/// # Errors
/// Returns a quota refusal or a database error. Requires an active transaction.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn check_and_record_storage_only_in_transaction_for_test(
    conn: &Connection,
    agent_id: &str,
    namespace: &str,
    bytes: i64,
) -> std::result::Result<(), QuotaCheckError> {
    check_and_record_storage_only_in_transaction(conn, agent_id, namespace, bytes)
}

/// FBL-12 (v1.0.0 pre-ship 3x7) — charge the positive storage-byte
/// GROWTH of a content-growing UPDATE against the row owner's
/// per-namespace storage cap.
///
/// The update funnels (MCP `memory_update`, HTTP `PUT /memories/{id}`,
/// the `content_append`/`content_replace` patch primitive) historically
/// bypassed the storage-bytes quota entirely — only `insert` charged it
/// — so an agent could grow each stored row to `MAX_CONTENT_SIZE`
/// (64 KiB) while its `current_storage_bytes` counter reflected only the
/// store-time bytes. That defeats the quota's stated blast-radius
/// purpose (an agent nominally capped at 100 MiB could occupy multi-GB).
///
/// `old_bytes` / `new_bytes` are the `(title + content + serialized
/// metadata)` byte counts BEFORE and AFTER the update, computed with the
/// same accounting the write path uses ([`coordination_payload_bytes`]).
///
/// - `delta <= 0` (a shrink or no-op): returns `Ok(())` WITHOUT charging
///   or refunding — the update never gets cheaper to store than its
///   original charge, mirroring the conservative posture of the insert
///   path (a caller cannot bank storage credit by shrinking a row).
/// - `delta > 0`: charges the delta via [`check_and_record_storage_only`]
///   (atomic `BEGIN IMMEDIATE`, storage-cap enforced, daily write-count
///   untouched because an update is not a net-new memory). When the
///   growth would breach `max_storage_bytes` the charge is refused with
///   [`QuotaCheckError::Quota`] and the caller MUST refuse the update
///   (fail-closed) — the growth never lands.
///
/// The caller refunds the returned delta via [`refund_storage_only`] if
/// the subsequent update itself fails (e.g. a `VersionConflict`), so a
/// retry storm on a conflicting update cannot slowly inflate the
/// counter.
///
/// # Errors
///
/// - [`QuotaCheckError::Quota`] when the growth would exceed
///   `max_storage_bytes`.
/// - [`QuotaCheckError::Sql`] when the substrate read or write fails.
pub fn charge_update_growth(
    conn: &Connection,
    agent_id: &str,
    namespace: &str,
    old_bytes: i64,
    new_bytes: i64,
) -> std::result::Result<i64, QuotaCheckError> {
    let delta = new_bytes.saturating_sub(old_bytes);
    if delta <= 0 {
        return Ok(0);
    }
    check_and_record_storage_only(conn, agent_id, namespace, delta)?;
    Ok(delta)
}

/// v0.7 K8 — record a successful write against the
/// `(agent_id, namespace)` quota counters. Called AFTER the underlying
/// insert succeeds so a failed store does not consume quota.
///
/// **DEPRECATED for new code paths**: prefer [`check_and_record`]
/// which combines the check + record into a single atomic transaction
/// (closes H12 TOCTOU). `record_op` remains for callers (and tests)
/// that bypass the check phase entirely.
///
/// If the stored `day_started_at` rolled over since the row was last
/// touched, the daily counters are reset before the new op posts —
/// matching the inline-roll semantics in [`check_quota`] so the two
/// stay coherent without an intervening sweep.
///
/// # Errors
///
/// Wrapped SQL errors on update failure.
pub fn record_op(conn: &Connection, agent_id: &str, namespace: &str, op: QuotaOp) -> Result<()> {
    // ensure_row is idempotent so callers that skip check_quota (none
    // today, but defensive) still produce a coherent counter.
    let row = ensure_row(conn, agent_id, namespace)?;
    let now = chrono::Utc::now().to_rfc3339();
    let today = day_bucket(&now);
    let stored_day = day_bucket(&row.day_started_at);
    let day_rolled = stored_day != today;

    match op {
        QuotaOp::Memory { bytes } => {
            if day_rolled {
                conn.execute(
                    "UPDATE agent_quotas SET
                       current_memories_today = 1,
                       current_links_today = 0,
                       current_storage_bytes = current_storage_bytes + ?1,
                       day_started_at = ?2,
                       updated_at = ?2
                     WHERE agent_id = ?3 AND namespace = ?4",
                    params![bytes, now, agent_id, namespace],
                )?;
            } else {
                conn.execute(
                    "UPDATE agent_quotas SET
                       current_memories_today = current_memories_today + 1,
                       current_storage_bytes = current_storage_bytes + ?1,
                       updated_at = ?2
                     WHERE agent_id = ?3 AND namespace = ?4",
                    params![bytes, now, agent_id, namespace],
                )?;
            }
        }
        QuotaOp::Link => {
            if day_rolled {
                conn.execute(
                    "UPDATE agent_quotas SET
                       current_memories_today = 0,
                       current_links_today = 1,
                       day_started_at = ?1,
                       updated_at = ?1
                     WHERE agent_id = ?2 AND namespace = ?3",
                    params![now, agent_id, namespace],
                )?;
            } else {
                conn.execute(
                    "UPDATE agent_quotas SET
                       current_links_today = current_links_today + 1,
                       updated_at = ?1
                     WHERE agent_id = ?2 AND namespace = ?3",
                    params![now, agent_id, namespace],
                )?;
            }
        }
    }
    Ok(())
}
