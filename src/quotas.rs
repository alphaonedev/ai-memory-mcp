// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 Track K, Task K8 — per-agent + per-namespace rate limits +
//! storage caps.
//!
//! Each `(agent_id, namespace)` tuple gets a single row in the
//! `agent_quotas` table tracking three rolling-window counters
//! (memories written today, storage bytes consumed lifetime, links
//! written today) against three limits (`max_memories_per_day`,
//! `max_storage_bytes`, `max_links_per_day`). The `store_memory` +
//! `memory_link` write paths consult [`check_and_record`] before
//! committing; on exceeded limit the call returns a [`QuotaError`]
//! naming the limit that was hit, which the MCP layer maps to a
//! `QUOTA_EXCEEDED` diagnostic.
//!
//! Enforcement scope (#1621): quotas gate the daemon-facing write
//! surfaces — MCP `memory_store` / `memory_link` and HTTP
//! `POST /api/v1/memories` / `POST /api/v1/links`. CLI one-shot
//! writes are operator-as-actor and deliberately uncharged (the same
//! exemption principle as the L1-6 governance pre-write hook, which
//! the CLI binaries do not install); CLI writes likewise fire no
//! webhook dispatch. K8 limits target NHI agents reaching the
//! substrate through a daemon, not the operator at the shell.
//!
//! Daily counters reset at UTC midnight via [`reset_daily`], driven by
//! the K8 sweep loop wired into `daemon_runtime::bootstrap_serve` —
//! same lifecycle shape as the K2 pending-actions sweeper and the I3
//! transcript-lifecycle sweeper.
//!
//! ## Per-namespace dimension (v0.7.0 #1156, schema v50)
//!
//! Pre-v50 the substrate keyed quota accounting on `agent_id` alone:
//! an agent that wrote generously in a personal scratch namespace
//! starved their writes against a shared namespace because the same
//! daily cap applied to both. v50 extends the PK to
//! `(agent_id, namespace)` so per-namespace allotments hold even when
//! a single agent operates across many namespaces. Operators carving
//! tight blast-radius limits on a single shared namespace no longer
//! need to lower the agent's overall cap.
//!
//! The sentinel namespace string `_global` (underscore prefix puts it
//! outside the validated namespace charset, so no caller-supplied
//! namespace can collide) carries forward every pre-v50 row's
//! accounting verbatim. Callers that do not have a per-namespace
//! context to pass (boundary layers, the daily-reset sweep, the
//! legacy aggregate view) use `_global` to land on the
//! historically-shaped row.
//!
//! ## NSA CSI MCP mapping
//!
//! This module backs **NSA recommendation (c)** "Implement strict
//! input validation and authorization checks" and **NSA concern (h)**
//! "Denial of service" by giving operators per-namespace blast-radius
//! controls on a compromised or misbehaving agent. Defense-in-depth
//! on top of the seven-layer DoS substrate documented in
//! `docs/compliance/nsa-csi-mcp-security-mapping.md`.
//!
//! Compiled defaults: 1000 memories/day, 100 MiB storage cap, 5000
//! links/day. Defaults are deliberately generous so the K8 substrate is
//! invisible to small-scale operations; tuning down is per-deployment.

use anyhow::Result;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

/// Sentinel namespace string used by the v50 backwards-compat path
/// and by every call site that lacks a per-namespace context.
///
/// The leading underscore visibly separates the sentinel from
/// user-supplied namespaces by convention; while
/// [`crate::validate::validate_namespace`] does not strictly reject
/// `_`-prefixed identifiers, the substrate convention is that
/// operators don't use them for user data.
///
/// Pre-v50 rows backfill to this namespace during the v50 schema
/// migration; the MCP tool / HTTP route boundary defaults to this
/// string when the caller omits the optional `namespace` argument.
mod queries;

#[cfg(test)]
mod quotas_extra_tests;
#[cfg(test)]
mod quotas_tests;

pub use queries::{
    check_memory_quota, default_status, list_status, memory_charge_bytes, peek_status,
};
pub(crate) use queries::{day_bucket, load_row, quota_update_failed};

pub const GLOBAL_NAMESPACE: &str = "_global";

/// #4359 — reserved sentinel namespace of the per-SENDER notify aggregate
/// row. The per-`(sender, recipient-inbox-namespace)` quota row (#3358) is
/// opened fresh for every distinct recipient, so it bounds notifies per
/// recipient, not per sender; this row is charged once per notify across ALL
/// recipients and carries the same daily ceiling (existing defaults, no new
/// knob). COUNT-ONLY: storage bytes stay on the per-namespace row, because
/// an inbox delete never refunds an aggregate byte charge.
/// Excluded from the namespace-omitted aggregate rollups
/// ([`get_aggregate_status`]) so a notify is not reported twice; it stays
/// visible via [`list_status`] and `get_status(agent, NOTIFY_AGGREGATE_NAMESPACE)`.
pub const NOTIFY_AGGREGATE_NAMESPACE: &str = "_notify";

/// Default daily memory store ceiling per (agent, namespace). Generous;
/// tune down per-deployment by overwriting the row's
/// `max_memories_per_day` after it auto-inserts on first use.
pub const DEFAULT_MAX_MEMORIES_PER_DAY: i64 = 1000;

/// Default lifetime storage cap per (agent, namespace) (100 MiB).
/// Counts the (title + content + metadata) byte length of every memory
/// the agent writes; not reset by the daily sweep.
pub const DEFAULT_MAX_STORAGE_BYTES: i64 = 100 * 1024 * 1024;

/// Default daily link creation ceiling per (agent, namespace). Same
/// shape as the memory ceiling; reset to 0 at UTC midnight.
pub const DEFAULT_MAX_LINKS_PER_DAY: i64 = 5000;

/// Operator-resolved quota defaults stamped at quota-row auto-insert.
///
/// The three quota ceilings live per-row in `agent_quotas`, but a row
/// only materialises on first use — at which point [`ensure_row`] stamps
/// these values. Pre-this-change the stamp used the compiled
/// `DEFAULT_MAX_*` constants directly, so the only way to raise a cap was
/// an out-of-band `UPDATE`. Now the daemon installs operator-resolved
/// values (from `[limits]` / `AI_MEMORY_MAX_*`) at boot via
/// [`set_quota_defaults`], and every fresh row inherits the operator's
/// configured ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaDefaults {
    /// Per-(agent, namespace) daily memory-write ceiling.
    pub max_memories_per_day: i64,
    /// Per-(agent, namespace) lifetime storage cap in bytes.
    pub max_storage_bytes: i64,
    /// Per-(agent, namespace) daily link-creation ceiling.
    pub max_links_per_day: i64,
}

impl Default for QuotaDefaults {
    /// The compiled fallback — used in CLI / unit-test contexts where
    /// the daemon never installed operator overrides.
    fn default() -> Self {
        Self {
            max_memories_per_day: DEFAULT_MAX_MEMORIES_PER_DAY,
            max_storage_bytes: DEFAULT_MAX_STORAGE_BYTES,
            max_links_per_day: DEFAULT_MAX_LINKS_PER_DAY,
        }
    }
}

static QUOTA_DEFAULTS: std::sync::OnceLock<QuotaDefaults> = std::sync::OnceLock::new();

/// Install the operator-resolved quota defaults. Idempotent — the first
/// successful set wins (subsequent calls are ignored), matching the
/// once-at-boot lifecycle. Called from `daemon_runtime::run` so serve,
/// MCP, and CLI write paths all stamp the same operator-configured
/// ceilings.
pub fn set_quota_defaults(defaults: QuotaDefaults) {
    let _ = QUOTA_DEFAULTS.set(defaults);
}

/// Resolved quota defaults for the auto-insert path. Falls back to
/// [`QuotaDefaults::default`] (the compiled `DEFAULT_MAX_*` constants)
/// when the daemon never installed operator overrides.
#[must_use]
pub fn quota_defaults() -> QuotaDefaults {
    QUOTA_DEFAULTS.get().copied().unwrap_or_default()
}

/// Which write operation to charge against the agent's quota.
///
/// Variants:
/// - [`QuotaOp::Memory`] — one memory store. Charges 1 against
///   `current_memories_today` and `bytes` against `current_storage_bytes`.
/// - [`QuotaOp::Link`] — one link create. Charges 1 against
///   `current_links_today`. Storage is unaffected (links are a single
///   row keyed on a 3-tuple, not user-supplied bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaOp {
    /// Storing one memory of `bytes` payload size. The byte count is
    /// the sum of (title + content + metadata) lengths — same shape the
    /// `current_storage_bytes` counter accumulates.
    Memory { bytes: i64 },
    /// Creating one link. Single-row insert; no storage delta.
    Link,
}

/// Which limit was hit. The MCP error string surfaces this name so a
/// caller can switch on it without parsing the human-readable message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaLimit {
    /// `current_memories_today >= max_memories_per_day` after the
    /// pending op would post.
    MemoriesPerDay,
    /// `current_storage_bytes + op.bytes > max_storage_bytes`.
    StorageBytes,
    /// `current_links_today >= max_links_per_day` after the pending op
    /// would post.
    LinksPerDay,
}

impl QuotaLimit {
    /// Canonical lower-snake-case name for diagnostic strings + the
    /// MCP wire format.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MemoriesPerDay => "memories_per_day",
            Self::StorageBytes => "storage_bytes",
            Self::LinksPerDay => "links_per_day",
        }
    }
}

/// Failure returned by [`check_quota`] when a write would push the
/// agent's counters past one of the three limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaError {
    /// Agent whose quota was exceeded.
    pub agent_id: String,
    /// Namespace whose quota was exceeded (v50; #1156). Pre-v50
    /// surfaces always reported `_global` here for byte-for-byte
    /// compatibility with the legacy single-PK accounting.
    pub namespace: String,
    /// Which limit was hit.
    pub limit: QuotaLimit,
    /// The current value of the counter the limit applies to.
    pub current: i64,
    /// The configured ceiling.
    pub max: i64,
}

impl std::fmt::Display for QuotaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "QUOTA_EXCEEDED: agent {} namespace {} hit {} (current={}, max={})",
            self.agent_id,
            self.namespace,
            self.limit.as_str(),
            self.current,
            self.max,
        )
    }
}

impl std::error::Error for QuotaError {}

/// Snapshot of one `(agent_id, namespace)` quota row, returned by
/// [`get_status`] and surfaced over the MCP `memory_quota_status`
/// tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaStatus {
    pub agent_id: String,
    /// Per-namespace dimension (v50, #1156). `_global` for callers
    /// that did not pass a namespace; otherwise the caller-supplied
    /// namespace string. The aggregate-view path
    /// ([`get_aggregate_status`]) reports `_global` here too because
    /// the rollup is keyed by `agent_id` alone.
    #[serde(default = "default_namespace")]
    pub namespace: String,
    pub max_memories_per_day: i64,
    pub max_storage_bytes: i64,
    pub max_links_per_day: i64,
    pub current_memories_today: i64,
    pub current_storage_bytes: i64,
    pub current_links_today: i64,
    pub day_started_at: String,
    pub created_at: String,
    pub updated_at: String,
}

fn default_namespace() -> String {
    GLOBAL_NAMESPACE.to_string()
}

/// Wire-shape error for [`check_quota`] — separates the "the agent
/// hit the limit" case from "the substrate read failed" so callers can
/// surface the former as a `QUOTA_EXCEEDED` diagnostic and the latter
/// as a 500-class internal error.
#[derive(Debug)]
pub enum QuotaCheckError {
    /// The pending op would exceed one of the three limits.
    Quota(QuotaError),
    /// The substrate read failed (DB error, missing migration, etc.).
    Sql(anyhow::Error),
}

impl std::fmt::Display for QuotaCheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Quota(q) => std::fmt::Display::fmt(q, f),
            Self::Sql(e) => write!(f, "quota check substrate error: {e}"),
        }
    }
}

impl std::error::Error for QuotaCheckError {}

/// #1558 batch 5 wave 2 — canonical refund-failure WARN line shared by
/// the three quota-refund rollback sites (HTTP create, MCP store, MCP
/// link). Message bytes identical to the prior inline `tracing::warn!`.
pub(crate) fn log_refund_op_failed(agent_id: &str, e: &dyn std::fmt::Display) {
    tracing::warn!("quota refund_op failed for agent {agent_id}: {e}");
}

/// #4359 — undo [`check_and_record_notify`] after a downstream failure.
///
/// # Errors
/// Wrapped SQL errors on update failure (both refunds are attempted).
pub fn refund_notify(conn: &Connection, sender: &str, namespace: &str, bytes: i64) -> Result<()> {
    let ns = refund_op(conn, sender, namespace, QuotaOp::Memory { bytes });
    let agg = refund_op(
        conn,
        sender,
        NOTIFY_AGGREGATE_NAMESPACE,
        QuotaOp::Memory { bytes: 0 },
    );
    ns.and(agg)
}

/// v0.7 K8 / H12 — refund a previously-recorded op. Used by callers
/// that have already incremented the counters via
/// [`check_and_record`] but whose downstream insert failed AFTER the
/// quota commit. Decrements the same counters [`check_and_record`]
/// incremented; storage bytes is decremented for `QuotaOp::Memory`.
///
/// Counters never go below zero (saturating) so a buggy double-refund
/// cannot poison the substrate.
///
/// ## v0.7.0 #1156 — per-namespace dimension
///
/// Pass the same `(agent_id, namespace)` pair the matching
/// [`check_and_record`] call used so the refund lands on the same
/// accounting row.
///
/// # Errors
///
/// Wrapped SQL errors on update failure.
pub fn refund_op(conn: &Connection, agent_id: &str, namespace: &str, op: QuotaOp) -> Result<()> {
    let now = chrono::Utc::now().to_rfc3339();
    match op {
        QuotaOp::Memory { bytes } => {
            conn.execute(
                "UPDATE agent_quotas SET
                   current_memories_today = MAX(current_memories_today - 1, 0),
                   current_storage_bytes = MAX(current_storage_bytes - ?1, 0),
                   updated_at = ?2
                 WHERE agent_id = ?3 AND namespace = ?4",
                params![bytes, now, agent_id, namespace],
            )?;
        }
        QuotaOp::Link => {
            conn.execute(
                "UPDATE agent_quotas SET
                   current_links_today = MAX(current_links_today - 1, 0),
                   updated_at = ?1
                 WHERE agent_id = ?2 AND namespace = ?3",
                params![now, agent_id, namespace],
            )?;
        }
    }
    Ok(())
}

/// #1807 — byte estimate for a coordination create (action / signal /
/// checkpoint). Sums the UTF-8 lengths of the string fields plus the
/// serialized lengths of the JSON payload fields, saturating to `i64::MAX`.
/// Mirrors the `(title + content + serialized-metadata)` accounting the
/// memory write path uses so the same per-namespace storage cap applies
/// uniformly to coordination objects (which were previously unquota'd +
/// payload-unbounded). 5-agent review (memory `4d3ea1c5`) deemed #1807
/// legitimate; this is the precedent-copy of the federation-receive
/// `check_and_record_storage_only` accounting.
#[must_use]
pub fn coordination_payload_bytes(strs: &[&str], jsons: &[&serde_json::Value]) -> i64 {
    let total: usize = strs.iter().map(|s| s.len()).sum::<usize>()
        + jsons
            .iter()
            .map(|v| serde_json::to_string(v).map(|s| s.len()).unwrap_or(0))
            .sum::<usize>();
    i64::try_from(total).unwrap_or(i64::MAX)
}

/// #1544 — refund a storage-only charge made by
/// [`check_and_record_storage_only`]: decrements `current_storage_bytes`
/// only (the daily write-count is never incremented on the receive
/// path). Saturating at zero, mirroring [`refund_op`] for the storage
/// dimension.
///
/// # Errors
///
/// Wrapped SQL errors on update failure.
pub fn refund_storage_only(
    conn: &Connection,
    agent_id: &str,
    namespace: &str,
    bytes: i64,
) -> Result<()> {
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "UPDATE agent_quotas SET
           current_storage_bytes = MAX(current_storage_bytes - ?1, 0),
           updated_at = ?2
         WHERE agent_id = ?3 AND namespace = ?4",
        params![bytes, now, agent_id, namespace],
    )?;
    Ok(())
}

/// v0.7 K8 — daily counter reset. Zeros `current_memories_today` +
/// `current_links_today` for every `(agent_id, namespace)` row whose
/// `day_started_at` is not the current UTC date. Driven by the K8
/// sweep loop on a 60-second cadence; the inline-roll branch in
/// [`check_quota`] / [`record_op`] is the per-write fallback so the
/// substrate stays honest even if the sweeper is delayed.
///
/// Operates across every namespace in one statement — no per-namespace
/// loop is needed because the WHERE clause hits every stale row by
/// definition.
///
/// Returns the number of rows that were reset (0 when no agent has
/// crossed midnight since the previous sweep).
///
/// # Errors
///
/// Wrapped SQL errors on update failure.
pub fn reset_daily(conn: &Connection) -> Result<usize> {
    // Wave-2 B10 — OUT-OF-PLANE for record-stop: this is a quota
    // calendar roll (`agent_quotas` day-bucket), not record-plane
    // content. Freezing it under stop would leave daily caps stuck
    // across a resume. B7 allowlist keeps the write-SQL exception.
    let now = chrono::Utc::now().to_rfc3339();
    let today = day_bucket(&now);
    let affected = conn.execute(
        "UPDATE agent_quotas SET
           current_memories_today = 0,
           current_links_today = 0,
           day_started_at = ?1,
           updated_at = ?1
         WHERE substr(day_started_at, 1, 10) <> ?2",
        params![now, today],
    )?;
    Ok(affected)
}
