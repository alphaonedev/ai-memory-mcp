// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;
use rusqlite::Connection;

use crate::db;
use crate::models::{ConfidenceSource, Memory, Tier};

use super::{
    AutonomyPassReport, CURATOR_NAMESPACE, CURATOR_REPORT_TTL_HOURS, CURATOR_REPORTS_NAMESPACE,
    CURATOR_SOURCE_LABEL, RollbackEntry,
};

/// #1558 batch 5 wave 2 — canonical `"rollback-log write failed: {e}"`
/// report-error line shared by the three [`persist_rollback_entry`]
/// failure sites in the autonomy passes. Byte-identical message.
pub(super) fn rollback_log_write_failed(e: &dyn std::fmt::Display) -> String {
    format!("rollback-log write failed: {e}")
}

pub(super) fn persist_rollback_entry(conn: &Connection, entry: &RollbackEntry) -> Result<()> {
    db::insert(conn, &build_rollback_memory(entry)?)?;
    Ok(())
}

/// v1.0.0 #3692 — the metadata key that marks a `_curator/rollback` entry
/// as WRITE-AHEAD: written before the destructive merge, with an empty
/// `result_id`, and committed (the key cleared, the id filled) only after
/// the merge verified. An entry still pending after a crash holds the exact
/// originals; `reverse_rollback_entry` restores them and skips the summary
/// delete it cannot name.
pub const ROLLBACK_PENDING_KEY: &str = "pending";

/// The `_curator/rollback` row metadata for `entry` — ONE shape for the
/// write-ahead row, its commit and the plain (post-hoc) entries.
fn rollback_entry_metadata(entry: &RollbackEntry, pending: bool) -> serde_json::Value {
    // #8758 — a rollback row holds verbatim source snapshots, so it is
    // stamped explicitly `private` (the narrowest arm, owner `ai:curator`):
    // never NULL and never wider than any source it copies.
    let mut meta = serde_json::json!({
        "agent_id": crate::identity::sentinels::AI_CURATOR,
        "action": entry.action_tag(),
        "why_trace": crate::storage::WHY_TRACE_SUBSTRATE_SYSTEM,
        crate::META_KEY_SCOPE: crate::models::MemoryScope::Private.as_str(),
    });
    if pending {
        meta[ROLLBACK_PENDING_KEY] = serde_json::Value::Bool(true);
    }
    meta
}

/// v1.0.0 #3692 — the write-ahead `Consolidate` entry for `originals`: the
/// snapshot the rollback log holds BEFORE `consolidate` deletes or
/// tombstones a single source. `result_id` is empty until the commit.
#[must_use]
pub(crate) fn write_ahead_entry(originals: &[Memory]) -> RollbackEntry {
    RollbackEntry::Consolidate {
        originals: originals.to_vec(),
        result_id: String::new(),
    }
}

/// v1.0.0 #3692 — the `_curator/rollback` row for a write-ahead entry
/// (tagged [`ROLLBACK_PENDING_KEY`]). Backend-agnostic: the SAL pass stores
/// it through `MemoryStore::store`, the sqlite Pass-1 through `db::insert`.
pub(crate) fn build_write_ahead_memory(originals: &[Memory]) -> Result<Memory> {
    let entry = write_ahead_entry(originals);
    let mut mem = build_rollback_memory(&entry)?;
    mem.metadata = rollback_entry_metadata(&entry, true);
    Ok(mem)
}

/// v1.0.0 #3692 — the committed content + metadata for a write-ahead row
/// once the merge that minted `result_id` verified: the same
/// [`RollbackEntry::Consolidate`] with the id filled and the pending mark
/// cleared. Returned as `(content, metadata)` so each backend applies it
/// through its own update funnel.
pub(crate) fn commit_write_ahead_patch(
    originals: &[Memory],
    result_id: &str,
) -> Result<(String, serde_json::Value)> {
    let entry = RollbackEntry::Consolidate {
        originals: originals.to_vec(),
        result_id: result_id.to_string(),
    };
    Ok((
        serde_json::to_string(&entry)?,
        rollback_entry_metadata(&entry, false),
    ))
}

/// sqlite twin of the write-ahead: persist the pending row, returning its id.
pub(super) fn persist_write_ahead(conn: &Connection, originals: &[Memory]) -> Result<String> {
    let mem = build_write_ahead_memory(originals)?;
    db::insert(conn, &mem)?;
    Ok(mem.id)
}

/// sqlite twin of the commit: fill the id, clear the pending mark. The row
/// keeps its title/tier/etc.; only content + metadata change.
pub(super) fn commit_write_ahead(
    conn: &Connection,
    entry_id: &str,
    originals: &[Memory],
    result_id: &str,
) -> Result<()> {
    let (content, metadata) = commit_write_ahead_patch(originals, result_id)?;
    let (found, _) = db::update(
        conn,
        entry_id,
        None,
        Some(&content),
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&metadata),
    )?;
    if !found {
        anyhow::bail!("rollback write-ahead entry {entry_id} vanished before its commit");
    }
    Ok(())
}

/// Build the `_curator/rollback` `Memory` row for a [`RollbackEntry`] —
/// the serialised, operator-reversible snapshot that
/// [`reverse_rollback_entry`] (and `ai-memory curator --rollback`)
/// consumes. Extracted so the backend-agnostic SAL `ConsolidationPass`
/// (#1745) can persist a byte-identical rollback row via
/// [`crate::store::MemoryStore::store`] instead of a raw `Connection`,
/// keeping the two consolidation paths' rollback rows interchangeable.
pub(crate) fn build_rollback_memory(entry: &RollbackEntry) -> Result<Memory> {
    let now = chrono::Utc::now();
    let ts = now.to_rfc3339();
    Ok(Memory {
        cid: None, // v0.9.0 G8 (#1825) — stamped by db::insert / read via row_to_memory
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: format!("{CURATOR_NAMESPACE}/rollback"),
        title: format!("curator {} @ {}", entry.action_tag(), ts),
        content: serde_json::to_string(entry)?,
        tags: vec![
            "_curator".to_string(),
            "_rollback".to_string(),
            entry.action_tag().to_string(),
        ],
        priority: 3,
        confidence: 1.0,
        source: CURATOR_SOURCE_LABEL.to_string(),
        access_count: 0,
        created_at: ts.clone(),
        updated_at: ts,
        last_accessed_at: None,
        expires_at: None,
        // #2110 — curator rollback rows are substrate-authored, reached via a
        // direct `db::insert`; record the substrate why_trace so the write
        // satisfies AI_MEMORY_REQUIRE_WHY_TRACE without a kind-exemption hole.
        metadata: rollback_entry_metadata(entry, false),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    })
}

/// Write the cycle's report as a memory in `_curator/reports/<ts>`
/// so other agents can recall "what did the curator do".
pub fn persist_self_report(
    conn: &Connection,
    cycle_duration_ms: u128,
    pass_report: &AutonomyPassReport,
    auto_tagged: usize,
    contradictions_found: usize,
    // Issue #816 — count of `__persona_<entity_id>_v<n>` rows the
    // curator's auto-persona sweep produced this cycle. Surfaces in the
    // self-report JSON alongside the existing per-pass counters so an
    // operator inspecting `_curator/reports/*` can audit auto-persona
    // activity over time without joining against the persona rows
    // themselves.
    personas_generated: usize,
    errors_total: usize,
) -> Result<()> {
    let now = chrono::Utc::now();
    let ts = now.to_rfc3339();
    let body = serde_json::json!({
        "cycle_ts": ts,
        "cycle_duration_ms": cycle_duration_ms,
        "auto_tagged": auto_tagged,
        "contradictions_found": contradictions_found,
        "personas_generated": personas_generated,
        "clusters_formed": pass_report.clusters_formed,
        "memories_consolidated": pass_report.memories_consolidated,
        "memories_forgotten": pass_report.memories_forgotten,
        "priority_adjustments": pass_report.priority_adjustments,
        "rollback_entries_written": pass_report.rollback_entries_written,
        // v1.0.0 — dry-run companion (rows a live cycle WOULD have written)
        // and the reversibility-degraded flag. `rollback_log_degraded` is
        // the one an operator must never miss: it means an applied action
        // has no rollback row, so the cycle halted its remaining
        // destructive work rather than compounding irreversible changes.
        "rollback_entries_simulated": pass_report.rollback_entries_simulated,
        "rollback_log_degraded": pass_report.rollback_log_degraded,
        "autonomy_ops_attempted": pass_report.operations_attempted,
        "autonomy_ops_skipped_cap": pass_report.operations_skipped_cap,
        "errors_total": errors_total,
    });
    let mem = Memory {
        cid: None, // v0.9.0 G8 (#1825) — stamped by db::insert / read via row_to_memory
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        // v1.0.0 #3345 — SHORT tier with an EXPLICIT 24 h expiry. Pre-fix this
        // row was `Tier::Mid` with `expires_at: None`, i.e. a permanent
        // first-class memory minted once per sweep: 287/day on the certified
        // f1 tier, 24,930 rows (97% of the store) against 512 real memories.
        // A self-report is bookkeeping ABOUT the store, not knowledge IN it.
        tier: Tier::Short,
        namespace: CURATOR_REPORTS_NAMESPACE.to_string(),
        title: format!("curator cycle @ {ts}"),
        content: serde_json::to_string_pretty(&body)?,
        tags: vec!["_curator".to_string(), "_report".to_string()],
        priority: 2,
        confidence: 1.0,
        source: CURATOR_SOURCE_LABEL.to_string(),
        access_count: 0,
        created_at: ts.clone(),
        updated_at: ts,
        last_accessed_at: None,
        // v1.0.0 #3345 — bounded retention (see CURATOR_REPORT_TTL_HOURS).
        // Stamped explicitly rather than left to the tier default so the
        // retention this row promises is legible in the row itself.
        expires_at: Some((now + chrono::Duration::hours(CURATOR_REPORT_TTL_HOURS)).to_rfc3339()),
        // #2110 — curator self-report rows are substrate-authored (direct
        // `db::insert`); record the substrate why_trace.
        metadata: serde_json::json!({
            "agent_id": crate::identity::sentinels::AI_CURATOR,
            "why_trace": crate::storage::WHY_TRACE_SUBSTRATE_SYSTEM,
        }),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    db::insert(conn, &mem)?;
    Ok(())
}
