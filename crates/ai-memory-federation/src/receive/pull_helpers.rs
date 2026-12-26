// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pulled-lineage replication, reputation-forged-attestation refusal,
//! SwarmGuard commit, and SQLite inbound-taint helpers extracted from
//! `receive/helpers.rs` and `receive/sal.rs` to keep both modules under their
//! `QUAL-10` ceilings.

use super::helpers::catchup_page_limit;
#[cfg(feature = "sal")]
use super::helpers::catchup_refuse;

/// `#10830` (`NHI-P1-6`) — extract `lineage_records[]` from a `/sync/since`
/// response body, capped at `catchup_page_limit(body)` to bound deserialization.
#[must_use]
pub fn extract_pulled_lineage_records(
    body: &serde_json::Value,
) -> Vec<crate::identity::lineage::WireLineageRecord> {
    let cap = catchup_page_limit(body);
    let Some(items) = body
        .get(crate::receive_auth::LANE_LINEAGE_RECORDS)
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };
    items
        .iter()
        .take(cap)
        .filter_map(|v| serde_json::from_value(v.clone()).ok())
        .collect()
}

/// `#10830` (`NHI-P1-6`) — apply pulled `lineage_records[]` on SQLite,
/// returning `DeferredUnregistered` records when `collect_deferred` is true.
pub fn apply_pulled_lineage_sqlite<'a>(
    conn: &rusqlite::Connection,
    peer_id: &str,
    records: &[&'a crate::identity::lineage::WireLineageRecord],
    collect_deferred: bool,
) -> Vec<&'a crate::identity::lineage::WireLineageRecord> {
    let mut deferred = Vec::new();
    for rec in records {
        match crate::db::apply_inbound_lineage_record(conn, rec) {
            Ok(crate::identity::lineage::InboundLineageOutcome::Applied) => {
                tracing::info!(
                    peer_id,
                    agent_id = %rec.agent_id,
                    epoch = rec.epoch,
                    "catchup (sqlite): applied federated lineage record"
                );
            }
            Ok(crate::identity::lineage::InboundLineageOutcome::Noop) => {}
            Ok(crate::identity::lineage::InboundLineageOutcome::DeferredUnregistered) => {
                if collect_deferred {
                    deferred.push(*rec);
                }
            }
            Ok(crate::identity::lineage::InboundLineageOutcome::Rejected(reason)) => {
                crate::peer_reputation::global_peer_reputation().record_violation(
                    peer_id,
                    crate::peer_reputation::ViolationKind::ForgedSignature,
                );
                tracing::warn!(
                    peer_id,
                    agent_id = %rec.agent_id,
                    epoch = rec.epoch,
                    reason = %reason,
                    "catchup (sqlite): rejected federated lineage record"
                );
            }
            Err(e) => {
                tracing::warn!(
                    peer_id,
                    agent_id = %rec.agent_id,
                    epoch = rec.epoch,
                    error = %e,
                    "catchup (sqlite): lineage apply error"
                );
            }
        }
    }
    deferred
}

/// `#10830` (`NHI-P1-6`) — apply pulled `lineage_records[]` via SAL store,
/// returning `DeferredUnregistered` records when `collect_deferred` is true.
#[cfg(feature = "sal")]
pub async fn apply_pulled_lineage_store<'a>(
    store: &dyn crate::store::MemoryStore,
    ctx: &crate::store::CallerContext,
    peer_id: &str,
    records: &[&'a crate::identity::lineage::WireLineageRecord],
    collect_deferred: bool,
) -> Vec<&'a crate::identity::lineage::WireLineageRecord> {
    let mut deferred = Vec::new();
    for rec in records {
        match store.apply_inbound_lineage_record(ctx, rec).await {
            Ok(crate::identity::lineage::InboundLineageOutcome::Applied) => {
                tracing::info!(
                    peer_id,
                    agent_id = %rec.agent_id,
                    epoch = rec.epoch,
                    "catchup (SAL): applied federated lineage record"
                );
            }
            Ok(crate::identity::lineage::InboundLineageOutcome::Noop) => {}
            Ok(crate::identity::lineage::InboundLineageOutcome::DeferredUnregistered) => {
                if collect_deferred {
                    deferred.push(*rec);
                }
            }
            Ok(crate::identity::lineage::InboundLineageOutcome::Rejected(reason)) => {
                crate::peer_reputation::global_peer_reputation().record_violation(
                    peer_id,
                    crate::peer_reputation::ViolationKind::ForgedSignature,
                );
                tracing::warn!(
                    peer_id,
                    agent_id = %rec.agent_id,
                    epoch = rec.epoch,
                    reason = %reason,
                    "catchup (SAL): rejected federated lineage record"
                );
            }
            Err(e) => {
                tracing::warn!(
                    peer_id,
                    agent_id = %rec.agent_id,
                    epoch = rec.epoch,
                    error = %e,
                    "catchup (SAL): lineage apply error"
                );
            }
        }
    }
    deferred
}

/// `#10830` (`STD2-NHI-P1-7`) — record a pull-path forged-signature violation
/// and settle the delivered row as `RefusalReason::Attestation`.
#[cfg(feature = "sal")]
pub(super) fn catchup_refuse_forged_attest(
    tracker: &mut crate::pull_cursor::PullCursorTracker,
    raw: &serde_json::Value,
    peer_id: &str,
    row_ts: &str,
) {
    crate::peer_reputation::global_peer_reputation().record_violation(
        peer_id,
        crate::peer_reputation::ViolationKind::ForgedSignature,
    );
    catchup_refuse(
        tracker,
        raw,
        peer_id,
        row_ts,
        crate::pull_cursor::RefusalReason::Attestation,
    );
}

/// `#10830` (`STD2-NHI-P1-7`) — disarm SwarmGuard probe and emit SQLite trip audit if tripped.
pub(super) fn pull_commit_swarm_guard_sqlite(
    conn: &rusqlite::Connection,
    mut probe: crate::swarm_guard::ProbeGuard<'_>,
    namespace: &str,
    tokens: u64,
) {
    probe.disarm();
    if let Some(snap) = crate::swarm_guard::global_guard().record_write(namespace, tokens) {
        crate::storage::swarm_guard_stop::emit_trip_audit_sqlite(conn, &snap);
    }
}

/// `#10646` G-05 — pre-apply inbound ancestor taint probe on SQLite, marking
/// `mem` contaminated when an ancestor is already tainted.
#[cfg(feature = "sal")]
pub(super) fn mark_inbound_taint_sqlite(
    conn: &rusqlite::Connection,
    mem: &mut crate::models::Memory,
) -> Option<String> {
    let inline_parents = crate::inbound_taint::collect_inline_parent_ids(mem, &[]);
    let root = match crate::inbound_taint::find_contaminated_ancestor_sqlite(
        conn,
        &mem.id,
        &inline_parents,
    ) {
        Ok(root) => root,
        Err(e) => {
            tracing::warn!(
                target: crate::inbound_taint::TRACE_TARGET,
                memory_id = %mem.id,
                error = %e,
                "catchup (sqlite): ancestor taint check failed"
            );
            None
        }
    };
    if let Some(root_ref) = root.as_deref() {
        crate::inbound_taint::mark_memory_contaminated(mem, root_ref);
    }
    root
}

/// `#10646` G-05 — post-apply SQLite ancestor taint stamp with warning on error.
#[cfg(feature = "sal")]
pub(super) fn stamp_inbound_taint_or_warn_sqlite(
    conn: &rusqlite::Connection,
    applied_id: &str,
    inbound_taint_root: Option<&str>,
) {
    if let Some(root) = inbound_taint_root
        && let Err(e) =
            crate::inbound_taint::stamp_inbound_contaminated_sqlite(conn, applied_id, root)
    {
        tracing::warn!(
            target: crate::inbound_taint::TRACE_TARGET,
            memory_id = %applied_id,
            contaminated_from = %root,
            error = %e,
            "catchup (sqlite): post-apply ancestor taint stamp failed"
        );
    }
}

#[cfg(test)]
#[path = "pull_helpers_tests.rs"]
mod tests;
