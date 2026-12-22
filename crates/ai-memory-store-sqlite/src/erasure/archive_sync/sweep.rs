// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Paced archive-bundle sweep loop for `erasure::archive_sync`.

use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension as _};

use super::payload::{bundle_is_current, bundle_one_row};
use super::state::{POISON_FAILURE_THRESHOLD, POISON_SKIP_SET_CAP};
use crate::erasure::store::{ERASURE_TRACE_TARGET, ErasureStore};

/// Max rows the sweep PROBES (filesystem stat + manifest read) per tick,
/// counting already-current rows — the bound that holds even when the
/// keyset frontier is pinned by a permanently-failing (poison) row, so a
/// single non-UTF-8 / non-finite row can no longer reopen the O(N)-per-tick
/// re-probe the frontier was meant to close (R3). Generously above the
/// bundling `limit` so it only bites under a pinned frontier.
pub const SWEEP_PROBE_BUDGET_PER_TICK: usize = 4096;

/// Report from one sweep pass.
#[derive(Debug, Default, Clone, Copy)]
pub struct SweepReport {
    /// Rows newly bundled this pass.
    pub bundled: usize,
    /// Rows already holding a current bundle (skipped).
    pub already_current: usize,
    /// Rows whose bundling failed (WARN-logged; retried next pass).
    pub failed: usize,
    /// Rows passed over this pass because they are in the process-static poison
    /// skip-set (#2225) — not re-attempted, and NOT allowed to pin the frontier
    /// so newer rows behind them are no longer starved. The explicit repair
    /// reset hook retries them.
    pub skipped_poison: usize,
    /// Rows not bundled because a durable purge-intent marker forbids minting
    /// a fresh copy while destruction may be racing in another process.
    pub skipped_purge_intent: usize,
}

/// Process-static state and test-barrier hooks supplied by the parent module.
pub(super) trait SweepHost {
    fn pause_before_publish_lock(&self);
    fn load_frontier(&self, dir: &Path) -> (String, String);
    fn save_frontier(&self, dir: &Path, frontier: (String, String));
    fn repair_retry_ids(&self, dir: &Path) -> Vec<String>;
    fn clear_repair_retry(&self, store: &ErasureStore, id: &str) -> bool;
    fn poison_retry_ids(&self, dir: &Path) -> Vec<String>;
    fn is_poison(&self, dir: &Path, id: &str) -> bool;
    fn record_bundle_failure(&self, dir: &Path, id: &str) -> bool;
    fn record_bundle_success(&self, dir: &Path, id: &str);
}

pub(super) fn sweep_archive_bundles<H: SweepHost>(
    conn: &Connection,
    store: &ErasureStore,
    limit: usize,
    host: &H,
) -> Result<SweepReport> {
    let mut report = SweepReport::default();
    let key = store.dir().to_path_buf();
    // A stale purge marker can be cleared by any process after an aborted
    // purge. This shared queue is consulted on every tick (independent of the
    // cached monotone frontier), so another process cannot re-persist a stale
    // frontier and strand the surviving row.
    for id in host.repair_retry_ids(&key).into_iter().take(limit) {
        let archived_at = conn
            .query_row(
                "SELECT archived_at FROM archived_memories WHERE id = ?1",
                [&id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?;
        if archived_at
            .as_ref()
            .is_some_and(|stamp| bundle_is_current(store, &id, stamp.as_deref()))
        {
            // A prior pass published successfully but could not compact the
            // retry file. Do not charge the paced work budget forever.
            let _ = host.clear_repair_retry(store, &id);
            continue;
        }
        match bundle_one_row(conn, store, &id, || host.pause_before_publish_lock()) {
            Ok(true) => {
                report.bundled += 1;
                host.clear_repair_retry(store, &id);
            }
            Ok(false) => report.skipped_purge_intent += 1,
            Err(error) => {
                report.failed += 1;
                tracing::warn!(
                    target: ERASURE_TRACE_TARGET,
                    bundle_id = %id,
                    %error,
                    "erasure sweep: aborted-purge retry still fails"
                );
            }
        }
    }
    // Durable poison retries run independently of the monotone frontier. A
    // real process restart reloads this bounded set, so a repaired poison row
    // behind the persisted frontier self-heals without rewinding the corpus.
    for id in host
        .poison_retry_ids(&key)
        .into_iter()
        .take(limit.saturating_sub(report.bundled + report.failed))
    {
        match bundle_one_row(conn, store, &id, || host.pause_before_publish_lock()) {
            Ok(true) => {
                report.bundled += 1;
                host.record_bundle_success(&key, &id);
            }
            Ok(false) => {
                report.skipped_purge_intent += 1;
                host.record_bundle_success(&key, &id);
            }
            Err(error) => {
                report.failed += 1;
                tracing::warn!(
                    target: ERASURE_TRACE_TARGET,
                    bundle_id = %id,
                    %error,
                    "erasure sweep: durable poison retry still fails"
                );
            }
        }
    }
    let (front_at, front_id) = host.load_frontier(&key);
    let mut stmt = conn
        .prepare(
            "SELECT id, archived_at FROM archived_memories \
             WHERE ?1 = '' OR archived_at > ?1 OR (archived_at = ?1 AND id > ?2) \
             ORDER BY archived_at ASC, id ASC",
        )
        .context("erasure sweep: archive scan prepare")?;
    let rows = stmt
        .query_map([front_at.as_str(), front_id.as_str()], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })
        .context("erasure sweep: archive scan")?;
    // Materialize one bounded page and release the SELECT statement before
    // publishing anything. Otherwise SQLite can keep this connection in the
    // scan's WAL snapshot and make bundle_one_row's post-lock recheck stale.
    let rows = rows
        .take(SWEEP_PROBE_BUDGET_PER_TICK + POISON_SKIP_SET_CAP)
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);
    let mut advanced: Option<(String, String)> = None;
    let mut failed_seen = false;
    let mut probed = 0usize;
    for row in rows {
        // R3 — break on EITHER bound: the bundling `limit` (attempts) OR the
        // probe budget (rows stat'd, incl. already-current). The probe budget
        // is what bounds the per-tick cost when a poison row pins the frontier.
        if report.bundled + report.failed >= limit || probed >= SWEEP_PROBE_BUDGET_PER_TICK {
            break;
        }
        let (id, archived_at) = row;
        // #2225 — a row already recorded as POISON (>= POISON_FAILURE_THRESHOLD
        // consecutive failures this process) is PASSED OVER: not re-attempted,
        // not charged against the probe budget (a cheap in-memory lookup, not a
        // filesystem probe), and — critically — allowed to advance the keyset
        // frontier so newer archived rows behind it are no longer STARVED. A
        // restart clears the skip-set and retries the row. The skip-set is
        // bounded (LRU/cap); at most POISON_SKIP_SET_CAP such passes per tick.
        if host.is_poison(&key, &id) {
            report.skipped_poison += 1;
            if !failed_seen && let Some(at) = archived_at {
                advanced = Some((at, id));
            }
            continue;
        }
        probed += 1;
        if bundle_is_current(store, &id, archived_at.as_deref()) {
            report.already_current += 1;
            host.record_bundle_success(&key, &id);
        } else {
            match bundle_one_row(conn, store, &id, || host.pause_before_publish_lock()) {
                Ok(true) => {
                    report.bundled += 1;
                    host.record_bundle_success(&key, &id);
                }
                Ok(false) => {
                    report.skipped_purge_intent += 1;
                    // The marker is durable shared state. Allow the frontier
                    // past this row: compaction clears it only after both row
                    // and bundle are gone, so no racing process can re-mint.
                }
                Err(e) => {
                    report.failed += 1;
                    if host.record_bundle_failure(&key, &id) {
                        // Threshold reached: the row JOINS the skip-set. WARN
                        // once (naming id + reason) and let the frontier pass it
                        // now so the starved tail behind it drains.
                        tracing::warn!(
                            target: ERASURE_TRACE_TARGET,
                            bundle_id = %id,
                            "erasure sweep: archived row failed bundling {POISON_FAILURE_THRESHOLD}x; \
                             adding to the process-static poison skip-set so the keyset frontier can \
                             advance past it (newer rows no longer starved; a restart retries it): {e:#}"
                        );
                        if !failed_seen && let Some(at) = archived_at {
                            advanced = Some((at, id));
                        }
                        continue;
                    }
                    failed_seen = true;
                    tracing::warn!(
                        target: ERASURE_TRACE_TARGET,
                        bundle_id = %id,
                        "erasure sweep: bundling archived row failed (will retry next tick): {e:#}"
                    );
                    continue;
                }
            }
        }
        // Advance the keyset frontier only over the contiguous current/bundled
        // prefix: a sub-threshold failed row (and everything after it this pass)
        // stays in scope for the next tick. A NULL `archived_at` row never
        // anchors the frontier (no orderable key; it sorts first and is bundled
        // on the first, frontier-empty, pass).
        if !failed_seen && let Some(at) = archived_at {
            advanced = Some((at, id));
        }
    }
    if let Some(frontier) = advanced {
        host.save_frontier(&key, frontier);
    }
    Ok(report)
}
