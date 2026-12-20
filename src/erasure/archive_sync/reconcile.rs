// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Orphan reconciliation and torn-bundle scrub pass for `erasure::archive_sync`.

use std::path::Path;

use anyhow::Result;
use rusqlite::Connection;

use super::payload::{ARCHIVED_TABLE, MEMORIES_TABLE, bundle_one_row, row_exists};
use crate::erasure::recover_quarantine_enabled;
use crate::erasure::store::{ERASURE_TRACE_TARGET, ErasureStore};

/// Slow-cadence refresh for the derived committed-bundle inventory. Ordinary
/// ticks avoid a full root walk; refresh folds temp-dir reaping into that walk.
pub const INVENTORY_REFRESH_SECS: u64 = crate::SECS_PER_HOUR as u64;

/// Report from one orphan-reconciliation + scrub pass.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReconcileReport {
    /// Committed bundles examined this pass.
    pub scanned: usize,
    /// Rowless bundles with a RECORDED purge intent (journaled) HARD-reaped —
    /// confirmed destruction, so purged content cannot be resurrected.
    pub orphans_reaped: usize,
    /// Rowless bundles with NO recorded intent (possible DB loss) MOVED to
    /// quarantine — preserved + invisible to serving, never destroyed (F1/R1).
    pub quarantined: usize,
    /// Quarantined bundles restored to the active store under DR mode.
    pub quarantine_recovered: usize,
    /// Quarantine recovery attempts that failed and were left for a later tick.
    pub quarantine_recovery_failed: usize,
    /// Stale `.tmp-*` assembly dirs from crashed writers reaped.
    pub temp_reaped: usize,
    /// Vestigial purge-intent journal markers compacted (bundle already gone).
    pub journal_compacted: usize,
    /// Stale purge-intent markers cleared for a row that STILL EXISTS (an
    /// aborted purge) so a later genuine DB loss of that id is quarantined,
    /// not hard-reaped on a delayed fuse (R5).
    pub stale_intent_cleared: usize,
    /// Current bundles hash-verified by the scrub lane.
    pub scrub_verified: usize,
    /// Torn/degraded bundles re-minted from the durable archived row.
    pub scrub_reminted: usize,
}

/// Process-static state and test-barrier hooks supplied by the parent module.
pub(super) trait ReconcileHost {
    fn pause_before_publish_lock(&self);
    fn enqueue_repair_retry(&self, dir: &Path, id: &str) -> bool;
    fn reset_sweep_state(&self, dir: &Path);
    fn next_reconcile_start(&self, dir: &Path, step: usize, len: usize) -> usize;
}

/// Scrub one CURRENT bundle: hash-verify it (a within-budget degraded bundle
/// self-heals inside [`ErasureStore::get`]); a torn-BEYOND-budget bundle
/// (manifest survived a power loss, its shards did not) is re-minted from the
/// DURABLE archived row so it is whole BEFORE a reconstruct ever needs it.
/// Returns whether a re-mint happened.
fn scrub_one<H: ReconcileHost>(
    conn: &Connection,
    store: &ErasureStore,
    id: &str,
    host: &H,
) -> Result<bool> {
    // `get` may self-heal a within-budget degraded bundle. Serialize that
    // rewrite with purge/publication; drop the guard before `bundle_one_row`,
    // which acquires the same lock after preparing its replacement.
    let recovered = {
        let _guard = store
            .lock_exclusive()
            .map_err(|e| anyhow::anyhow!("scrub coordination lock failed: {e}"))?;
        store.get(id)
    };
    match recovered {
        // Verified (or self-healed within budget) — nothing to do.
        Ok(Some(_)) | Ok(None) => Ok(false),
        Err(_) => bundle_one_row(conn, store, id, || host.pause_before_publish_lock()),
    }
}

/// Classify + act on one ROWLESS bundle (no archived, no live row).
///
/// R1 (North Star: never cause unintentional data loss). A rowless bundle is
/// byte-indistinguishable between two states: (a) intentional PURGE, and (b)
/// partial DB LOSS where the bundle is the LAST SURVIVING COPY — exactly the
/// disaster the tier exists to survive. The discriminator is the durable
/// write-ahead purge-intent JOURNAL:
/// - journaled id  → HARD-reap (confirmed destruction; resurrection closed);
/// - un-journaled + DR mode → LEAVE ACTIVE (operator asserted DB loss — keep
///   it serveable for `archive restore`);
/// - un-journaled otherwise → QUARANTINE (preserve + hide; never destroy),
///   with a LOUD WARN naming the recovery knob.
fn reconcile_one_rowless(
    conn: &Connection,
    store: &ErasureStore,
    id: &str,
    recover_mode: bool,
    report: &mut ReconcileReport,
) {
    let Ok(_guard) = store.lock_exclusive() else {
        tracing::warn!(
            target: ERASURE_TRACE_TARGET,
            bundle_id = %id,
            "erasure cold tier: coordination lock failed; refusing rowless transition"
        );
        return;
    };
    match (
        row_exists(conn, ARCHIVED_TABLE, id),
        row_exists(conn, MEMORIES_TABLE, id),
    ) {
        (Ok(false), Ok(false)) => {}
        (Ok(_), Ok(_)) => return,
        (archived, live) => {
            tracing::warn!(
                target: ERASURE_TRACE_TARGET,
                bundle_id = %id,
                archived_error = ?archived.err(),
                live_error = ?live.err(),
                "erasure cold tier: row probe failed under coordination lock; refusing rowless transition"
            );
            return;
        }
    }
    if store.is_purge_intended(id) {
        match store.remove(id) {
            Ok(_) => {
                store.clear_purge_intent(id);
                report.orphans_reaped += 1;
                tracing::warn!(
                    target: ERASURE_TRACE_TARGET,
                    bundle_id = %id,
                    "erasure cold tier: reaped bundle for a JOURNALED purge — \
                     destruction intent honored"
                );
            }
            Err(e) => tracing::warn!(
                target: ERASURE_TRACE_TARGET,
                bundle_id = %id,
                "erasure cold tier: journaled-purge bundle reap failed (retried next tick): {e}"
            ),
        }
        return;
    }
    if recover_mode {
        // DR: operator asserted DB loss; keep the last copy serveable so
        // `archive restore <id>` can reconstruct it. Never quarantined here.
        return;
    }
    match store.quarantine(id) {
        Ok(true) => {
            report.quarantined += 1;
            tracing::warn!(
                target: ERASURE_TRACE_TARGET,
                bundle_id = %id,
                "erasure cold tier: rowless bundle with NO recorded destruction intent — \
                 possible DB LOSS; QUARANTINED (preserved, not destroyed). To recover, set \
                 AI_MEMORY_ERASURE_RECOVER_QUARANTINE=1 and restart, then `archive restore`."
            );
        }
        Ok(false) => {}
        Err(e) => tracing::warn!(
            target: ERASURE_TRACE_TARGET,
            bundle_id = %id,
            "erasure cold tier: quarantine of rowless bundle failed (retried next tick): {e}"
        ),
    }
}

pub(super) fn reconcile_and_scrub<H: ReconcileHost>(
    conn: &Connection,
    store: &ErasureStore,
    scan_limit: usize,
    scrub_limit: usize,
    grace_secs: u64,
    host: &H,
) -> ReconcileReport {
    let recover_mode = recover_quarantine_enabled();
    // Inventory refresh can reap stale prepared directories and replace its
    // derived cache. Keep both transitions inside the same per-store
    // exclusion used by publication, purge, and the remaining reconciliation
    // phases so a concurrent publisher cannot lose its prepared bundle.
    let (ids, temp_reaped) = match store.lock_exclusive() {
        Ok(_guard) => store.reconcile_inventory(INVENTORY_REFRESH_SECS, grace_secs),
        Err(error) => {
            tracing::warn!(
                target: ERASURE_TRACE_TARGET,
                %error,
                "erasure cold tier: coordination lock failed; skipping inventory reconciliation"
            );
            (Vec::new(), 0)
        }
    };
    let journal_compacted = match store.lock_exclusive() {
        Ok(_guard) => store.compact_purge_journal(|id| {
            match (
                row_exists(conn, ARCHIVED_TABLE, id),
                row_exists(conn, MEMORIES_TABLE, id),
            ) {
                (Ok(false), Ok(false)) => true,
                (Ok(_), Ok(_)) => false,
                (archived, live) => {
                    tracing::warn!(
                        target: ERASURE_TRACE_TARGET,
                        bundle_id = %id,
                        archived_error = ?archived.err(),
                        live_error = ?live.err(),
                        "erasure cold tier: row probe failed during journal compaction; \
                         retaining marker for a later tick"
                    );
                    false
                }
            }
        }),
        Err(error) => {
            tracing::warn!(
                target: ERASURE_TRACE_TARGET,
                %error,
                "erasure cold tier: coordination lock failed; skipping journal compaction"
            );
            0
        }
    };
    let mut report = ReconcileReport {
        temp_reaped,
        journal_compacted,
        ..ReconcileReport::default()
    };
    // Repair aborted purges from the JOURNAL inventory, not the bundle
    // inventory: an intent may have been written before the first bundle was
    // ever minted. Clearing such a stale marker also rewinds the sweep
    // frontier so the surviving row cannot remain stranded behind it.
    for id in store.list_purge_intent_ids() {
        let cleared = match store.lock_exclusive() {
            Ok(_guard) => {
                let archived = row_exists(conn, ARCHIVED_TABLE, &id);
                let live = row_exists(conn, MEMORIES_TABLE, &id);
                let row_still_exists = match (&archived, &live) {
                    (Ok(archived), Ok(live)) => *archived || *live,
                    _ => {
                        tracing::warn!(
                            target: ERASURE_TRACE_TARGET,
                            bundle_id = %id,
                            archived_error = ?archived.as_ref().err(),
                            live_error = ?live.as_ref().err(),
                            "erasure cold tier: row probe failed during stale-intent repair; retaining marker"
                        );
                        false
                    }
                };
                let stale = archived.is_ok()
                    && live.is_ok()
                    && row_still_exists
                    && store
                        .purge_intent_age_secs(&id)
                        .is_some_and(|age| age >= grace_secs);
                let admitted = stale && host.enqueue_repair_retry(store.dir(), &id);
                if admitted {
                    store.clear_purge_intent(&id);
                }
                admitted
            }
            Err(error) => {
                tracing::warn!(
                    target: ERASURE_TRACE_TARGET,
                    bundle_id = %id,
                    %error,
                    "erasure cold tier: coordination lock failed; retaining purge intent"
                );
                false
            }
        };
        if cleared {
            host.reset_sweep_state(store.dir());
            report.stale_intent_cleared += 1;
            tracing::warn!(
                target: ERASURE_TRACE_TARGET,
                bundle_id = %id,
                "erasure cold tier: cleared stale purge intent for surviving row and rewound sweep frontier"
            );
        }
    }
    if recover_mode {
        for id in store.list_quarantined_ids() {
            let recovered = match store.lock_exclusive() {
                Ok(_guard) => store.recover_quarantined(&id),
                Err(error) => Err(error),
            };
            match recovered {
                Ok(true) => {
                    report.quarantine_recovered += 1;
                    tracing::warn!(
                        target: ERASURE_TRACE_TARGET,
                        bundle_id = %id,
                        "erasure cold tier: DR mode — quarantined bundle RECOVERED to active; \
                         run `archive restore` to reconstruct the row"
                    );
                }
                Ok(false) => {}
                Err(error) => {
                    report.quarantine_recovery_failed += 1;
                    tracing::warn!(
                        target: ERASURE_TRACE_TARGET,
                        bundle_id = %id,
                        %error,
                        "erasure cold tier: DR-mode quarantine recovery failed; retrying next tick"
                    );
                }
            }
        }
    }
    let n = ids.len();
    if n == 0 {
        return report;
    }
    // R2 — rotate the window start each tick so every listing position is
    // eventually examined even when n > scan_limit.
    let start = host.next_reconcile_start(store.dir(), scan_limit, n);
    let mut scrub_candidates: Vec<String> = Vec::new();
    for offset in 0..scan_limit.min(n) {
        let id = &ids[(start + offset) % n];
        report.scanned += 1;
        let archived = match row_exists(conn, ARCHIVED_TABLE, id) {
            Ok(exists) => exists,
            Err(error) => {
                tracing::warn!(
                    target: ERASURE_TRACE_TARGET,
                    bundle_id = %id,
                    %error,
                    "erasure cold tier: archived-row existence probe failed; skipping bundle this tick"
                );
                continue;
            }
        };
        let live = if archived {
            false
        } else {
            match row_exists(conn, MEMORIES_TABLE, id) {
                Ok(exists) => exists,
                Err(error) => {
                    tracing::warn!(
                        target: ERASURE_TRACE_TARGET,
                        bundle_id = %id,
                        %error,
                        "erasure cold tier: live-row existence probe failed; skipping bundle this tick"
                    );
                    continue;
                }
            }
        };
        if archived || live {
            // A live-but-not-archived row owns this id (a restore moved it
            // back); the restore path removes the bundle directly, so never
            // reap a live row's snapshot on a transient read race. An archived
            // row makes the bundle a scrub candidate.
            if archived {
                scrub_candidates.push(id.clone());
            }
            continue;
        }
        // Rowless. The grace window (from MINT time) holds the reaper off an
        // in-flight archive / reconstruct that has not yet committed its row.
        if !store.manifest_age_secs(id).is_some_and(|a| a >= grace_secs) {
            continue;
        }
        reconcile_one_rowless(conn, store, id, recover_mode, &mut report);
    }
    // Bounded scrub over the current bundles found in THIS rotating window.
    if !scrub_candidates.is_empty() && scrub_limit > 0 {
        for id in scrub_candidates.iter().take(scrub_limit) {
            report.scrub_verified += 1;
            match scrub_one(conn, store, id, host) {
                Ok(true) => report.scrub_reminted += 1,
                Ok(false) => {}
                Err(e) => tracing::warn!(
                    target: ERASURE_TRACE_TARGET,
                    bundle_id = %id,
                    "erasure cold tier: scrub re-mint failed (retried next tick): {e:#}"
                ),
            }
        }
    }
    report
}
