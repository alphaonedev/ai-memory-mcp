// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Durable state readers, poison-row tracking, and aborted-purge retry queue
//! helpers for `erasure::archive_sync`. Process-static caches and atomic file
//! persistence stay in the parent module so pinned statics and `libc` /
//! `OpenOptions` call sites remain in `src/erasure/archive_sync.rs`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

use crate::erasure::store::{
    ERASURE_TRACE_TARGET, ErasureStore, read_bounded_state_file, validate_bundle_id,
};

/// Consecutive per-row bundling failures before a row is treated as POISON and
/// added to the process-static skip-set (#2225). Small so a genuinely-poison
/// row (non-UTF-8 TEXT, non-finite REAL — permanent encode failures) stops
/// pinning the keyset frontier within a few ticks, yet `> 1` so a transient
/// failure (a momentary disk hiccup) is retried IN PLACE first before the row
/// is skipped. The probe budget
/// ([`crate::erasure::archive_sync::SWEEP_PROBE_BUDGET_PER_TICK`]) bounds the
/// per-tick COST of a pinned frontier; this skip-set bounds the DURATION of the
/// pin so the tail is no longer starved while the poison row persists.
pub const POISON_FAILURE_THRESHOLD: usize = 3;

/// Upper bound on the per-store poison skip-set (#2225). Past the cap the
/// OLDEST poison id is FIFO-evicted and thus retried on its next encounter —
/// degrading gracefully to the pre-#2225 frontier-pin behavior for that one
/// oldest id rather than growing memory without bound (North-Star: degrade,
/// never OOM). Generously above the bundling `limit` so a realistic poison
/// count never hits it.
pub const POISON_SKIP_SET_CAP: usize = 4096;

pub(super) const SWEEP_FRONTIER_STATE_FILE: &str = ".sweep-frontier.json";
pub(super) const RECONCILE_CURSOR_STATE_FILE: &str = ".reconcile-cursor";
pub(super) const POISON_RETRY_STATE_FILE: &str = ".sweep-poison-retry.json";
pub(super) const REPAIR_RETRY_STATE_FILE: &str = ".sweep-repair-retry.json";

const MAX_FRONTIER_STATE_BYTES: u64 = 4096;
const MAX_CURSOR_STATE_BYTES: u64 = 128;
const MAX_POISON_STATE_BYTES: u64 = 1024 * 1024;

pub(super) fn read_frontier(dir: &Path) -> Option<(String, String)> {
    let bytes = read_bounded_state_file(
        &dir.join(SWEEP_FRONTIER_STATE_FILE),
        MAX_FRONTIER_STATE_BYTES,
    )?;
    serde_json::from_slice(&bytes).ok()
}

pub(super) fn read_reconcile_cursor(dir: &Path) -> usize {
    read_bounded_state_file(
        &dir.join(RECONCILE_CURSOR_STATE_FILE),
        MAX_CURSOR_STATE_BYTES,
    )
    .and_then(|bytes| std::str::from_utf8(&bytes).ok()?.trim().parse().ok())
    .unwrap_or(0)
}

/// Per-store POISON tracking (#2225): sub-threshold consecutive-failure counts
/// plus the bounded skip-set of ids the sweep passes over. Process-static and
/// keyed by store dir alongside the keyset frontier. The explicit reset hook
/// retries repaired poison rows; ordinary process restarts retain the durable
/// frontier so CLI-only gc continues draining (#2247).
#[derive(Default)]
pub(super) struct PoisonState {
    /// Consecutive bundling-failure count per id, held ONLY while below the
    /// threshold (cleared on a success or on promotion into `skip`). Disjoint
    /// from `skip_index` because the loop consults `skip_index` first and never
    /// re-attempts a skipped row.
    fail_counts: HashMap<String, usize>,
    /// FIFO order of skip-set ids, for bounded eviction past the cap.
    skip: VecDeque<String>,
    /// Membership index of the skip-set (the authoritative "is this poison?").
    skip_index: HashSet<String>,
    /// Durable poison ids scheduled for one retry after THIS process loads
    /// them. Cleared after the attempt but kept in `skip` on failure so the
    /// next real process restart tries again without re-failing every tick.
    restart_retry_pending: HashSet<String>,
}

impl PoisonState {
    pub(super) fn from_durable(dir: &Path) -> Self {
        let ids: Vec<String> =
            read_bounded_state_file(&dir.join(POISON_RETRY_STATE_FILE), MAX_POISON_STATE_BYTES)
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or_default();
        let mut state = Self::default();
        for id in ids.into_iter().take(POISON_SKIP_SET_CAP) {
            if validate_bundle_id(&id).is_ok() && state.skip_index.insert(id.clone()) {
                state.restart_retry_pending.insert(id.clone());
                state.skip.push_back(id);
            }
        }
        state
    }

    pub(super) fn is_skipped(&self, id: &str) -> bool {
        self.skip_index.contains(id)
    }

    /// Record one bundling failure for `id`. Returns `true` when this failure
    /// PROMOTES the id into the skip-set (`>= POISON_FAILURE_THRESHOLD`
    /// consecutive failures), at which point the frontier may pass it.
    pub(super) fn record_failure(&mut self, id: &str) -> bool {
        let count = self.fail_counts.entry(id.to_string()).or_insert(0);
        *count += 1;
        if *count < POISON_FAILURE_THRESHOLD {
            return false;
        }
        self.fail_counts.remove(id);
        if self.skip_index.insert(id.to_string()) {
            self.skip.push_back(id.to_string());
            // Bounded: FIFO-evict the oldest poison id past the cap so an
            // unbounded stream of distinct poison ids can never grow this set
            // without bound (the evicted id degrades to retry-and-repin).
            while self.skip.len() > POISON_SKIP_SET_CAP {
                if let Some(evicted) = self.skip.pop_front() {
                    self.skip_index.remove(&evicted);
                }
            }
        }
        true
    }

    /// A successful bundle clears any sub-threshold failure streak for `id`.
    pub(super) fn record_success(&mut self, id: &str) -> bool {
        self.fail_counts.remove(id);
        let removed = self.skip_index.remove(id);
        if removed {
            self.skip.retain(|candidate| candidate != id);
            self.restart_retry_pending.remove(id);
        }
        removed
    }

    pub(super) fn drain_restart_retry_pending(&mut self) -> Vec<String> {
        self.restart_retry_pending.drain().collect()
    }

    pub(super) fn skip_ids(&self) -> &VecDeque<String> {
        &self.skip
    }
}

pub(super) fn repair_retry_ids(dir: &Path) -> Vec<String> {
    read_bounded_state_file(&dir.join(REPAIR_RETRY_STATE_FILE), MAX_POISON_STATE_BYTES)
        .and_then(|bytes| serde_json::from_slice::<Vec<String>>(&bytes).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|id| validate_bundle_id(id).is_ok())
        .take(POISON_SKIP_SET_CAP)
        .collect()
}

/// Caller holds the store coordination lock. Returns `true` only when this
/// exact id is already durable or was fsync'd successfully; callers must keep
/// the purge marker on capacity/I/O failure.
pub(super) fn enqueue_repair_retry_with(
    dir: &Path,
    id: &str,
    persist: impl FnOnce(&Path, &str, &[u8]) -> std::io::Result<()>,
) -> bool {
    let mut ids = repair_retry_ids(dir);
    if ids.iter().any(|candidate| candidate == id) {
        return true;
    }
    if ids.len() >= POISON_SKIP_SET_CAP {
        tracing::warn!(
            target: ERASURE_TRACE_TARGET,
            bundle_id = %id,
            "erasure sweep: aborted-purge retry queue is full; retaining purge marker"
        );
        return false;
    }
    ids.push(id.to_string());
    let Ok(bytes) = serde_json::to_vec(&ids) else {
        return false;
    };
    match persist(dir, REPAIR_RETRY_STATE_FILE, &bytes) {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(
                target: ERASURE_TRACE_TARGET,
                bundle_id = %id,
                %error,
                "erasure sweep: failed to persist aborted-purge retry; retaining purge marker"
            );
            false
        }
    }
}

pub(super) fn clear_repair_retry_with(
    store: &ErasureStore,
    id: &str,
    persist: impl FnOnce(&Path, &str, &[u8]) -> std::io::Result<()>,
) -> bool {
    let Ok(_guard) = store.lock_exclusive() else {
        return false;
    };
    let mut ids = repair_retry_ids(store.dir());
    ids.retain(|candidate| candidate != id);
    let Ok(bytes) = serde_json::to_vec(&ids) else {
        return false;
    };
    persist(store.dir(), REPAIR_RETRY_STATE_FILE, &bytes).is_ok()
}
