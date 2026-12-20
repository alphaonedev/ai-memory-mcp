// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #2064 — glue between the erasure bundle store and the sqlite archive
//! (cold-tier) table.
//!
//! # Shape (MANAGEABLE-AT-SCALE)
//!
//! - **Write side = paced, idempotent, resumable SWEEP** (the embedding-
//!   backfill pattern), NOT a hook inside the archive transaction: the
//!   sweep only ever reads COMMITTED `archived_memories` rows, so a rolled-
//!   back archive can never leave a resurrectable phantom bundle, and a
//!   crash mid-sweep simply resumes on the next tick. At most
//!   [`SWEEP_LIMIT_PER_TICK`] rows are bundled per gc tick (oldest-first —
//!   a monotone frontier), so there is no thundering herd.
//! - **Read side = reconstruct-on-read**: when an operator restores an
//!   archived id whose DB row is GONE (partial DB loss), the bundle is
//!   verified/reconstructed and the archived row re-inserted inside the
//!   caller's transaction, after which the NORMAL restore path (governance
//!   hook, collision check, cid re-mint) runs unchanged.
//! - **Destruction intent flows through — SAFELY (F1/R1)**: the purge funnels
//!   record intent in a durable write-ahead JOURNAL before the `DELETE`, then
//!   remove the bundles, so purged (e.g. forgotten-then-purged) content cannot
//!   be resurrected. This cleanup keys on the store DIRECTORY being present,
//!   not the enable flag, so disabling the feature never silently strands
//!   purged content. Crucially, a rowless bundle is destroyed ONLY when its id
//!   is journaled: a rowless bundle with NO recorded intent is treated as
//!   possible partial DB LOSS (the disaster the tier exists to survive) and is
//!   QUARANTINED (preserved + hidden), never destroyed — because "never cause
//!   unintentional data loss" outranks "purged content must not resurrect".
//!
//! The archived DB row remains the durable source of truth; bundles are
//! derived, regenerable redundancy (North-Star: derived artifacts are
//! disposable). Payloads are a self-describing JSON snapshot of the raw
//! `archived_memories` column values (BLOBs base64-wrapped), so restore
//! tolerates additive schema drift: known columns re-insert, unknown ones
//! are skipped with a WARN, and the bundle records the schema version it
//! was minted under.

mod payload;
mod reconcile;
mod state;
mod sweep;

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use anyhow::{Context, Result};
use rusqlite::Connection;

use self::state::{
    POISON_RETRY_STATE_FILE, PoisonState, RECONCILE_CURSOR_STATE_FILE, SWEEP_FRONTIER_STATE_FILE,
    clear_repair_retry_with, enqueue_repair_retry_with, read_frontier, read_reconcile_cursor,
    repair_retry_ids,
};
use super::store::{ERASURE_TRACE_TARGET, ErasureStore};
use super::{ENV_ERASURE_DIR, erasure_cold_tier_enabled, resolve_erasure_params};

pub use self::reconcile::{INVENTORY_REFRESH_SECS, ReconcileReport};
pub use self::state::{POISON_FAILURE_THRESHOLD, POISON_SKIP_SET_CAP};
pub use self::sweep::{SWEEP_PROBE_BUDGET_PER_TICK, SweepReport};

/// Max archived rows bundled per gc tick — the pacing bound. Backlogs
/// drain monotonically (oldest-first) across ticks instead of in one blast.
pub const SWEEP_LIMIT_PER_TICK: usize = 256;

/// Max committed bundles the gc-tick orphan-reconciliation + scrub pass
/// examines per tick. Paced + eventually-covering — a corpus-scale store
/// never blocks a tick (F1/F2/F3 MANAGEABLE-at-scale).
pub const RECONCILE_SCAN_LIMIT_PER_TICK: usize = 512;

/// Max bundle hash-verifications (the expensive scrub work) per gc tick — a
/// slow background integrity pass, not a full re-verify (F3).
pub const SCRUB_LIMIT_PER_TICK: usize = 16;

/// Grace window before an ownerless bundle (no archived AND no live row) is
/// reaped and before a crashed `.tmp-*` dir is swept — long enough that an
/// in-flight archive / reconstruct-on-read cannot race the reaper (F1).
pub const RECONCILE_GRACE_SECS: u64 = crate::SECS_PER_HOUR as u64;

static TEST_PAUSE_BEFORE_PUBLISH_LOCK: AtomicBool = AtomicBool::new(false);
static TEST_REACHED_BEFORE_PUBLISH_LOCK: AtomicBool = AtomicBool::new(false);

/// Deterministic integration-test barrier for the stale-snapshot publication
/// race. Production callers never enable it.
#[doc(hidden)]
pub fn set_pause_before_publish_lock_for_tests(enabled: bool) {
    TEST_REACHED_BEFORE_PUBLISH_LOCK.store(false, Ordering::SeqCst);
    TEST_PAUSE_BEFORE_PUBLISH_LOCK.store(enabled, Ordering::SeqCst);
}

/// Whether a sweep is paused after preparing a bundle but before acquiring
/// the transition lock.
#[doc(hidden)]
#[must_use]
pub fn reached_before_publish_lock_for_tests() -> bool {
    TEST_REACHED_BEFORE_PUBLISH_LOCK.load(Ordering::SeqCst)
}

#[doc(hidden)]
pub fn reset_lock_attempts_for_tests() {
    super::store::reset_lock_attempts_for_tests();
}

#[doc(hidden)]
pub fn lock_attempts_for_tests() -> usize {
    super::store::lock_attempts_for_tests()
}

fn pause_before_publish_lock() {
    if TEST_PAUSE_BEFORE_PUBLISH_LOCK.load(Ordering::SeqCst) {
        TEST_REACHED_BEFORE_PUBLISH_LOCK.store(true, Ordering::SeqCst);
        while TEST_PAUSE_BEFORE_PUBLISH_LOCK.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
    }
}

/// Resolve the bundle directory for this connection: `AI_MEMORY_ERASURE_DIR`
/// wins; otherwise a `<db-path>.erasure` sibling of the sqlite file. `None`
/// when neither resolves (in-memory DB with no env override).
#[must_use]
pub fn resolve_dir_for_conn(conn: &Connection) -> Option<PathBuf> {
    if let Ok(dir) = std::env::var(ENV_ERASURE_DIR) {
        let dir = dir.trim();
        if !dir.is_empty() {
            return Some(PathBuf::from(dir));
        }
    }
    match conn.path() {
        Some(p) if !p.is_empty() => Some(PathBuf::from(format!("{p}.erasure"))),
        _ => None,
    }
}

/// Open the store for an ENABLED cold tier.
///
/// # Errors
/// Fails LOUD when the feature is enabled but no bundle directory resolves
/// (an enabled redundancy layer that silently does nothing would be a lie),
/// or when the store root cannot be created.
pub fn store_for_conn(conn: &Connection) -> Result<Option<ErasureStore>> {
    if !erasure_cold_tier_enabled() {
        return Ok(None);
    }
    let Some(dir) = resolve_dir_for_conn(conn) else {
        anyhow::bail!(
            "erasure cold tier is enabled but no bundle directory resolves: set \
             {ENV_ERASURE_DIR} (required for non-file-backed databases)"
        );
    };
    let store = ErasureStore::open(dir, resolve_erasure_params()?)
        .map_err(|e| anyhow::anyhow!("erasure store open failed: {e}"))?;
    Ok(Some(store))
}

/// Open the store for CLEANUP purposes whenever the bundle directory exists
/// on disk, regardless of the enable flag — so purge (destruction intent)
/// always reaches bundles minted while the feature was on.
#[must_use]
pub fn store_if_dir_present(conn: &Connection) -> Option<ErasureStore> {
    let dir = resolve_dir_for_conn(conn)?;
    if !dir.is_dir() {
        return None;
    }
    match resolve_erasure_params() {
        Ok(params) => ErasureStore::open(dir, params).ok(),
        Err(_) => None,
    }
}

/// Test-only coordination seam: hold the exact per-store OS exclusion guard
/// used by sweep publication, purge, and reconciliation. The opaque return
/// type prevents callers from manipulating the underlying file handle.
#[doc(hidden)]
pub fn coordination_lock_for_tests(conn: &Connection) -> Result<impl Drop> {
    let store =
        store_for_conn(conn)?.ok_or_else(|| anyhow::anyhow!("erasure cold tier is not enabled"))?;
    store
        .lock_exclusive()
        .map_err(|error| anyhow::anyhow!("erasure coordination lock failed: {error}"))
}

/// Acquire the transition guard when the cold tier is enabled. Restore
/// funnels call this BEFORE `BEGIN IMMEDIATE`, matching purge's lock order.
pub(crate) fn coordination_lock_if_enabled(
    conn: &Connection,
) -> Result<Option<super::store::CoordinationGuard>> {
    let Some(store) = store_for_conn(conn)? else {
        return Ok(None);
    };
    store
        .lock_exclusive()
        .map(Some)
        .map_err(|error| anyhow::anyhow!("erasure coordination lock failed: {error}"))
}

/// In-process cache of the DURABLE keyset resume frontier per store dir: the `(archived_at,
/// id)` of the last CONTIGUOUSLY current-or-bundled row the sweep reached, so
/// an already-bundled prefix is not re-probed (a filesystem stat + manifest
/// read + JSON parse) on every subsequent tick (F2 — the O(N)-per-tick
/// re-probe elimination the auditor flagged). The authoritative value is also
/// persisted under the store root, so one-shot CLI gc invocations resume rather
/// than permanently starving the tail behind a large current prefix (#2247).
fn sweep_frontier() -> &'static Mutex<HashMap<PathBuf, (String, String)>> {
    static FRONTIER: OnceLock<Mutex<HashMap<PathBuf, (String, String)>>> = OnceLock::new();
    FRONTIER.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Per-store in-process cache for the durable rotating reconcile cursor.
fn reconcile_cursors() -> &'static Mutex<HashMap<PathBuf, usize>> {
    static CURSORS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
    CURSORS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Process-static poison registry, keyed by store dir (the [`sweep_frontier`]
/// precedent). Resets with the explicit sweep-state reset hook.
fn poison_registry() -> &'static Mutex<HashMap<PathBuf, PoisonState>> {
    static REG: OnceLock<Mutex<HashMap<PathBuf, PoisonState>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

fn persist_gc_state(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let path = dir.join(name);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let staging = dir.join(format!(
        ".tmp-gc-state-{name}-{}-{nonce}",
        std::process::id()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(&staging)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&staging, &path)?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

fn persist_frontier(dir: &Path, frontier: &(String, String)) {
    let path = dir.join(SWEEP_FRONTIER_STATE_FILE);
    let Ok(bytes) = serde_json::to_vec(frontier) else {
        return;
    };
    if let Err(e) = persist_gc_state(dir, SWEEP_FRONTIER_STATE_FILE, &bytes) {
        tracing::warn!(
            target: ERASURE_TRACE_TARGET,
            state_path = %path.display(),
            "erasure sweep: failed to persist resume frontier (next process may re-probe): {e}"
        );
    }
}

fn persist_poison_retries(dir: &Path, state: &PoisonState) {
    let Ok(bytes) = serde_json::to_vec(state.skip_ids()) else {
        return;
    };
    if let Err(error) = persist_gc_state(dir, POISON_RETRY_STATE_FILE, &bytes) {
        tracing::warn!(
            target: ERASURE_TRACE_TARGET,
            state_path = %dir.join(POISON_RETRY_STATE_FILE).display(),
            %error,
            "erasure sweep: failed to persist poison retry set"
        );
    }
}

fn next_reconcile_start(dir: &Path, step: usize, len: usize) -> usize {
    let mut cursors = reconcile_cursors()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let cursor = cursors
        .entry(dir.to_path_buf())
        .or_insert_with(|| read_reconcile_cursor(dir));
    let start = *cursor % len;
    *cursor = cursor.wrapping_add(step);
    let path = dir.join(RECONCILE_CURSOR_STATE_FILE);
    if let Err(e) = persist_gc_state(
        dir,
        RECONCILE_CURSOR_STATE_FILE,
        cursor.to_string().as_bytes(),
    ) {
        tracing::warn!(
            target: ERASURE_TRACE_TARGET,
            state_path = %path.display(),
            "erasure reconcile: failed to persist rotating cursor: {e}"
        );
    }
    start
}

/// Clear only process-local caches while preserving durable resume files.
/// Test hook for modeling a fresh CLI process under #2247.
#[doc(hidden)]
pub fn clear_process_caches_for_tests(dir: &Path) {
    sweep_frontier()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(dir);
    reconcile_cursors()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(dir);
    poison_registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(dir);
}

/// Explicitly reset durable + process sweep state (frontier, cursor, poison) for
/// `dir` — the in-process equivalent of a daemon restart for that store: the
/// next sweep re-scans from the oldest archived row and RETRIES every
/// previously-skipped poison row. This is the self-healing path once a poison
/// row's underlying cause has been repaired, and the hook the #2225
/// restart-clears-semantics test drives without forking a process.
pub fn reset_process_static_sweep_state_for_dir(dir: &Path) {
    clear_process_caches_for_tests(dir);
    let _ = std::fs::remove_file(dir.join(SWEEP_FRONTIER_STATE_FILE));
    let _ = std::fs::remove_file(dir.join(RECONCILE_CURSOR_STATE_FILE));
    let _ = std::fs::remove_file(dir.join(POISON_RETRY_STATE_FILE));
}

struct ArchiveSyncHost;

impl sweep::SweepHost for ArchiveSyncHost {
    fn pause_before_publish_lock(&self) {
        pause_before_publish_lock();
    }

    fn load_frontier(&self, dir: &Path) -> (String, String) {
        let mut frontiers = sweep_frontier()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        frontiers
            .entry(dir.to_path_buf())
            .or_insert_with(|| read_frontier(dir).unwrap_or_default())
            .clone()
    }

    fn save_frontier(&self, dir: &Path, frontier: (String, String)) {
        persist_frontier(dir, &frontier);
        sweep_frontier()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(dir.to_path_buf(), frontier);
    }

    fn repair_retry_ids(&self, dir: &Path) -> Vec<String> {
        repair_retry_ids(dir)
    }

    fn clear_repair_retry(&self, store: &ErasureStore, id: &str) -> bool {
        clear_repair_retry_with(store, id, persist_gc_state)
    }

    fn poison_retry_ids(&self, dir: &Path) -> Vec<String> {
        let mut registry = poison_registry()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let state = registry
            .entry(dir.to_path_buf())
            .or_insert_with(|| PoisonState::from_durable(dir));
        state.drain_restart_retry_pending()
    }

    fn is_poison(&self, dir: &Path, id: &str) -> bool {
        poison_registry()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(dir.to_path_buf())
            .or_insert_with(|| PoisonState::from_durable(dir))
            .is_skipped(id)
    }

    fn record_bundle_failure(&self, dir: &Path, id: &str) -> bool {
        let mut registry = poison_registry()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let state = registry
            .entry(dir.to_path_buf())
            .or_insert_with(|| PoisonState::from_durable(dir));
        let promoted = state.record_failure(id);
        if promoted {
            persist_poison_retries(dir, state);
        }
        promoted
    }

    fn record_bundle_success(&self, dir: &Path, id: &str) {
        let mut reg = poison_registry()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(state) = reg.get_mut(dir)
            && state.record_success(id)
        {
            persist_poison_retries(dir, state);
        }
    }
}

impl reconcile::ReconcileHost for ArchiveSyncHost {
    fn pause_before_publish_lock(&self) {
        pause_before_publish_lock();
    }

    fn enqueue_repair_retry(&self, dir: &Path, id: &str) -> bool {
        enqueue_repair_retry_with(dir, id, persist_gc_state)
    }

    fn reset_sweep_state(&self, dir: &Path) {
        reset_process_static_sweep_state_for_dir(dir);
    }

    fn next_reconcile_start(&self, dir: &Path, step: usize, len: usize) -> usize {
        next_reconcile_start(dir, step, len)
    }
}

/// One paced sweep pass: bundle up to `limit` committed archived rows that
/// lack a current bundle, oldest `archived_at` first (a monotone frontier —
/// resumable and starvation-free).
///
/// A row whose existing bundle records a DIFFERENT `archived_at` is
/// re-bundled (the row was re-archived since); identical stamps skip.
///
/// # Pacing (F2)
/// `limit` bounds ATTEMPTS (`bundled + failed`), not just successes, so a
/// systemic failure (disk full, a poison row) can no longer retry every row
/// in the table each tick — the pacing bound holds precisely when the system
/// is degraded. Already-current rows below the persisted keyset frontier are
/// skipped entirely rather than re-probed on every tick.
///
/// # Poison rows (#2225 — R3 residual)
/// A permanently-failing row (non-UTF-8 TEXT, non-finite REAL) would otherwise
/// PIN the keyset frontier forever: the frontier never advances past a failed
/// row, so once a poison row accumulates more than
/// [`SWEEP_PROBE_BUDGET_PER_TICK`] successors the probe budget is exhausted on
/// the already-current prefix before the tail is reached, and newer archived
/// rows STARVE until the poison row is fixed. After
/// [`POISON_FAILURE_THRESHOLD`] consecutive failures the row is added to a
/// bounded ([`POISON_SKIP_SET_CAP`]) process-static skip-set with a WARN naming
/// the id + reason; the frontier is then allowed to PASS it, draining the tail.
/// The skip-set resets with the explicit repair/reset hook (see
/// [`reset_process_static_sweep_state_for_dir`]) so a repaired row is retried —
/// self-healing without sacrificing the durable CLI resume frontier.
///
/// # Errors
/// Only on the id-scan query itself; per-row bundling failures are counted
/// + WARN-logged and retried on the next tick (paced degrade, never abort).
pub fn sweep_archive_bundles(
    conn: &Connection,
    store: &ErasureStore,
    limit: usize,
) -> Result<SweepReport> {
    sweep::sweep_archive_bundles(conn, store, limit, &ArchiveSyncHost)
}

/// Reconstruct-on-read: when the archived row for `id` is MISSING from the
/// DB but the (enabled) cold tier holds a verified bundle, re-insert the
/// row inside the caller's open transaction. Returns whether a row was
/// re-inserted. `caller`-scoped variants pass `Some(caller)` so a bundle
/// the caller does not own is NEVER materialized on their behalf.
///
/// # Errors
/// Propagates loud bundle verification failures (beyond-budget loss,
/// tamper, foreign codec) and insert failures — the caller's transaction
/// rolls back, leaving no partial state.
pub fn try_restore_archived_row_from_bundle(
    conn: &Connection,
    id: &str,
    caller: Option<&str>,
) -> Result<bool> {
    let Some(store) = store_for_conn(conn)? else {
        return Ok(false);
    };
    payload::restore_archived_row_from_store(conn, &store, id, caller)
}

/// Best-effort bundle removal for purged archived rows (destruction
/// intent). Failures WARN (never silent). A bundle that survives a failed
/// removal — or a crash BETWEEN the purge `DELETE` and this call — becomes an
/// ORPHAN. It is NOT "caught by the next purge" (the purged id no longer
/// appears in `archived_memories`, so no future purge-candidate scan ever
/// revisits it); it is reaped by the gc-tick orphan-reconciliation pass
/// ([`reconcile_and_scrub`]), which closes the #2208-class resurrection
/// window (`archive restore <id>` could otherwise re-materialize purged /
/// forgotten-then-purged content from the surviving shards).
pub fn remove_bundles_best_effort(conn: &Connection, ids: &[String]) {
    if ids.is_empty() {
        return;
    }
    let Some(store) = store_if_dir_present(conn) else {
        return;
    };
    payload::remove_bundles_from_store(&store, ids);
}

/// The gc-tick orphan-reconciliation + torn-bundle scrub pass (F1/R1/R2/F3).
///
/// Reaps stale `.tmp-*` dirs; compacts vestigial purge-journal markers;
/// (DR mode) recovers quarantined bundles to active; then walks a ROTATING
/// `scan_limit`-sized window over the full committed listing (R2 —
/// eventually-covering, not just the first `scan_limit`). For each rowless
/// bundle past `grace_secs` it reaps-if-journaled / quarantines-otherwise
/// (R1); for each current bundle it feeds a bounded scrub that re-mints a
/// torn one from the durable row (F3). Best-effort — every failure WARNs,
/// never aborts.
pub fn reconcile_and_scrub(
    conn: &Connection,
    store: &ErasureStore,
    scan_limit: usize,
    scrub_limit: usize,
    grace_secs: u64,
) -> ReconcileReport {
    reconcile::reconcile_and_scrub(
        conn,
        store,
        scan_limit,
        scrub_limit,
        grace_secs,
        &ArchiveSyncHost,
    )
}

/// Write-ahead purge-intent journal (destruction-intent record
/// BEFORE a purge `DELETE`). No-op when no bundle directory exists, so purge
/// stays byte-identical for deployments that never enabled the cold tier.
/// A journal-write failure is returned so the purge transaction fails closed
/// before deleting any affected row (#2252).
///
/// # Errors
/// Returns the journal I/O failure when destruction intent cannot be made
/// durable.
pub fn journal_purge_intent(conn: &Connection, ids: &[String]) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let Some(store) = store_if_dir_present(conn) else {
        return Ok(());
    };
    store
        .journal_purge_intent(ids)
        .context("erasure cold tier: purge-intent journal write failed")?;
    Ok(())
}

/// The gc-tick entry point: no-op when the cold tier is disabled; otherwise
/// one paced sweep pass PLUS the orphan-reconciliation + scrub pass (both
/// ride the same tick, both bounded).
///
/// # Errors
/// Propagates store-resolution and scan-level failures (per-row failures
/// are absorbed into the report).
pub fn gc_tick(conn: &Connection) -> Result<SweepReport> {
    let Some(store) = store_for_conn(conn)? else {
        return Ok(SweepReport::default());
    };
    let report = sweep_archive_bundles(conn, &store, SWEEP_LIMIT_PER_TICK)?;
    let rr = reconcile_and_scrub(
        conn,
        &store,
        RECONCILE_SCAN_LIMIT_PER_TICK,
        SCRUB_LIMIT_PER_TICK,
        RECONCILE_GRACE_SECS,
    );
    if rr.orphans_reaped > 0
        || rr.quarantined > 0
        || rr.quarantine_recovered > 0
        || rr.temp_reaped > 0
        || rr.scrub_reminted > 0
    {
        tracing::info!(
            target: ERASURE_TRACE_TARGET,
            orphans_reaped = rr.orphans_reaped,
            quarantined = rr.quarantined,
            quarantine_recovered = rr.quarantine_recovered,
            temp_reaped = rr.temp_reaped,
            scrub_reminted = rr.scrub_reminted,
            "erasure cold tier: reconciliation pass"
        );
    }
    Ok(report)
}

/// Whether `db_path` denotes a NON-file-backed sqlite database (an empty
/// path, `:memory:`, or a `mode=memory` URI). A DEDICATED connection opened
/// from such a path would see a DIFFERENT (empty) database, so the detached
/// sweep must never run against it — its reconciler would mis-classify
/// every live bundle as rowless and quarantine the lot. Conservative by
/// design: a false positive only routes the sweep back to the legacy
/// under-lock tick (correct, merely serialized), never to a wrong result.
#[must_use]
pub fn is_in_memory_db_path(db_path: &Path) -> bool {
    if db_path.as_os_str().is_empty() {
        return true;
    }
    let s = db_path.to_string_lossy();
    s.contains(":memory:") || s.contains("mode=memory")
}

/// Pre-ship 3x7 concurrency fix (#2064) — the gc-tick entry point for a
/// DEDICATED connection: opens its own connection from the daemon's stored
/// DB path and runs [`gc_tick`] against it, so the Reed-Solomon encodes +
/// per-shard fsyncs (up to [`SWEEP_LIMIT_PER_TICK`] rows per tick when a
/// backlog drains) never ride the shared HTTP handler mutex — pre-fix, an
/// enabled cold tier draining a backlog stalled the ENTIRE API for the
/// duration of the sweep every gc tick.
///
/// Sound because the sweep is DB-READ-ONLY (bundle files are its only
/// writes) and cross-connection concurrency with the purge/restore funnels
/// is the already-supported regime (a CLI purge runs on its own connection
/// against a live daemon): the write-ahead purge-intent journal, the
/// quarantine classification, and the grace-window / stale-intent age
/// gates in [`reconcile_and_scrub`] key on durable filesystem + DB state,
/// never on connection identity. The purge-journal ordering (journal
/// BEFORE `DELETE`), the quarantine-not-destroy posture, and the #2225
/// poison skip-set are untouched — only WHERE the sweep's connection comes
/// from changes. Sweep state (durable frontier/cursor plus process poison
/// registry) is keyed by store DIRECTORY, which resolves
/// identically for the dedicated connection (same DB file ⇒ same
/// `<db>.erasure` sibling), so frontier semantics carry over unchanged.
/// Callers MUST NOT run two sweeps of one store concurrently (that state
/// is single-sweeper); the daemon gc loop awaits each tick.
///
/// # Errors
/// Fails LOUD on a non-file-backed path (callers gate on
/// [`is_in_memory_db_path`] and keep such databases on the legacy
/// under-lock tick), on connection-open failure, and on the [`gc_tick`]
/// scan-level failures (per-row failures stay absorbed into the report).
pub fn gc_tick_detached(db_path: &Path) -> Result<SweepReport> {
    if !erasure_cold_tier_enabled() {
        return Ok(SweepReport::default());
    }
    if is_in_memory_db_path(db_path) {
        anyhow::bail!(
            "erasure detached sweep: {} is not a file-backed database — a dedicated \
             connection would open a different (empty) database; use the under-lock tick",
            db_path.display()
        );
    }
    let conn = crate::storage::open(db_path)
        .with_context(|| format!("erasure detached sweep: open {}", db_path.display()))?;
    gc_tick(&conn)
}
