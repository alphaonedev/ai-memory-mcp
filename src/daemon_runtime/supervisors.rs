// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Background maintenance loops, sweepers, tracked blocking workers, and HTTP
//! router composition for [`crate::daemon_runtime`]. Leaf module (depends only
//! on `constants` and `maintenance_tick_10009`).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use tokio::task::JoinHandle;

use crate::db;
use crate::embeddings::Embedder;
use crate::handlers::{ApiKeyState, AppState, Db};

use super::constants::{FamilyEmbeddingsCache, GC_INTERVAL_SECS};
use super::maintenance_tick_10009::sqlite_gc_tick;
#[cfg(feature = "sal")]
use super::maintenance_tick_10009::{
    pg_agent_quota_reset_tick, pg_maintenance_tick_with_shadow_retention, pg_offload_ttl_tick,
    pg_pending_timeout_tick, pg_transcript_lifecycle_tick,
};

pub(super) struct BlockingTaskGuard(pub(super) Arc<AtomicUsize>);

impl Drop for BlockingTaskGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(super) fn spawn_tracked_blocking<F, R>(tracker: &Arc<AtomicUsize>, task: F) -> JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    tracker.fetch_add(1, Ordering::SeqCst);
    let tracker = Arc::clone(tracker);
    tokio::task::spawn_blocking(move || {
        let _guard = BlockingTaskGuard(tracker);
        task()
    })
}

/// Spawn the periodic GC loop. Sleeps `interval`, then runs `db::gc`,
/// `db::auto_purge_archive`, and (Cluster G, #767) the shadow-
/// observation retention sweep against the daemon's shared connection.
/// The returned [`JoinHandle`] is owned by the caller; `serve()` aborts
/// it on shutdown.
///
/// `shadow_retention_days` honors the operator-tunable
/// `[confidence] shadow_retention_days` from `config.toml`, falling
/// back to [`crate::confidence::shadow::DEFAULT_SHADOW_RETENTION_DAYS`]
/// (30) when unset. `<= 0` disables the sweep (matches the
/// `archive_max_days` convention).
#[must_use]
pub fn spawn_gc_loop(
    state: Db,
    archive_max_days: Option<crate::validate::RetentionDays>,
    interval: Duration,
) -> JoinHandle<()> {
    spawn_gc_loop_with_shadow_retention(
        state,
        archive_max_days,
        crate::confidence::shadow::DEFAULT_SHADOW_RETENTION_DAYS,
        interval,
    )
}

/// v0.9.0 P0-1 (#1869) — spawn the dedicated sqlite-ledger recall-access
/// FOLD loop onto `task_handles`, unless
/// `AI_MEMORY_ACCESS_FOLD_INTERVAL_SECS=0` disables it (the fold then
/// rides the gc tick in [`spawn_gc_loop_with_shadow_retention`], so count
/// freshness degrades to the gc cadence rather than stopping). Split out
/// of `bootstrap_serve` so both arms are unit-tested without a full boot.
pub(super) fn spawn_sqlite_fold_loop_if_enabled(
    task_handles: &mut Vec<JoinHandle<()>>,
    db_state: &Db,
    fold_interval_secs: u64,
) {
    if fold_interval_secs > 0 {
        task_handles.push(crate::background::access_fold::spawn(
            db_state.clone(),
            Duration::from_secs(fold_interval_secs),
        ));
    } else {
        const M_SUP_FOLD: &str = "recall-access fold: dedicated loop disabled (AI_MEMORY_ACCESS_FOLD_INTERVAL_SECS=0); folding rides the gc tick every";
        tracing::info!("{M_SUP_FOLD} {GC_INTERVAL_SECS}s");
    }
}

/// v0.9.0 P0-1 (#1869) — a postgres-backed daemon records recalls through
/// the SAL trait, so its fold (and the `recall_observation_gc` ledger
/// pruner) run through the trait via
/// [`crate::background::access_fold::spawn_sal`]; the sqlite loop above
/// only folds the local sqlite ledger. Spawns onto `task_handles` only
/// when `backend` is [`crate::handlers::StorageBackend::Postgres`]. Split
/// out of `bootstrap_serve` so the backend/interval decision is unit-
/// tested (with any `MemoryStore`) without a live-PG boot.
#[cfg(feature = "sal")]
pub(super) fn spawn_postgres_fold_loop_if_enabled(
    task_handles: &mut Vec<JoinHandle<()>>,
    backend: crate::handlers::StorageBackend,
    store: &std::sync::Arc<dyn crate::store::MemoryStore>,
    fold_interval_secs: u64,
) {
    if matches!(backend, crate::handlers::StorageBackend::Postgres) {
        let interval = Duration::from_secs(if fold_interval_secs == 0 {
            GC_INTERVAL_SECS
        } else {
            fold_interval_secs
        });
        task_handles.push(crate::background::access_fold::spawn_sal(
            store.clone(),
            interval,
            crate::observations::gc::ttl_days(),
        ));
    }
}

/// Spawn the PostgreSQL periodic maintenance loop given an already-constructed
/// admin [`crate::store::CallerContext`]. Called by
/// `spawn_postgres_maintenance_loop_if_enabled` in `daemon_runtime`.
#[cfg(all(test, feature = "sal"))]
pub(super) fn spawn_postgres_maintenance_loop_with_ctx(
    task_handles: &mut Vec<JoinHandle<()>>,
    backend: crate::handlers::StorageBackend,
    app: &AppState,
    admin: crate::store::CallerContext,
    archive_on_gc: bool,
    archive_max_days: Option<crate::validate::RetentionDays>,
) {
    spawn_postgres_maintenance_loop_with_shadow_retention(
        task_handles,
        backend,
        app,
        admin,
        archive_on_gc,
        archive_max_days,
        crate::confidence::shadow::DEFAULT_SHADOW_RETENTION_DAYS,
    );
}

#[cfg(feature = "sal")]
pub(super) fn spawn_postgres_maintenance_loop_with_shadow_retention(
    task_handles: &mut Vec<JoinHandle<()>>,
    backend: crate::handlers::StorageBackend,
    app: &AppState,
    admin: crate::store::CallerContext,
    archive_on_gc: bool,
    archive_max_days: Option<crate::validate::RetentionDays>,
    shadow_retention_days: i64,
) {
    if !matches!(backend, crate::handlers::StorageBackend::Postgres) {
        return;
    }
    let app = app.clone();
    let shutdown = app.runtime.shutdown_token.clone();
    task_handles.push(tokio::spawn(async move {
        let interval = Duration::from_secs(GC_INTERVAL_SECS);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = tokio::time::sleep(interval) => {}
            }
            pg_maintenance_tick_with_shadow_retention(
                &app,
                &admin,
                archive_on_gc,
                archive_max_days,
                shadow_retention_days,
            )
            .await;
        }
    }));
}

#[cfg(feature = "sal")]
pub(super) fn spawn_postgres_pending_timeout_sweep_loop(
    app: AppState,
    interval: Duration,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            pg_pending_timeout_tick(&app).await;
        }
    })
}

#[cfg(feature = "sal")]
pub(super) fn spawn_postgres_offload_ttl_sweep_loop(
    store: Arc<dyn crate::store::MemoryStore>,
    interval: Duration,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            pg_offload_ttl_tick(store.as_ref()).await;
        }
    })
}

#[cfg(feature = "sal")]
pub(super) fn spawn_postgres_transcript_lifecycle_sweep_loop(
    store: Arc<dyn crate::store::MemoryStore>,
    cfg: crate::config::TranscriptsConfig,
    interval: Duration,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            pg_transcript_lifecycle_tick(store.as_ref(), &cfg).await;
        }
    })
}

#[cfg(feature = "sal")]
pub(super) fn spawn_postgres_agent_quota_reset_loop(
    store: Arc<dyn crate::store::MemoryStore>,
    interval: Duration,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            pg_agent_quota_reset_tick(store.as_ref()).await;
        }
    })
}

/// v1.0.0 #2167 (S5/S6) — open a private boot connection and run the sqlite
/// embedding-space adoption/census (`db::embedding_space_boot_maintenance`).
/// Split out of `bootstrap_serve` (mirrors `spawn_postgres_fold_loop_if_enabled`)
/// so the db-open FAILURE arm — a read-only / locked / unopenable DB at boot —
/// is unit-tested. Best-effort by design: a failed open degrades to a skipped
/// WARN, NEVER an error (recall then treats legacy NULL-space rows as excluded
/// — safe, degraded — until `reembed` heals them). The active-space is seeded
/// separately at the call site so archive-RESTORE classification works even
/// when this open fails.
pub(super) fn run_sqlite_embedding_space_boot_maintenance(
    db_path: &std::path::Path,
    active_fp: &str,
    active_dim: usize,
) {
    match db::open(db_path) {
        Ok(boot_conn) => {
            db::embedding_space_boot_maintenance(&boot_conn, active_fp, active_dim);
        }
        Err(e) => {
            const M_SUP_02: &str = "#2167: could not open DB for embedding-space adoption/census at boot; legacy NULL-space rows stay excluded until reembed";
            tracing::warn!(err = %e, "{M_SUP_02}");
        }
    }
}

/// v0.7.0 B3-fix2 — spawn the family-descriptor embedding precompute onto
/// `task_handles` when the operator opted in (`enabled` resolves from
/// `AI_MEMORY_PRECOMPUTE_FAMILY_EMBEDDINGS=1` at the call site). Split out of
/// `bootstrap_serve` (mirrors `spawn_postgres_fold_loop_if_enabled` /
/// `run_sqlite_embedding_space_boot_maintenance`) so the async precompute body
/// — the two-phase "compute outside, commit inside" lock discipline (H1) — is
/// unit-tested WITHOUT a full serve boot. Taking `enabled: bool` (not reading
/// the env internally) keeps the test env-var-free + deterministic. The
/// disabled arm is the default and a no-op beyond a debug log.
pub(super) fn spawn_family_embedding_precompute_if_enabled(
    task_handles: &mut Vec<JoinHandle<()>>,
    blocking_tasks: &Arc<AtomicUsize>,
    enabled: bool,
    family_embeddings: &FamilyEmbeddingsCache,
    embedder_arc: &Arc<Option<Embedder>>,
) {
    if enabled {
        let cache = family_embeddings.clone();
        let embedder_for_task = embedder_arc.clone();
        let blocking_tasks = Arc::clone(blocking_tasks);
        task_handles.push(tokio::spawn(async move {
            // H1 (v0.7.0 round-2) lock-discipline: the slow embed calls run in
            // a `spawn_blocking` closure holding NO lock; only after the whole
            // batch is computed do we take the write lock ONCE to swap in the
            // populated `Some(Vec)` — readers see `None` or the full vector,
            // never a half-built one.
            let computed = spawn_tracked_blocking(&blocking_tasks, move || {
                AppState::precompute_family_embeddings(
                    embedder_for_task
                        .as_ref()
                        .as_ref()
                        .map(|e| e as &dyn crate::embeddings::Embed),
                )
            })
            .await
            .unwrap_or_else(|e| {
                const M_SUP_03: &str = "B3: family-descriptor precompute task panicked; family_embeddings will stay empty";
                tracing::warn!(error = %e, "{M_SUP_03}");
                Vec::new()
            });
            if !computed.is_empty() {
                const M_SUP_B3: &str = "B3: pre-computed";
        let n = computed.len();
        tracing::info!("{M_SUP_B3} {n} family-descriptor embeddings (async)");
            }
            // Single-shot commit: the write lock is acquired ONCE here.
            *cache.write().await = Some(computed);
        }));
    } else {
        const M_SUP_05: &str = "B3: family-descriptor precompute disabled (AI_MEMORY_PRECOMPUTE_FAMILY_EMBEDDINGS != 1); best_family_match will return None until B2 wires the smart loader and the gate is flipped on";
        tracing::debug!("{M_SUP_05}");
    }
}

/// Cluster G (#767) — `spawn_gc_loop` variant that takes an explicit
/// shadow-observation retention window. Used by `bootstrap_serve` so
/// the operator-tunable `[confidence] shadow_retention_days` from
/// `config.toml` flows through. `spawn_gc_loop` is the no-arg wrapper
/// that picks the compiled default for legacy call sites (tests).
#[must_use]
pub fn spawn_gc_loop_with_shadow_retention(
    state: Db,
    archive_max_days: Option<crate::validate::RetentionDays>,
    shadow_retention_days: i64,
    interval: Duration,
) -> JoinHandle<()> {
    spawn_gc_loop_with_shadow_retention_tracked(
        state,
        archive_max_days,
        shadow_retention_days,
        interval,
        Arc::new(AtomicUsize::new(0)),
        crate::runtime_context::CancellationToken::new(),
    )
}

pub(super) fn spawn_gc_loop_with_shadow_retention_tracked(
    state: Db,
    archive_max_days: Option<crate::validate::RetentionDays>,
    shadow_retention_days: i64,
    interval: Duration,
    blocking_tasks: Arc<AtomicUsize>,
    shutdown: crate::runtime_context::CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let erasure_db_path = { state.lock().await.1.clone() };
        let erasure_detached =
            !crate::erasure::archive_sync::is_in_memory_db_path(&erasure_db_path);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = tokio::time::sleep(interval) => {}
            }
            let run_erasure_under_lock = !erasure_detached;
            match crate::handlers::db_op(state.clone(), move |lock| {
                // #10009 — fold, gc and the archive retention purge are one
                // tick function the cells drive directly; same order as before.
                sqlite_gc_tick(&lock.0, &lock.2, lock.3, archive_max_days);
                // v1.1.0 (#10817) — zero-LLM parked-note review trigger sweep.
                if let Err(e) = crate::curator::review_due::execute_review_due_sweep_sqlite(
                    &lock.0,
                    &lock.1,
                    chrono::Utc::now(),
                    &crate::curator::review_due::ReviewDueSweepConfig::default(),
                ) {
                    tracing::warn!("gc: review_due sweep failed: {e}");
                }
                // #2064 — under-lock erasure arm survives ONLY for non-file-backed
                // databases; file-backed DBs run detached below.
                let erasure_res = if run_erasure_under_lock {
                    Some(crate::erasure::archive_sync::gc_tick(&lock.0))
                } else {
                    None
                };
                // Cluster G (#767, PERF-4) — shadow-mode observation retention sweep.
                let shadow_res =
                    crate::confidence::shadow::gc_observations(&lock.0, shadow_retention_days);
                // #1690 — recall_observations retention sweep.
                let obs_res = crate::observations::gc::prune(&lock.0);
                (erasure_res, shadow_res, obs_res)
            })
            .await
            {
                Ok((erasure_res, shadow_res, obs_res)) => {
                    if let Some(res) = erasure_res {
                        log_erasure_gc_report(res);
                    }
                    match shadow_res {
                        Ok(n) if n > 0 => {
                            const M_SUP_GC_SH: &str = "gc: purged";
                            let d = shadow_retention_days;
                            tracing::info!("{M_SUP_GC_SH} {n} shadow observations older than {d}d");
                        }
                        Ok(_) => {}
                        Err(e) => tracing::warn!("shadow observation gc failed: {e}"),
                    }
                    match obs_res {
                        Ok(n) if n > 0 => {
                            tracing::info!("gc: pruned {n} expired recall_observations");
                        }
                        Ok(_) => {}
                        Err(e) => tracing::warn!("recall_observations gc failed: {e}"),
                    }
                }
                Err(e) => {
                    tracing::warn!("gc tick db_op dispatch failed: {e}");
                }
            }
            if erasure_detached && crate::erasure::erasure_cold_tier_enabled() {
                let path = erasure_db_path.clone();
                match spawn_tracked_blocking(&blocking_tasks, move || {
                    crate::erasure::archive_sync::gc_tick_detached(&path)
                })
                .await
                {
                    Ok(result) => log_erasure_gc_report(result),
                    Err(e) => {
                        tracing::warn!("erasure cold-tier sweep task failed to join: {e}");
                    }
                }
            }
        }
    })
}

/// Shared per-tick log rendering for the #2064 erasure cold-tier sweep
/// report — one site for the info/warn lines whether the sweep ran on the
/// legacy under-lock arm (non-file-backed databases) or the detached
/// dedicated-connection arm (pre-ship 3x7 concurrency fix).
pub(super) fn log_erasure_gc_report(
    result: anyhow::Result<crate::erasure::archive_sync::SweepReport>,
) {
    match result {
        Ok(r) if r.bundled > 0 || r.failed > 0 => {
            const M_SUP_CB: &str = "gc: erasure cold tier bundled";
            let (b, f) = (r.bundled, r.failed);
            tracing::info!("{M_SUP_CB} {b} archived rows ({f} failed, retried next tick)");
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("erasure cold-tier sweep failed: {e:#}"),
    }
}

/// v0.7.0 K2 — spawn the periodic `pending_actions` timeout sweeper.
///
/// Sleeps `interval`, then calls [`db::sweep_pending_action_timeouts`]
/// against the daemon's shared connection. Per-row
/// `default_timeout_seconds` overrides the global `default_secs` when
/// non-NULL. A non-positive `default_secs` disables the sweeper.
///
/// Returned [`JoinHandle`] is owned by the caller; `serve()` aborts it
/// on shutdown — same lifecycle as [`spawn_gc_loop`].
///
/// Closes the v0.6.3.1 honest-Capabilities-v2 disclosure that the
/// `default_timeout_seconds` field was advertised but unused.
#[must_use]
pub fn spawn_pending_timeout_sweep_loop(
    state: Db,
    db_path: PathBuf,
    default_secs: i64,
    interval: Duration,
) -> JoinHandle<()> {
    spawn_pending_timeout_sweep_loop_with_cancel(
        state,
        db_path,
        default_secs,
        interval,
        crate::runtime_context::CancellationToken::new(),
    )
}

pub(super) fn spawn_pending_timeout_sweep_loop_with_cancel(
    state: Db,
    db_path: PathBuf,
    default_secs: i64,
    interval: Duration,
    shutdown: crate::runtime_context::CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = tokio::time::sleep(interval) => {}
            }
            let expired = match crate::handlers::db_op(state.clone(), move |lock| {
                db::sweep_pending_action_timeouts(&lock.0, default_secs)
            })
            .await
            {
                Ok(Ok(rows)) => rows,
                Ok(Err(e)) => {
                    tracing::warn!("pending_actions sweep failed: {e}");
                    Vec::new()
                }
                Err(e) => {
                    tracing::warn!("pending_actions sweep db_op failed: {e}");
                    Vec::new()
                }
            };
            if expired.is_empty() {
                continue;
            }
            const M_SUP_PA: &str = "pending_actions sweep: marked";
            let n = expired.len();
            tracing::info!("{M_SUP_PA} {n} row(s) expired");
            for (id, namespace) in expired {
                let path = db_path.clone();
                if let Err(e) = crate::handlers::db_op(state.clone(), move |lock| {
                    crate::subscriptions::dispatch_event(
                        &lock.0,
                        "pending_action_expired",
                        &id,
                        &namespace,
                        None,
                        &path,
                    );
                })
                .await
                {
                    tracing::warn!("pending_actions dispatch_event db_op failed: {e}");
                }
            }
        }
    })
}

/// v0.7.0 I3 — spawn the periodic transcript archive→prune sweeper.
///
/// Sleeps `interval`, then calls
/// [`crate::transcripts::sweep_transcript_lifecycle`] against the
/// daemon's shared connection. The per-namespace TTL configuration
/// is captured by `cfg` once at spawn time (operators editing
/// `[transcripts]` in `config.toml` after boot must restart the
/// daemon — same model as the K2 pending sweeper).
///
/// The returned [`JoinHandle`] is owned by the caller; `serve()`
/// aborts it on shutdown — same lifecycle as
/// [`spawn_pending_timeout_sweep_loop`].
#[must_use]
pub fn spawn_transcript_lifecycle_sweep_loop(
    state: Db,
    cfg: crate::config::TranscriptsConfig,
    interval: Duration,
) -> JoinHandle<()> {
    spawn_transcript_lifecycle_sweep_loop_with_cancel(
        state,
        cfg,
        interval,
        crate::runtime_context::CancellationToken::new(),
    )
}

pub(super) fn spawn_transcript_lifecycle_sweep_loop_with_cancel(
    state: Db,
    cfg: crate::config::TranscriptsConfig,
    interval: Duration,
    shutdown: crate::runtime_context::CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = tokio::time::sleep(interval) => {}
            }
            // Hold the connection lock for the whole sweep: the
            // archive + prune phases share one `now` and the
            // archive-then-prune semantics require sequential
            // execution against the same view of the table. A 10-
            // minute cadence means the lock window is at most a few
            // ms even on busy databases.
            let cfg_for_tick = cfg.clone();
            let report = match crate::handlers::db_op(state.clone(), move |lock| {
                crate::transcripts::sweep_transcript_lifecycle(&lock.0, &cfg_for_tick)
            })
            .await
            {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    tracing::warn!("transcript lifecycle sweep failed: {e}");
                    continue;
                }
                Err(e) => {
                    tracing::warn!("transcript lifecycle sweep db_op failed: {e}");
                    continue;
                }
            };
            if report.archived > 0 || report.pruned > 0 || report.errors > 0 {
                const M_SUP_TR: &str = "transcript lifecycle sweep:";
                let (a, p, e) = (report.archived, report.pruned, report.errors);
                tracing::info!("{M_SUP_TR} archived={a} pruned={p} errors={e}");
            }
        }
    })
}

/// v0.7.0 K8 — spawn the periodic agent-quota daily-counter reset
/// sweeper.
///
/// Sleeps `interval`, then calls [`crate::quotas::reset_daily`] against
/// the daemon's shared connection. The SQL statement zeros
/// `current_memories_today` + `current_links_today` for every row
/// whose `day_started_at` is not the current UTC date — touched rows
/// equal "agents that crossed midnight since the last sweep tick"
/// which is at most one row per registered agent per 24h.
///
/// The returned [`JoinHandle`] is owned by the caller; `serve()`
/// aborts it on shutdown — same lifecycle as
/// [`spawn_pending_timeout_sweep_loop`].
#[must_use]
pub fn spawn_agent_quota_reset_loop(state: Db, interval: Duration) -> JoinHandle<()> {
    spawn_agent_quota_reset_loop_with_cancel(
        state,
        interval,
        crate::runtime_context::CancellationToken::new(),
    )
}

pub(super) fn spawn_agent_quota_reset_loop_with_cancel(
    state: Db,
    interval: Duration,
    shutdown: crate::runtime_context::CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = tokio::time::sleep(interval) => {}
            }
            let reset_count = match crate::handlers::db_op(state.clone(), |lock| {
                crate::quotas::reset_daily(&lock.0)
            })
            .await
            {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    tracing::warn!("agent_quotas daily reset failed: {e}");
                    continue;
                }
                Err(e) => {
                    tracing::warn!("agent_quotas daily reset db_op failed: {e}");
                    continue;
                }
            };
            if reset_count > 0 {
                tracing::info!("agent_quotas daily reset: {reset_count} row(s) zeroed");
            }
        }
    })
}

/// Spawn the periodic WAL checkpoint loop. First checkpoint runs
/// `interval / 2` after start (staggered from the GC loop to avoid
/// lock-contention bursts on cold start), then on a fixed cadence.
#[must_use]
pub fn spawn_wal_checkpoint_loop(state: Db, interval: Duration) -> JoinHandle<()> {
    spawn_wal_checkpoint_loop_with_cancel(
        state,
        interval,
        crate::runtime_context::CancellationToken::new(),
    )
}

pub(super) fn spawn_wal_checkpoint_loop_with_cancel(
    state: Db,
    interval: Duration,
    shutdown: crate::runtime_context::CancellationToken,
) -> JoinHandle<()> {
    let half = interval / 2;
    tokio::spawn(async move {
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(half) => {}
        }
        loop {
            match crate::handlers::db_op(state.clone(), |lock| db::checkpoint(&lock.0)).await {
                Ok(Ok(())) => tracing::debug!("wal checkpoint: ok"),
                Ok(Err(e)) => tracing::warn!("wal checkpoint failed: {e}"),
                Err(e) => tracing::warn!("wal checkpoint db_op failed: {e}"),
            }
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = tokio::time::sleep(interval) => {}
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Router composition
// ---------------------------------------------------------------------------

/// Compose the production HTTP router. Thin wrapper around
/// [`crate::build_router`] (the W3-vintage source of truth for the
/// route table). `daemon_runtime::build_router` exists so test code in
/// this module can build the router without naming `crate::build_router`
/// directly, and so future router-composition logic (e.g. middleware
/// reorder, custom layers) lives in one place.
pub fn build_router(app_state: AppState, api_key_state: ApiKeyState) -> Router {
    crate::build_router(api_key_state, app_state)
}
