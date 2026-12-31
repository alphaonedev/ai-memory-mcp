// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10009 — one tick of each background maintenance loop, as a function.
//!
//! The loops in `daemon_runtime` sleep, then run one tick. Before #10009 the
//! tick was the loop body itself, so no test could run it: the archive
//! retention leg (an unset bound deletes nothing, a set bound deletes only
//! the archived rows older than it, #9945) was proven on the trait method
//! but not on the loop that calls it. Each tick is now a function the loop
//! calls once per interval, with no change in order or behaviour, and the
//! integration cells in `tests/archive_purge_unset_bound_9945.rs` drive it
//! directly on both backends.
//!
//! * [`pg_maintenance_tick`] — the PostgreSQL loop
//!   (`spawn_postgres_maintenance_loop_if_enabled`): recall-access fold,
//!   `run_gc`, `retention_purge`, `lease_sweep_expired` and the K2
//!   pending-action timeout sweep with its lifecycle event.
//! * [`sqlite_gc_tick`] — the first three legs of the SQLite loop
//!   (`spawn_gc_loop_with_shadow_retention_tracked`): recall-access fold,
//!   `db::gc` and `db::auto_purge_archive`. The loop's later legs (erasure
//!   sweep, shadow retention, the rest) keep running after it under the same
//!   lock, in the same order.
//!
//! Every leg logs its failure and the tick goes on to the next leg (degrade,
//! never corrupt); a tick never aborts its loop.

use crate::db;

/// One tick of the PostgreSQL maintenance loop (#10009). The loop in
/// `spawn_postgres_maintenance_loop_if_enabled` sleeps `GC_INTERVAL_SECS`
/// and then calls this once.
///
/// `admin` is the daemon's admin context (every owner's archives are in
/// scope, as on the unscoped SQLite purge). `archive_max_days` is the
/// validated retention bound: `None` deletes no archived row; `Some(d)`
/// deletes only the archived rows older than `d` days
/// ([`crate::store::MemoryStore::retention_purge`], #9945).
#[cfg(feature = "sal")]
#[doc(hidden)]
pub async fn pg_maintenance_tick(
    app: &crate::handlers::AppState,
    admin: &crate::store::CallerContext,
    archive_on_gc: bool,
    archive_max_days: Option<crate::validate::RetentionDays>,
) {
    pg_maintenance_tick_with_shadow_retention(
        app,
        admin,
        archive_on_gc,
        archive_max_days,
        crate::confidence::shadow::DEFAULT_SHADOW_RETENTION_DAYS,
    )
    .await;
}

/// Full PostgreSQL maintenance tick including `shadow_gc` retention pruning
/// (`#10830` `ARCH-02`).
#[cfg(feature = "sal")]
#[doc(hidden)]
pub async fn pg_maintenance_tick_with_shadow_retention(
    app: &crate::handlers::AppState,
    admin: &crate::store::CallerContext,
    archive_on_gc: bool,
    archive_max_days: Option<crate::validate::RetentionDays>,
    shadow_retention_days: i64,
) {
    // #10830 (STD1-P1-6) — fold-before-gc fails closed: if folding pending
    // recall-access TTL extensions fails, skip `run_gc` on this tick rather
    // than evicting hot memories whose extensions have not been applied.
    match app.store.fold_recall_accesses().await {
        Ok(_) => match app.store.run_gc(archive_on_gc).await {
            Ok(n) if n > 0 => tracing::info!("pg-maint: expired {n} memories"),
            Ok(_) => {}
            Err(e) => tracing::warn!("pg-maint: run_gc failed: {e}"),
        },
        Err(e) => {
            tracing::warn!("pg-maint: recall-access fold failed (pre-gc); skipping run_gc: {e}");
        }
    }
    match app.store.retention_purge(admin, archive_max_days).await {
        Ok(n) if n > 0 => {
            tracing::info!("pg-maint: purged {n} old archived memories");
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("pg-maint: retention_purge failed: {e}"),
    }
    match app
        .store
        .prune_confidence_shadow(shadow_retention_days)
        .await
    {
        Ok(n) if n > 0 => {
            tracing::info!(
                "pg-maint: purged {n} shadow observations older than {shadow_retention_days}d"
            );
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("pg-maint: prune_confidence_shadow failed: {e}"),
    }
    let now = chrono::Utc::now().timestamp();
    match app.store.lease_sweep_expired_requeued(now).await {
        Ok((n, requeued)) => {
            if n > 0 {
                tracing::info!("pg-maint: reclaimed {n} expired leases");
            }
            if !requeued.is_empty()
                && let Some(cfg) = app.federation.as_ref().as_ref()
            {
                crate::federation::sync::broadcast_lease_requeues(
                    cfg,
                    app.active_keypair.as_ref().as_ref(),
                    &requeued,
                    now,
                )
                .await;
            }
        }
        Err(e) => tracing::warn!("pg-maint: lease_sweep_expired failed: {e}"),
    }
    // v1.1.0 (#10817) — zero-LLM proactive parked-note review sweep on PostgreSQL.
    match run_pg_review_due_sweep_tick(app, chrono::Utc::now()).await {
        Ok(rep) if rep.notified > 0 => {
            tracing::info!(
                notified = rep.notified,
                overdue = rep.overdue_count,
                "pg-maint: emitted parked-note review_due notifications (#10817)"
            );
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("pg-maint: review_due sweep failed: {e}"),
    }
    pg_pending_timeout_tick(app).await;
}

/// One 60-second PostgreSQL `pending_actions` timeout tick (`#10830` `ARCH-02`).
#[cfg(feature = "sal")]
#[doc(hidden)]
pub async fn pg_pending_timeout_tick(app: &crate::handlers::AppState) {
    match app
        .store
        .sweep_pending_action_timeouts(super::constants::PENDING_TIMEOUT_DEFAULT_SECS)
        .await
    {
        Ok(expired) if !expired.is_empty() => {
            tracing::info!(
                "pg-maint: expired {} stale pending_action(s)",
                expired.len()
            );
            for (id, namespace) in expired {
                crate::handlers::dispatch_event_postgres(
                    app,
                    "pending_action_expired",
                    &id,
                    &namespace,
                    None,
                    None,
                )
                .await;
            }
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!("pg-maint: sweep_pending_action_timeouts failed: {e}");
        }
    }
}

/// One PostgreSQL `offloaded_blobs` TTL + orphan sweep tick (`#10830` `ARCH-02`).
#[cfg(feature = "sal")]
#[doc(hidden)]
pub async fn pg_offload_ttl_tick(store: &dyn crate::store::MemoryStore) {
    let now = chrono::Utc::now().timestamp();
    match store
        .offload_sweep_expired(now, crate::offload::DEFAULT_ORPHAN_MAX_AGE_SECONDS)
        .await
    {
        Ok(n) if n > 0 => tracing::info!("pg-maint: swept {n} expired/orphan offloaded blobs"),
        Ok(_) => {}
        Err(e) => tracing::warn!("pg-maint: offload_sweep_expired failed: {e}"),
    }
}

/// One PostgreSQL `memory_transcripts` archive/prune sweep tick (`#10830` `ARCH-02`).
#[cfg(feature = "sal")]
#[doc(hidden)]
pub async fn pg_transcript_lifecycle_tick(
    store: &dyn crate::store::MemoryStore,
    cfg: &crate::config::TranscriptsConfig,
) {
    match store.sweep_transcript_lifecycle(cfg).await {
        Ok(r) if r.archived > 0 || r.pruned > 0 || r.errors > 0 => {
            tracing::info!(
                "pg-maint: transcript lifecycle sweep: archived={} pruned={} errors={}",
                r.archived,
                r.pruned,
                r.errors
            );
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("pg-maint: sweep_transcript_lifecycle failed: {e}"),
    }
}

/// One PostgreSQL `agent_quotas` daily counter reset tick (`#10830` `ARCH-02`).
#[cfg(feature = "sal")]
#[doc(hidden)]
pub async fn pg_agent_quota_reset_tick(store: &dyn crate::store::MemoryStore) {
    match store.reset_daily_agent_quotas().await {
        Ok(n) if n > 0 => tracing::info!("pg-maint: agent_quotas daily reset: {n} row(s) zeroed"),
        Ok(_) => {}
        Err(e) => tracing::warn!("pg-maint: reset_daily_agent_quotas failed: {e}"),
    }
}

/// The first three legs of one SQLite gc tick (#10009): recall-access fold,
/// `db::gc`, then `db::auto_purge_archive`. The loop in
/// `spawn_gc_loop_with_shadow_retention_tracked` calls it under the `Db`
/// lock, then runs its later legs.
///
/// `archive_max_days` is the validated retention bound: `None` deletes no
/// v1.1.0 (#10817) — run one PostgreSQL parked-note review sweep tick:
/// executes [`crate::curator::review_due::execute_review_due_sweep_sal`]
/// (emitting `#10813` `a2a_delivery_events` and persisting idempotent metadata
/// stamps) and dispatches real `memory_review_due` webhooks via
/// [`crate::handlers::dispatch_event_postgres`] for every emitted event.
///
/// # Errors
/// Propagates SAL sweep errors.
#[cfg(feature = "sal")]
pub async fn run_pg_review_due_sweep_tick(
    app: &crate::handlers::AppState,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<crate::curator::review_due::ReviewDueSweepReport> {
    let report = crate::curator::review_due::execute_review_due_sweep_sal(
        app.store.as_ref(),
        now,
        &crate::curator::review_due::ReviewDueSweepConfig::default(),
    )
    .await?;
    for ev in &report.events {
        let details = crate::curator::review_due::review_due_event_details(ev);
        crate::handlers::dispatch_event_postgres(
            app,
            &ev.event_type,
            &ev.memory_id,
            &ev.namespace,
            ev.owner_agent_id.as_deref(),
            Some(details),
        )
        .await;
    }
    Ok(report)
}

/// archived row; `Some(d)` deletes only the archived rows older than `d`
/// days (#9945).
#[doc(hidden)]
pub fn sqlite_gc_tick(
    conn: &rusqlite::Connection,
    ttl: &crate::config::ResolvedTtl,
    archive_on_gc: bool,
    archive_max_days: Option<crate::validate::RetentionDays>,
) {
    // v0.9.0 P0-1 (#1869) — fold-before-gc is LOAD-BEARING:
    // with recall pure by default, a recalled row's TTL
    // extension lives in unfolded `recall_observations` rows
    // until a fold applies it. Folding at the TOP of every gc
    // tick guarantees a recalled row is extended before
    // eviction is evaluated — including when
    // AI_MEMORY_ACCESS_FOLD_INTERVAL_SECS=0 disables the
    // dedicated fold loop (the fold then rides this tick).
    // #10830 (STD1-P1-6) — fold-before-gc fails closed: if the fold fails,
    // skip `db::gc` on this tick so recently recalled rows are never evicted
    // before their TTL extensions land.
    match db::fold_recall_accesses(conn, ttl.short_extend_secs, ttl.mid_extend_secs) {
        Ok(n) => {
            if n > 0 {
                tracing::info!("gc: folded recall accesses for {n} memories (pre-gc)");
            }
            match db::gc(conn, archive_on_gc) {
                Ok(evicted) if evicted > 0 => tracing::info!("gc: expired {evicted} memories"),
                Ok(_) => {}
                Err(e) => tracing::warn!("gc: expiry pass failed: {e}"),
            }
        }
        Err(e) => tracing::warn!("recall-access fold failed (pre-gc); skipping gc eviction: {e}"),
    }
    // Auto-purge old archives if configured
    match db::auto_purge_archive(conn, archive_max_days) {
        Ok(n) if n > 0 => tracing::info!("gc: purged {n} old archived memories"),
        Ok(_) => {}
        Err(e) => tracing::warn!("gc: archive retention purge failed: {e}"),
    }
}
