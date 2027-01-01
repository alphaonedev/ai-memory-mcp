// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `bootstrap_serve`, `serve`, and shutdown witness flush extracted from `src/daemon_runtime.rs`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "sal")]
use anyhow::Context;
use anyhow::Result;
use tokio::task::JoinHandle;

use crate::config::AppConfig;
use crate::db;
use crate::handlers::Db;
use crate::tls;

use super::boot_env::init_tracing;
use super::bootstrap::{self, ServeBootstrap};
use super::cli_subargs::ServeArgs;
use super::constants::{
    FINAL_CERTIFICATION_TIMEOUT, FatalShutdownError, GC_INTERVAL_SECS,
    SERVER_AUX_TASK_REGISTRY_POISONED, classify_server_failure, fatal_shutdown,
};
use super::security_gates::{
    log_api_key_posture_and_admin_header, require_api_key_strict, tls_bind_guard,
};
use super::serve as serve_helpers;
#[cfg(feature = "sal")]
use super::store_factory::{
    build_store_handle_with_shared_sqlite, resolve_configured_embedding_dim,
};
use super::store_factory::{ensure_and_load_daemon_keypair, maybe_install_cross_encoder};

/// Build all daemon state and spawn background tasks. Returns the
/// aggregated state without binding any sockets — testable in isolation.
/// The peer-posture gate also protects library callers; CLI serve already ran
/// it pre-runtime in main. Re-evaluation updates the same boot snapshot.
///
/// DOC-6: this function reads several legacy `AppConfig` fields
/// (`auto_tag_model`, `llm_model`, `ollama_url`) directly for v0.7.x
/// backward compat; the `#[allow(deprecated)]` carves out the legacy
/// reads while keeping the deprecation warning live for external
/// consumers.
#[allow(deprecated)]
// #3582 — `peer_posture::enforce_at_boot` MUST be the FIRST statement in this
// function body; `tests/federation_peer_posture_3582.rs` asserts that structurally,
// and the assertion reads the raw body text, so nothing (not even a comment) may
// precede it. #3646's monitoring-scope validation was inserted ahead of the gate
// during the chain-12 merge, which let a node with an uncertified federation
// posture do work before the refusal fired. Refuse first, validate scopes after.
pub async fn bootstrap_serve(
    db_path: &Path,
    args: &ServeArgs,
    app_config: &AppConfig,
) -> Result<ServeBootstrap> {
    crate::federation::peer_posture::enforce_at_boot(
        !args.quorum_peers.is_empty(),
        args.mtls_allowlist.as_deref(),
    )?;
    let params = bootstrap::ServeBootstrapParams {
        host: args.host.as_str(),
        port: args.port,
        tls_cert: args.tls_cert.as_deref(),
        tls_key: args.tls_key.as_deref(),
        mtls_allowlist: args.mtls_allowlist.as_deref(),
        quorum_writes: args.quorum_writes,
        quorum_peers: &args.quorum_peers,
        quorum_timeout_ms: args.quorum_timeout_ms,
        quorum_client_cert: args.quorum_client_cert.as_deref(),
        quorum_client_key: args.quorum_client_key.as_deref(),
        quorum_ca_cert: args.quorum_ca_cert.as_deref(),
        federation_identity: args.federation_identity.as_deref(),
        catchup_interval_secs: args.catchup_interval_secs,
        require_strict_auth: require_api_key_strict(),
        gc_interval_secs: GC_INTERVAL_SECS,
        #[cfg(feature = "sal")]
        store_url: args.store_url.as_deref(),
    };
    let mut sqlite_ctx = Some(bootstrap::preflight_and_open_sqlite(
        db_path, &params, app_config,
    )?);
    tls_bind_guard(true, args.host.as_str(), args.port)?;
    crate::write_events::ensure_store_notify_hooks_installed();

    let compute_ctx =
        bootstrap::init_embedder_llm_and_federation(db_path, &params, app_config, &mut sqlite_ctx)
            .await?;
    maybe_install_cross_encoder(
        compute_ctx.tier_config.cross_encoder,
        compute_ctx.embedder_arc.is_some(),
        app_config,
    );
    let (active_keypair, daemon_keypair_outcome) = ensure_and_load_daemon_keypair()?;

    #[cfg(feature = "sal")]
    let configured_embedding_dim =
        resolve_configured_embedding_dim(app_config, &compute_ctx.tier_config);
    #[cfg(feature = "sal")]
    let built_store = build_store_handle_with_shared_sqlite(
        args.store_url.as_deref(),
        db_path,
        app_config.postgres_statement_timeout_secs,
        configured_embedding_dim,
        compute_ctx.embedder_arc.is_some(),
        app_config.resolve_pg_pool(),
        Some(Arc::clone(&compute_ctx.vector_index_state)),
        Some(Arc::clone(&compute_ctx.db_state)),
    )
    .await
    .context("build SAL store handle")?;
    #[cfg(feature = "sal")]
    let storage_backend = built_store.backend;
    #[cfg(feature = "sal")]
    let store_handle = built_store.store;
    #[cfg(feature = "sal-postgres")]
    let pg_store = built_store.postgres;
    #[cfg(not(feature = "sal"))]
    let storage_backend = crate::handlers::StorageBackend::Sqlite;

    #[cfg(feature = "sal")]
    let backfill_admin_ctx =
        crate::store::CallerContext::for_admin(crate::identity::sentinels::EMBEDDING_BACKFILL);
    #[cfg(feature = "sal")]
    let pg_maint_admin_ctx =
        crate::store::CallerContext::for_admin(crate::identity::sentinels::DAEMON_PRINCIPAL);

    let sqlite_ctx =
        sqlite_ctx.ok_or_else(|| anyhow::anyhow!("internal error: sqlite boot context missing"))?;
    let (bootstrap, mtls_enforced) = bootstrap::wire_store_and_spawn_workers(
        db_path,
        &params,
        app_config,
        sqlite_ctx,
        compute_ctx,
        active_keypair,
        daemon_keypair_outcome,
        storage_backend,
        #[cfg(feature = "sal")]
        store_handle,
        #[cfg(feature = "sal-postgres")]
        pg_store,
        #[cfg(feature = "sal")]
        backfill_admin_ctx,
        #[cfg(feature = "sal")]
        pg_maint_admin_ctx,
    )
    .await?;

    log_api_key_posture_and_admin_header(
        &bootstrap.api_key_state,
        mtls_enforced,
        &bootstrap.app_state,
    );
    Ok(bootstrap)
}

/// Run the HTTP memory daemon. Loads TLS state, builds `AppState`, spawns
/// lifecycle-owned workers, and binds a TLS listener (never plain HTTP; #3705,
/// #4006). On every
/// exit path it quiesces writers, drains deferred audit, and either completes
/// final witness/WAL certification or returns [`FatalShutdownError`].
#[allow(clippy::too_many_lines)]
pub async fn serve(db_path: PathBuf, args: ServeArgs, app_config: &AppConfig) -> Result<()> {
    init_tracing();
    if args.check {
        let report =
            crate::mtls_agent_binding::serve_check_report(args.mtls_allowlist.as_deref()).await?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    let startup_hooks = crate::hooks::config::HookConfig::load_for_boot()?;

    let mut bootstrap = match bootstrap_serve(&db_path, &args, app_config).await {
        Ok(bootstrap) => bootstrap,
        Err(error) => {
            let detail = format!("{error:#}");
            tracing::error!(%error, "daemon bootstrap failed; terminating before runtime drop");
            eprintln!("ai-memory: fatal daemon bootstrap failure: {detail} (exit 75)");
            return Err(anyhow::Error::new(FatalShutdownError::with_detail(
                "daemon bootstrap failed",
                detail,
            )));
        }
    };

    let _warm_handle = tokio::task::spawn_blocking(crate::storage::warm_token_counter);
    let addr = format!("{}:{}", args.host, args.port);
    let tls_reload_slot: serve_helpers::TlsReloadSlot = Arc::new(std::sync::OnceLock::new());
    serve_helpers::init_banner_hooks_and_reload(
        &db_path,
        app_config,
        startup_hooks,
        args.tls_cert.is_some() && args.tls_key.is_some(),
        &addr,
        &mut bootstrap,
        Arc::clone(&tls_reload_slot),
    )?;

    let checkpoint_state = bootstrap.db_state.clone();
    let drain_metrics = bootstrap.deferred_audit_metrics.clone();
    let runtime_for_shutdown = Arc::clone(&bootstrap.app_state.runtime);
    let storage_backend = bootstrap.app_state.storage_backend;
    #[cfg(feature = "sal")]
    let store_for_shutdown = Arc::clone(&bootstrap.app_state.store);
    let mut stop = crate::stop_signal::StopListener::install();
    let signalled_at = Arc::new(std::sync::OnceLock::<std::time::Instant>::new());
    let signalled_at_for_shutdown = Arc::clone(&signalled_at);
    let shutdown_grace_secs = args.shutdown_grace_secs;
    let shutdown = async move {
        stop.wait().await;
        let _ = signalled_at_for_shutdown.set(std::time::Instant::now());
        tracing::info!("shutting down — draining deferred-audit queue then checkpointing WAL");
    };
    let api_key_state = bootstrap.api_key_state;
    let app_state = bootstrap.app_state;
    let request_timeout = bootstrap.request_timeout;
    let tls_material = bootstrap.tls_material.clone();
    let server_aux_tasks = Arc::new(std::sync::Mutex::new(Vec::<JoinHandle<()>>::new()));
    let server_aux_tasks_for_run = Arc::clone(&server_aux_tasks);

    let server_result: Result<()> = async move {
        let prepared = serve_helpers::prepare_tls_listener(
            &tls_material,
            &args.host,
            &addr,
            args.mtls_allowlist.as_deref(),
            &server_aux_tasks_for_run,
        )
        .await?;
        let _ = tls_reload_slot.set(serve_helpers::TlsReloadTarget {
            tls_config: prepared.tls_config.clone(),
            cert_path: tls_material.cert_path.clone(),
            key_path: tls_material.key_path.clone(),
            mtls_allowlist: args.mtls_allowlist.clone(),
        });
        #[cfg(feature = "a2a-grpc")]
        if let Some((_, grpc_handle)) = serve_helpers::spawn_a2a_grpc_listener(
            app_state.clone(),
            &tls_material.cert_path,
            &tls_material.key_path,
            app_config.effective_a2a_grpc_bind().as_deref(),
            app_config.effective_a2a_grpc_client_ca().as_deref(),
            app_state.runtime.shutdown_token.clone(),
        )
        .await?
        {
            server_aux_tasks_for_run
                .lock()
                .expect(SERVER_AUX_TASK_REGISTRY_POISONED)
                .push(grpc_handle);
        }
        #[cfg(not(feature = "a2a-grpc"))]
        if let Some(bind) = app_config
            .effective_a2a_grpc_bind()
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            anyhow::bail!(
                "A2A gRPC listener configured ([a2a].grpc_bind / AI_MEMORY_A2A_GRPC_BIND = '{bind}') \
                 but this binary was compiled without the `a2a-grpc` feature; refusing silent no-op (#10881). \
                 Rebuild with `--features a2a-grpc` or unset AI_MEMORY_A2A_GRPC_BIND."
            );
        }
        let app = crate::build_router_with_timeout(api_key_state, app_state, request_timeout);
        let grace = std::time::Duration::from_secs(args.shutdown_grace_secs);
        let handle = axum_server::Handle::new();
        let handle_clone = handle.clone();
        let signal_task = tokio::spawn(async move {
            shutdown.await;
            handle_clone.graceful_shutdown(Some(grace));
        });
        server_aux_tasks_for_run
            .lock()
            .expect(SERVER_AUX_TASK_REGISTRY_POISONED)
            .push(signal_task);

        if prepared.cert_peer_bindings.is_some() || prepared.agent_table.is_some() {
            axum_server::from_tcp(prepared.listener)?
                .acceptor(tls::serve_rustls_acceptor_with_bindings(
                    &prepared.tls_config,
                    prepared.cert_peer_bindings,
                    prepared.agent_table,
                ))
                .handle(handle)
                .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
                .await?;
        } else {
            axum_server::from_tcp(prepared.listener)?
                .acceptor(tls::serve_rustls_acceptor(&prepared.tls_config))
                .handle(handle)
                .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
                .await?;
        }
        Ok(())
    }
    .await;

    if server_result.is_ok() {
        let elapsed = signalled_at.get().map_or(Duration::ZERO, |at| at.elapsed());
        let outcome =
            crate::stop_signal::drain_outcome(elapsed, Duration::from_secs(shutdown_grace_secs));
        let text = outcome.log_text(shutdown_grace_secs);
        if outcome == crate::stop_signal::DrainOutcome::Drained {
            tracing::info!("{text}");
        } else {
            tracing::warn!("{text}");
        }
    }
    bootstrap.task_handles.extend(
        server_aux_tasks
            .lock()
            .expect(SERVER_AUX_TASK_REGISTRY_POISONED)
            .drain(..),
    );
    let quiesce_result = serve_helpers::quiesce_and_drain_before_certification(
        bootstrap.task_handles,
        bootstrap.blocking_tasks,
        runtime_for_shutdown,
        bootstrap.atomise_worker_handle,
        bootstrap.deferred_audit_shutdown,
        drain_metrics,
    )
    .await;

    // `#10830` (`PERF-P0-4`, `STD5-P1-1`, `SRE-P1-4`) — ALWAYS run final
    // witness flush & WAL checkpoint (against PostgreSQL when PG-backed, or
    // SQLite otherwise) even when a background/atomise drain timed out, AND
    // always close the SAL store pool before exiting on every path.
    let final_result: Result<()> = async {
        let certification_state = checkpoint_state.clone();
        #[cfg(feature = "sal")]
        let pg_cert_store = matches!(storage_backend, crate::handlers::StorageBackend::Postgres)
            .then(|| Arc::clone(&store_for_shutdown));
        let mut certification_task = tokio::spawn(async move {
            #[cfg(feature = "sal")]
            if let Some(pg_store) = pg_cert_store {
                pg_store
                    .force_emit_audit_head_witness()
                    .await
                    .map_err(|e| anyhow::anyhow!("postgres final witness flush failed: {e}"))?;
                tracing::info!(
                    "final postgres witness flushed (a no-op when no witness key is enrolled)"
                );
                return Ok(());
            }
            shutdown_witness_flush_and_checkpoint(&certification_state).await
        });
        match tokio::time::timeout(FINAL_CERTIFICATION_TIMEOUT, &mut certification_task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => {
                tracing::error!(%error, "final witness/WAL certification failed");
                return Err(fatal_shutdown("final witness/WAL certification failed"));
            }
            Ok(Err(error)) => {
                tracing::error!(%error, "final witness/WAL certification task failed");
                return Err(fatal_shutdown(
                    "final witness/WAL certification task failed",
                ));
            }
            Err(_) => {
                certification_task.abort();
                return Err(fatal_shutdown(
                    "final witness/WAL certification deadline exceeded",
                ));
            }
        }

        quiesce_result?;

        if let Err(error) = server_result {
            return Err(classify_server_failure(error));
        }
        Ok(())
    }
    .await;

    #[cfg(feature = "sal")]
    {
        if tokio::time::timeout(Duration::from_secs(5), store_for_shutdown.close())
            .await
            .is_err()
        {
            tracing::warn!("store pool close timed out during daemon shutdown (#10830 SRE-P1-4)");
        }
    }
    let _ = storage_backend;

    final_result
}

/// v0.9.0 G5b (#1822 follow-up) — graceful-shutdown audit flush: emit a
/// final dual-chain audit-head witness anchor for the CURRENT chain head
/// (bypassing the `WATERMARK_INTERVAL` throttle), then run the final WAL
/// checkpoint so the witness row itself is folded in.
///
/// Called by [`serve`] AFTER the HTTP server has fully quiesced and the
/// deferred-audit queue has drained, so the witnessed head includes every
/// append of the daemon's life. Inherits the emitter's own gating: with no
/// enrolled witness key the emission is a no-op (byte-identical legacy
/// shutdown). The caller must treat any witness/checkpoint failure as an
/// uncertified shutdown. A failure can leave a witness checkpoint or
/// off-table anchor partially committed; neither is a clean-shutdown claim,
/// and both remain available for operator triage and idempotent recovery.
///
/// # Errors
/// Returns an error when final witness emission or the WAL checkpoint fails.
pub async fn shutdown_witness_flush_and_checkpoint(db_state: &Db) -> Result<()> {
    // SRE-P0-1 (#10830) — evict any cached HTTP WAL ReadPool connections on a
    // blocking thread BEFORE locking the writer (preserves `read_pool::init_lock
    // -> map` then `db` lock order and avoids blocking a Tokio worker thread on
    // mutex acquisition or SQLite fd teardown) so pooled readers release their
    // connections before final WAL TRUNCATE checkpoint certification.
    let db_for_evict = Arc::clone(db_state);
    if let Err(err) = tokio::task::spawn_blocking(move || {
        crate::handlers::read_pool::evict_pool_for(&db_for_evict);
    })
    .await
    {
        tracing::warn!(%err, "read_pool eviction blocking task failed during shutdown");
    }
    let lock = db_state.lock().await;
    crate::signed_events::try_force_emit_audit_head_witness(&lock.0)?;
    tracing::info!("final witness flushed (a no-op when no witness key is enrolled)");
    db::checkpoint(&lock.0)?;
    tracing::info!("final WAL checkpoint complete");
    Ok(())
}

#[cfg(test)]
mod shutdown_evict_10830_tests {
    use super::*;
    use std::sync::Arc;
    use tokio::sync::Mutex as TokioMutex;

    /// SRE-P0-1 (#10830): `shutdown_witness_flush_and_checkpoint` must evict
    /// the cached HTTP WAL ReadPool for `db_state` BEFORE running the final
    /// WAL TRUNCATE checkpoint certification.
    #[tokio::test]
    async fn shutdown_witness_flush_and_checkpoint_evicts_read_pool_10830() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let conn = crate::db::open(tmp.path()).expect("open db");
        let db: Db = Arc::new(TokioMutex::new((
            conn,
            tmp.path().to_path_buf(),
            crate::config::ResolvedTtl::default(),
            true,
        )));

        // Warm the HTTP ReadPool for `db`.
        let n = crate::handlers::read_pool::db_read_op(db.clone(), |c| {
            c.query_row("SELECT COUNT(*) FROM memories", [], |r| r.get::<_, i64>(0))
                .expect("count")
        })
        .await
        .expect("warm read_pool");
        assert_eq!(n, 0);

        shutdown_witness_flush_and_checkpoint(&db)
            .await
            .expect("shutdown witness flush + WAL checkpoint must succeed");

        // Pool must already be evicted by shutdown_witness_flush_and_checkpoint.
        assert!(
            !crate::handlers::read_pool::evict_pool_for(&db),
            "ReadPool must have been evicted during shutdown certification"
        );
    }
}
