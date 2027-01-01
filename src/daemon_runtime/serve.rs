// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP/TLS daemon lifecycle phases, graceful shutdown drain, migration
//! command, and in-process test harness for [`crate::daemon_runtime`].
//!
//! Acyclic layer-1 submodule: imports only sibling leaf modules (`bootstrap`,
//! `constants`, `tls_posture`) and `crate::*`.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[cfg(any(feature = "sal", test, feature = "test-support"))]
use anyhow::Context;
use anyhow::Result;
#[cfg(any(test, feature = "test-support"))]
use tokio::sync::Notify;
use tokio::task::JoinHandle;

#[cfg(feature = "sal")]
use super::cli_subargs::MigrateArgs;
#[cfg(feature = "bench-cli")]
use crate::bench_relevance;
use crate::config::AppConfig;
#[cfg(any(test, feature = "test-support"))]
use crate::handlers::{ApiKeyState, AppState};
#[cfg(feature = "sal")]
use crate::migrate;
use crate::tls;
use crate::url_display::db_path_display;

use super::bootstrap::ServeBootstrap;
use super::constants::{SERVER_AUX_TASK_REGISTRY_POISONED, fatal_shutdown};
use super::tls_posture::{
    TlsMaterial, cert_peer_binding_boot_refusal, cert_peer_binding_boot_warnings,
};

/// `#10830` (`SRE-P2-5`) — live TLS listener metadata required to rebuild and
/// atomically swap a `RustlsConfig` on `SIGHUP` WITHOUT stripping mTLS client
/// verification (`FingerprintAllowlistVerifier`) or TLS protocol pinning.
#[derive(Clone)]
pub struct TlsReloadTarget {
    pub tls_config: axum_server::tls_rustls::RustlsConfig,
    pub cert_path: std::path::PathBuf,
    pub key_path: std::path::PathBuf,
    pub mtls_allowlist: Option<std::path::PathBuf>,
}

/// `#10830` (`SRE-P2-5`) — shared late-bound TLS reload slot populated once
/// [`prepare_tls_listener`] builds the live `RustlsConfig`, read by the Unix
/// `SIGHUP` handler to hot-reload operator TLS certificates without restart.
pub(super) type TlsReloadSlot = Arc<std::sync::OnceLock<TlsReloadTarget>>;

/// `#10830` (`SRE-P2-5`) — rebuild the server `rustls::ServerConfig` through
/// the exact boot-time TLS/mTLS loader (`tls::load_mtls_rustls_config` when an
/// allowlist is active, else `tls::load_rustls_config`) and swap it atomically
/// into `target.tls_config` via `reload_from_config`. Preserves mTLS
/// `FingerprintAllowlistVerifier` and TLS 1.2+/1.3 posture across reloads.
///
/// # Errors
///
/// Propagates cert/key/allowlist read, parse, or validation failures while
/// leaving the live `RustlsConfig` untouched.
pub async fn reload_tls_config_target(target: &TlsReloadTarget) -> Result<()> {
    let rebuilt = if let Some(ref allowlist_path) = target.mtls_allowlist {
        tls::load_mtls_rustls_config(&target.cert_path, &target.key_path, allowlist_path).await?
    } else {
        tls::load_rustls_config(&target.cert_path, &target.key_path).await?
    };
    target.tls_config.reload_from_config(rebuilt.get_inner());
    Ok(())
}

/// `#10830` (`SRE-P2-5`) — reload operator TLS certificates, `hooks.toml`, and
/// federation `TrustBundle` on `SIGHUP`. Every surface is validate-before-swap:
/// a parse or I/O error logs a WARN and preserves the live working state.
#[cfg(unix)]
pub(super) async fn reload_tls_hooks_and_trust_on_sighup(tls_slot: &TlsReloadSlot) {
    if let Some(target) = tls_slot.get() {
        match reload_tls_config_target(target).await {
            Ok(()) => {
                tracing::info!(
                    mtls = target.mtls_allowlist.is_some(),
                    "SIGHUP TLS reload: operator certificate + key hot-swapped (#10830 SRE-P2-5)"
                );
            }
            Err(e) => {
                tracing::warn!(
                    mtls = target.mtls_allowlist.is_some(),
                    error = %e,
                    "SIGHUP TLS reload FAILED — keeping current live certificate (#10830 SRE-P2-5)"
                );
            }
        }
    }
    match (
        crate::hooks::config::HookConfig::load_for_boot(),
        AppConfig::try_load(),
    ) {
        (Ok(hooks), Ok(cfg)) => {
            let mode = cfg.resolve_hooks_enforce_mode();
            let required = cfg.resolve_required_events();
            let hook_count = hooks.len();
            crate::mcp::reload_pre_event_enforce_gate(hooks, mode, required);
            tracing::info!(
                hooks = hook_count,
                mode = mode.as_str(),
                "SIGHUP hooks.toml reload: pre-event enforcement gate hot-swapped (#10830 SRE-P2-5)"
            );
        }
        (Err(e), _) => {
            tracing::warn!(
                error = %e,
                "SIGHUP hooks.toml reload FAILED — keeping current live hooks (#10830 SRE-P2-5)"
            );
        }
        (_, Err(e)) => {
            tracing::warn!(
                error = %e,
                "SIGHUP hooks.toml reload skipped (config.toml invalid) — keeping current live hooks (#10830 SRE-P2-5)"
            );
        }
    }
    match crate::federation::identity::trust_bundle::reload_trust_bundle_from_env() {
        Ok(issuers) => {
            tracing::info!(
                issuers,
                "SIGHUP TrustBundle reload: federation issuer bundle hot-swapped (#10830 DIST/SRE-P2-3)"
            );
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "SIGHUP TrustBundle reload FAILED — keeping current live bundle (#10830 DIST/SRE-P2-3)"
            );
        }
    }
}

/// Emit startup banner + hooks enforcement line, install HTTP pre-event
/// enforcement gate when enabled, initialize Agent Card base URL, and arm
/// Unix SIGHUP live reload (`[llm]`, operator TLS certs, `hooks.toml`, and
/// federation `TrustBundle`).
pub(super) fn init_banner_hooks_and_reload(
    db_path: &Path,
    app_config: &AppConfig,
    startup_hooks: Vec<crate::hooks::config::HookConfig>,
    tls_explicit: bool,
    addr: &str,
    bootstrap: &mut ServeBootstrap,
    tls_reload_slot: TlsReloadSlot,
) -> Result<()> {
    // Round-2 F8 + Round-3 F12 — startup banner. Surfaces the effective
    // permissions mode (and the v0.7.0 enforce-default migration warning
    // when the operator has no `[permissions]` block in config) plus the
    // F12 keypair-autogen result captured by `ensure_and_load_daemon_keypair`
    // earlier in this fn.
    let banner_inputs = crate::cli::serve_banner::BannerInputs {
        // B4 (S5-M3) — `.and_then` (not `.map`) so a partial
        // `[permissions]` block without `mode = ` collapses to `None`
        // and the banner's migration WARN fires, matching
        // `AppConfig::effective_permissions_mode` semantics.
        configured_permissions_mode: app_config.permissions.as_ref().and_then(|p| p.mode),
        auto_generated_keypair_path: bootstrap.daemon_keypair_outcome.as_ref().and_then(
            |o| match o {
                crate::identity::keypair::EnsureOutcome::Generated { pub_path } => {
                    Some(pub_path.display().to_string())
                }
                _ => None,
            },
        ),
        identity_disabled: matches!(
            bootstrap.daemon_keypair_outcome,
            Some(crate::identity::keypair::EnsureOutcome::SkippedDisabled)
        ),
    };
    for line in crate::cli::serve_banner::compose_banner(&banner_inputs) {
        if line.is_warn() {
            tracing::warn!("{}", line.message());
        } else {
            tracing::info!("{}", line.message());
        }
    }

    // #1734 PE-1 — surface the mandatory-hook enforcement posture at boot, in
    // the same unconditional one-line style as the `permissions: <mode>` line
    // above. The per-required-event pre-flight ("PreStore: REQUIRED but NO
    // enabled hook → WILL DENY") lives in `ai-memory doctor --hooks`.
    const M_SRV_HOOK: &str = "hooks enforcement:";
    let (m, n) = (
        app_config.resolve_hooks_enforce_mode().as_str(),
        app_config.resolve_required_events().len(),
    );
    tracing::info!("{M_SRV_HOOK} {m} ({n} required event(s))");

    // #1924 (CWE-288) — INSTALL the process pre-event enforcement gate on the
    // HTTP daemon, mirroring `run_mcp_server`'s MCP install. Pre-#1924 ONLY the
    // MCP stdio path installed + consulted the gate; the HTTP write handlers
    // (POST /api/v1/memories, delete/promote/link/consolidate/reflect) are a
    // SEPARATE implementation that never routed through `handle_store`, so
    // `[hooks].enforce_mode = enforce` + a `required_events` entry printed the
    // banner above and `doctor --hooks` said "WILL DENY" while every
    // HTTP-routed write silently committed with NO hook running — the exact
    // silent bypass #1885 closed for MCP, still open for HTTP. Installing here
    // makes `crate::handlers::create::http_pre_event_gate` (consulted at the top
    // of each HTTP write handler) actually DENY. Installed ONLY when enforce is
    // active AND a required event is declared → default (off) deployments never
    // install it (byte-identical to pre-#1924). Idempotent OnceLock: harmless if
    // an MCP server on the same process already installed it.
    {
        use crate::hooks::HookEnforceMode;
        let mode = app_config.resolve_hooks_enforce_mode();
        let required = app_config.resolve_required_events();
        if mode != HookEnforceMode::Off && !required.is_empty() {
            let all_hooks = startup_hooks;
            // `install_pre_event_enforce_gate_for_tests` is the ONLY public
            // installer for the process-global `PRE_EVENT_ENFORCE_GATE`
            // (`set_pre_event_enforce_gate` and the gate itself are private to
            // `src/mcp/mod.rs`). It builds the executor registry from `all_hooks`
            // and installs the gate exactly as `run_mcp_server` does — the
            // `_for_tests` suffix names how it was first introduced, not a
            // test-only guard (it carries no `#[cfg(test)]`). Reused here so the
            // HTTP daemon shares the identical install path without editing the
            // MCP module.
            crate::mcp::install_pre_event_enforce_gate_for_tests(all_hooks, mode, required);
            const M_SRV_02: &str =
                "#1924 — HTTP pre-event enforcement gate installed on the network write surface";
            tracing::info!("{M_SRV_02}");
        }
    }

    // #8444 r2: the Agent Card URL is configured or daemon-derived, never from headers.
    crate::a2a::init_card_base_url(tls_explicit, addr);
    // #10813 (v1.1.0, CV-A4 Option B): honor `[a2a].public_agent_card` (default true, false = 404).
    crate::handlers::a2a::set_public_agent_card_enabled(app_config.effective_public_agent_card());
    // #10813 (v1.1.0, CV-A2 / CV-A4) + `#10881`: wire daemon Ed25519 AND
    // optional FIPS 204 ML-DSA-87 keypairs for live public Agent Card JWS
    // signing and attestation verifying-key enrollment before the fail-closed
    // `asi-hard` / cross-org sovereign startup check.
    if let Some(kp) = bootstrap.app_state.active_keypair.as_ref() {
        let kid = kp.agent_id.clone();
        if let Some(sk) = kp.private.clone() {
            crate::handlers::a2a::set_agent_card_signing_key(kid.clone(), sk);
        }
        crate::handlers::a2a::enroll_attestation_verifying_key(kid.clone(), kid.clone(), kp.public);
        if let Ok(key_dir) = crate::identity::keypair::default_key_dir()
            && crate::identity::mldsa87::mldsa87_key_material_present(&kid, &key_dir)
        {
            match crate::identity::mldsa87::load(&kid, &key_dir) {
                Ok(pq_kp) => {
                    let pq_pk = pq_kp.public_bytes().to_vec();
                    let pq_kid = format!("{kid}#mldsa87");
                    crate::handlers::a2a::enroll_attestation_pq_verifying_key(
                        kid.clone(),
                        kid.clone(),
                        pq_pk.clone(),
                    );
                    crate::handlers::a2a::enroll_attestation_pq_verifying_key(
                        kid.clone(),
                        pq_kid.clone(),
                        pq_pk,
                    );
                    if pq_kp.can_sign() {
                        crate::handlers::a2a::set_agent_card_pq_signing_key(
                            pq_kid,
                            Arc::new(pq_kp),
                        );
                    }
                }
                Err(e) => {
                    anyhow::bail!(
                        "A2A daemon ML-DSA-87 keypair for '{kid}' failed to load (fail-closed): {e}"
                    );
                }
            }
        }
    }
    // #10813 (v1.1.0, CV-A2 Option B): fail closed under asi-hard / cross-org sovereign without keys.
    crate::handlers::a2a::validate_a2a_attestation_startup()
        .map_err(|e| anyhow::anyhow!("A2A attestation startup refused: {e}"))?;
    crate::write_events::ensure_store_notify_hooks_installed();
    tracing::info!("database: {}", db_path_display(db_path));

    // v1.0.0 #2166 — SIGHUP live `[llm]` reload. On unix, install a SIGHUP
    // handler that re-resolves + rebuilds the `[llm]` client and atomically
    // hot-swaps it (plus the `memory_capabilities` model surface) into the
    // shared AppState — a `[llm]` model/provider change WITHOUT a daemon
    // restart. NOTE: SIGHUP's default disposition TERMINATES the process;
    // installing this handler DELIBERATELY converts kill→reload (the
    // conventional daemon-reload pattern — a CHANGELOG-worthy behavior
    // change). Validate-before-swap: a broken/typo'd config KEEPS the
    // current working client (see `crate::reload::reload_http_llm`). The
    // rebuild re-runs the #1963 inference-egress gate, so a reload can
    // legitimately DISABLE the client. The `Arc` handles are cloned BEFORE
    // `bootstrap.app_state` is moved into the router below.
    #[cfg(not(unix))]
    let _ = tls_reload_slot;

    #[cfg(unix)]
    {
        let reload_llm = Arc::clone(&bootstrap.app_state.llm);
        let reload_models = Arc::clone(&bootstrap.app_state.resolved_models);
        let reload_tier = app_config.effective_tier(None);
        let reload_db = db_path.to_path_buf();
        let reload_shutdown = bootstrap.app_state.runtime.shutdown_token.clone();
        bootstrap.task_handles.push(tokio::spawn(async move {
            let mut hup =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
                    Ok(sig) => sig,
                    Err(e) => {
                        tracing::warn!("SIGHUP reload listener unavailable: {e} (#2166)");
                        return;
                    }
                };
            const M_SRV_03: &str = "SIGHUP hot-reload armed — send SIGHUP to reload [llm], operator TLS certs, hooks.toml, and TrustBundle (#2166 / #10830)";
            tracing::info!("{M_SRV_03}");
            struct DaemonLlmClientBuilder;
            impl crate::reload::LlmClientBuilder for DaemonLlmClientBuilder {
                fn build<'a>(
                    &'a self,
                    feature_tier: crate::config::FeatureTier,
                    cfg: &'a crate::config::AppConfig,
                    db_path: &'a std::path::Path,
                ) -> std::pin::Pin<
                    Box<
                        dyn std::future::Future<Output = Option<crate::llm::OllamaClient>>
                            + Send
                            + 'a,
                    >,
                > {
                    Box::pin(crate::daemon_runtime::build_llm_client(
                        feature_tier,
                        cfg,
                        db_path,
                    ))
                }

                fn build_with_outcome<'a>(
                    &'a self,
                    feature_tier: crate::config::FeatureTier,
                    cfg: &'a crate::config::AppConfig,
                    db_path: &'a std::path::Path,
                ) -> std::pin::Pin<
                    Box<
                        dyn std::future::Future<Output = crate::reload::LlmBuildOutcome>
                            + Send
                            + 'a,
                    >,
                > {
                    Box::pin(crate::daemon_runtime::builders::build_llm_client_outcome(
                        feature_tier,
                        cfg,
                        db_path,
                    ))
                }
            }
            loop {
                tokio::select! {
                    () = reload_shutdown.cancelled() => break,
                    sig = hup.recv() => {
                        if sig.is_none() {
                            break;
                        }
                        crate::reload::reload_http_llm(
                            &reload_llm,
                            &reload_models,
                            reload_tier,
                            &reload_db,
                            &DaemonLlmClientBuilder,
                        )
                        .await;
                        reload_tls_hooks_and_trust_on_sighup(&tls_reload_slot).await;
                    }
                }
            }
        }));
    }
    Ok(())
}

/// Prepared TLS / mTLS listener configuration with an ALREADY-BOUND TCP socket
/// ready for `axum_server::from_tcp` (`#3042`).
pub(super) struct PreparedTlsListener {
    pub(super) tls_config: axum_server::tls_rustls::RustlsConfig,
    pub(super) cert_peer_bindings: Option<std::collections::HashMap<tls::CertPin, String>>,
    pub(super) agent_table: Option<Arc<crate::mtls_agent_binding::AgentBindingTable>>,
    pub(super) listener: std::net::TcpListener,
}

/// Load TLS/mTLS rustls config, verify cert-peer bindings, bind the TCP
/// listener FIRST (`#3042`), spawn managed-certificate renewal if active, and
/// only THEN log `"ai-memory listening on https://{bound_addr}"`.
pub(super) async fn prepare_tls_listener(
    material: &TlsMaterial,
    host: &str,
    addr: &str,
    mtls_allowlist: Option<&Path>,
    server_aux_tasks_for_run: &Arc<std::sync::Mutex<Vec<JoinHandle<()>>>>,
) -> Result<PreparedTlsListener> {
    let cert = &material.cert_path;
    let key = &material.key_path;
    tls::install_default_tls_crypto_provider();
    let tls_config = if let Some(allowlist_path) = mtls_allowlist {
        const M_SRV_MTLS: &str = "mTLS enabled — client certs required. Allowlist:";
        let p = allowlist_path.display();
        tracing::info!("{M_SRV_MTLS} {p}");
        tls::load_mtls_rustls_config(cert, key, allowlist_path).await?
    } else {
        const M_SRV_05: &str = "TLS enabled but mTLS NOT configured — no client certificate is requested, so the TLS transport admits any client; the sync endpoints (/api/v1/sync/push, /api/v1/sync/since) still refuse a peer that is not enrolled (AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS=1 lifts that). Set --mtls-allowlist for production peer-mesh deployments (red-team #231).";
        tracing::warn!("{M_SRV_05}");
        tls::load_rustls_config(cert, key).await?
    };
    let agent_table = crate::mtls_agent_binding::boot_from_env(mtls_allowlist).await?;
    let socket_addr: std::net::SocketAddr = addr.parse()?;

    let cert_peer_bindings = if mtls_allowlist.is_some() {
        tls::cert_peer_binding_map_from_env()?
    } else {
        None
    };
    let binding_map_present = cert_peer_bindings.as_ref().is_some_and(|m| !m.is_empty());
    if let Some(refusal) = cert_peer_binding_boot_refusal(
        tls::cert_peer_binding_mode(),
        mtls_allowlist.is_some(),
        binding_map_present,
    ) {
        anyhow::bail!("{refusal}");
    }
    for warning in cert_peer_binding_boot_warnings(
        tls::cert_peer_binding_mode(),
        mtls_allowlist.is_some(),
        binding_map_present,
        crate::federation::signing::require_sig(),
    ) {
        tracing::warn!(target: "federation::attestation", "{warning}");
    }
    if let Some(bindings) = &cert_peer_bindings {
        const M_SRV_BND: &str = "mTLS cert↔x-peer-id binding active (#2045 L6); posture:";
        let (n, m) = (bindings.len(), tls::cert_peer_binding_mode());
        tracing::info!(bound_fingerprints = n, "{M_SRV_BND} {m:?}");
    }

    // `#3042` — Bind the TCP socket BEFORE spawning background renewal tasks or
    // logging `"ai-memory listening on https://..."` so an EADDRINUSE / bind
    // failure never emits a false listening INFO line.
    let listener = std::net::TcpListener::bind(socket_addr)?;
    listener.set_nonblocking(true)?;
    let bound_addr = listener.local_addr()?;

    if material.managed {
        let reload = tls_config.clone();
        let host = host.to_string();
        let renewal_task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(
                    crate::tls_bootstrap::RENEWAL_CHECK_INTERVAL_SECS,
                ))
                .await;
                let key_dir = match crate::identity::keypair::default_key_dir() {
                    Ok(d) => d,
                    Err(e) => {
                        tracing::error!(target: crate::transit_encryption::TRACING_TARGET, error = %e, "#3709: certificate renewal check FAILED (key directory); the listener keeps its current certificate — fix before it expires: {}", crate::transit_encryption::REMEDY_TLS_RENEW);
                        continue;
                    }
                };
                let _tick = crate::tls_bootstrap::renewal_tick(&reload, &key_dir, &host).await;
            }
        });
        server_aux_tasks_for_run
            .lock()
            .expect(SERVER_AUX_TASK_REGISTRY_POISONED)
            .push(renewal_task);
    }

    tracing::info!("ai-memory listening on https://{bound_addr}");
    Ok(PreparedTlsListener {
        tls_config,
        cert_peer_bindings,
        agent_table,
        listener,
    })
}

/// `#10813` — bind and spawn the optional Tier 2 A2A gRPC mTLS server
/// (`A2aGrpcServer` + `serve_grpc_mtls`) using the active PQ-capable
/// `TlsProfile` (`cnsa2` / `interop` / `classical`) when `[a2a].grpc_bind` or
/// `AI_MEMORY_A2A_GRPC_BIND` is configured.
///
/// Returns `Ok(Some((bound_addr, handle)))` when enabled or `Ok(None)` when
/// `grpc_bind` is unset.
///
/// # Errors
///
/// Fails closed if `grpc_bind` is invalid, TLS cert/key/CA material cannot be
/// loaded, `build_mtls_server_config` rejects the active `TlsProfile`, or the
/// TCP listener fails to bind.
#[cfg(feature = "a2a-grpc")]
pub async fn spawn_a2a_grpc_listener(
    app_state: crate::handlers::AppState,
    tls_cert_path: &Path,
    tls_key_path: &Path,
    grpc_bind: Option<&str>,
    grpc_client_ca: Option<&Path>,
    shutdown: crate::runtime_context::CancellationToken,
) -> Result<Option<(std::net::SocketAddr, JoinHandle<()>)>> {
    use anyhow::Context as _;
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let Some(bind_raw) = grpc_bind.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let bind_addr: std::net::SocketAddr = bind_raw
        .parse()
        .with_context(|| format!("invalid [a2a].grpc_bind socket address '{bind_raw}'"))?;
    let server_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(tls_cert_path)
        .with_context(|| format!("open A2A gRPC server cert {}", tls_cert_path.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("parse A2A gRPC server cert {}", tls_cert_path.display()))?;
    if server_certs.is_empty() {
        anyhow::bail!(
            "A2A gRPC server cert {} contains zero PEM certificates",
            tls_cert_path.display()
        );
    }
    let server_key = PrivateKeyDer::from_pem_file(tls_key_path)
        .with_context(|| format!("read A2A gRPC server key {}", tls_key_path.display()))?;

    let ca_path = grpc_client_ca.unwrap_or(tls_cert_path);
    let mut client_ca_roots = rustls::RootCertStore::empty();
    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
        .with_context(|| format!("open A2A gRPC client CA {}", ca_path.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("parse A2A gRPC client CA {}", ca_path.display()))?;
    for cert in ca_certs {
        client_ca_roots
            .add(cert)
            .context("add A2A gRPC client CA certificate to root store")?;
    }
    if client_ca_roots.is_empty() {
        anyhow::bail!(
            "A2A gRPC client CA {} contains zero valid certificates",
            ca_path.display()
        );
    }

    let mtls_cfg = crate::handlers::a2a::grpc::build_mtls_server_config(
        server_certs,
        server_key,
        Arc::new(client_ca_roots),
    )
    .context("build A2A gRPC mTLS server config")?;
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("bind A2A gRPC mTLS listener on {bind_addr}"))?;
    let local_addr = listener.local_addr()?;
    let advertised = format!("https://{local_addr}");
    let service = crate::handlers::a2a::grpc::A2aGrpcServer::new(app_state, true, advertised);
    tracing::info!(
        target: "a2a_grpc",
        addr = %local_addr,
        "A2A gRPC mTLS listener bound (PQ TLS profile active, #10813)"
    );
    let handle = tokio::spawn(async move {
        if let Err(e) = crate::handlers::a2a::grpc::serve_grpc_mtls(
            listener,
            Arc::new(mtls_cfg),
            service,
            async move { shutdown.cancelled().await },
        )
        .await
        {
            tracing::warn!(target: "a2a_grpc", error = %e, "A2A gRPC mTLS server exited with error");
        }
    });
    Ok(Some((local_addr, handle)))
}

/// Cancel background fanouts/embeds, cooperatively drain periodic tasks before
/// aborting stragglers, drain `TaskTracker`-tracked background tasks
/// (post-quorum fanouts, `deliver_batch` drivers, deferred embeddings), join
/// `atomise_worker`, wait for tracked blocking tasks, drain subscription
/// dispatches, and ALWAYS flush the deferred-audit supervisor before returning
/// so caller WAL/witness certification never gets skipped on a partial drain
/// timeout (`#10830` `PERF-P0-4`).
pub(super) async fn quiesce_and_drain_before_certification(
    task_handles: Vec<JoinHandle<()>>,
    blocking_tasks: Arc<std::sync::atomic::AtomicUsize>,
    runtime: Arc<crate::runtime_context::RuntimeContext>,
    atomise_worker_handle: Option<std::thread::JoinHandle<()>>,
    deferred_audit_shutdown: crate::governance::deferred_audit::DeferredAuditShutdown,
    drain_metrics: crate::governance::deferred_audit::DeferredAuditMetrics,
) -> Result<()> {
    let mut first_err: Option<anyhow::Error> = None;
    let mut record_err = |err: anyhow::Error| {
        if first_err.is_none() {
            first_err = Some(err);
        }
    };

    // Signal cooperative cancellation so post-quorum fanout drainers land
    // unfinished pushes into the push DLQ, DLQ replay batches flush pending
    // acks, and deferred embedders exit cleanly.
    runtime.shutdown_token.cancel();

    // Give cooperative tasks a brief grace window to observe `shutdown_token`
    // and flush in-progress batches before issuing `abort()` (#10830).
    let coop_grace_deadline = tokio::time::Instant::now() + Duration::from_millis(200);
    while tokio::time::Instant::now() < coop_grace_deadline
        && task_handles.iter().any(|h| !h.is_finished())
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for task in &task_handles {
        if !task.is_finished() {
            task.abort();
        }
    }
    let task_join_deadline = tokio::time::Instant::now()
        + crate::governance::deferred_audit::DEFAULT_SHUTDOWN_DRAIN_TIMEOUT;
    for task in task_handles {
        match tokio::time::timeout_at(task_join_deadline, task).await {
            Err(_) => {
                record_err(fatal_shutdown(
                    "background writer shutdown deadline exceeded",
                ));
            }
            Ok(Err(error)) if !error.is_cancelled() => {
                tracing::error!(%error, "background writer task failed before shutdown");
                record_err(fatal_shutdown("background writer task failed"));
            }
            Ok(Ok(())) | Ok(Err(_)) => {}
        }
    }

    let bg_remaining = task_join_deadline.saturating_duration_since(tokio::time::Instant::now());
    if !runtime.background_tasks.close_and_wait(bg_remaining).await {
        tracing::warn!(
            "tracked background fanout/embed shutdown deadline exceeded; continuing to audit flush and WAL checkpoint"
        );
        record_err(fatal_shutdown(
            "tracked background fanout/embed shutdown deadline exceeded",
        ));
    }

    if let Some(atomise_handle) = atomise_worker_handle {
        let mut join_task = tokio::task::spawn_blocking(move || atomise_handle.join());
        match tokio::time::timeout_at(task_join_deadline, &mut join_task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(_panic))) => {
                tracing::error!("atomise_worker thread panicked before shutdown");
                record_err(fatal_shutdown("atomise_worker panicked during shutdown"));
            }
            Ok(Err(error)) => {
                tracing::error!(%error, "atomise_worker join task failed");
                record_err(fatal_shutdown("atomise_worker join task failed"));
            }
            Err(_) => {
                tracing::warn!(
                    "atomise_worker shutdown deadline exceeded; continuing to audit flush and WAL checkpoint"
                );
                record_err(fatal_shutdown("atomise_worker shutdown deadline exceeded"));
            }
        }
    }

    while blocking_tasks.load(Ordering::SeqCst) != 0 {
        if tokio::time::Instant::now() >= task_join_deadline {
            record_err(fatal_shutdown("blocking writer shutdown deadline exceeded"));
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let drain = crate::subscriptions::drain_dispatches_with_report(
        crate::subscriptions::shutdown_drain_timeout(),
    )
    .await;
    drain.log_miss("daemon");
    if !drain.drained {
        record_err(fatal_shutdown(
            "subscription dispatch shutdown deadline exceeded",
        ));
    }
    match deferred_audit_shutdown
        .close_and_flush(crate::governance::deferred_audit::DEFAULT_SHUTDOWN_DRAIN_TIMEOUT)
        .await
    {
        Ok(true) => {
            const M_SRV_DA_A: &str = "deferred-audit queue drained (";
            const M_SRV_DA_B: &str = "refusals accounted) — checkpointing WAL";
            let n = drain_metrics.submitted_count();
            tracing::info!("{M_SRV_DA_A}{n} {M_SRV_DA_B}");
        }
        Ok(false) => {
            record_err(fatal_shutdown(
                "deferred-audit shutdown deadline exceeded; durable spool retained for boot recovery",
            ));
        }
        Err(error) => {
            tracing::error!(%error, "deferred-audit supervisor failed during shutdown");
            record_err(fatal_shutdown(
                "deferred-audit supervisor failed; durable spool retained for boot recovery",
            ));
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// L10 (Wave-2) relevance-at-scale sub-mode of `bench`.
#[cfg(feature = "bench-cli")]
pub(super) fn cmd_bench_relevance(k: usize, scale: Option<usize>, json: bool) -> Result<()> {
    let k = k.max(1);
    let scales: Vec<usize> = match scale {
        Some(s) => vec![s.clamp(1, crate::bench::MAX_SCALE)],
        None => bench_relevance::DEFAULT_RELEVANCE_SCALES.to_vec(),
    };
    let results = bench_relevance::run(&scales, k)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "mode": "relevance-at-scale",
                "k": k,
                "results": results,
            }))?
        );
    } else {
        print!("{}", bench_relevance::render_table(&results));
    }
    Ok(())
}

#[cfg(feature = "sal")]
pub(super) async fn cmd_migrate(args: &MigrateArgs) -> Result<()> {
    // v1.0.0 #3435 — the SOURCE is opened through the read-only,
    // never-creating funnel: a mistyped `--from` is a typed refusal, not a
    // freshly-created empty store reported as a `memories_read: 0` success.
    // #4600 — each endpoint comes from its plain flag or its `*-url-file`
    // twin (5-agent vote (4d3ea1c5)); neither store-url env channel is read.
    let from_url = migrate::resolve_endpoint(
        "--from",
        "--from-url-file",
        args.from.as_deref(),
        args.from_url_file.as_deref(),
    )?;
    let to_url = migrate::resolve_endpoint(
        "--to",
        "--to-url-file",
        args.to.as_deref(),
        args.to_url_file.as_deref(),
    )?;
    let src = migrate::open_source_store(&from_url)
        .await
        .context("open source store")?;
    let report = if args.dry_run {
        // v1.0.0 #3435 — a dry run has NO destination in scope at all.
        // `open_store` would `Connection::open` (CREATE) a missing `--to`
        // path and replay the schema ladder over it; sizing a migration must
        // leave the filesystem exactly as it found it.
        migrate::plan(src.as_ref(), args.batch, args.namespace.clone()).await
    } else {
        let dst = migrate::open_store(&to_url)
            .await
            .context("open destination store")?;
        migrate::migrate(
            src.as_ref(),
            dst.as_ref(),
            args.batch,
            args.namespace.clone(),
            false,
        )
        .await
    };
    // #1579 A3 (SECURITY) — the migrate report echoes both store URLs;
    // mask the userinfo password so credentials never land in stdout /
    // captured CI logs.
    let from_display = crate::url_display::store_url_display(&from_url);
    let to_display = crate::url_display::store_url_display(&to_url);
    if args.json {
        let value = migrate::render_report_json(&report, &from_display, &to_display);
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        print!(
            "{}",
            migrate::render_report_text(&report, &from_display, &to_display)
        );
    }
    if !report.errors.is_empty() {
        anyhow::bail!("migration completed with {} error(s)", report.errors.len());
    }
    Ok(())
}

/// Run the HTTP daemon (plain HTTP, no TLS) with a programmable shutdown.
///
/// #3705 — TEST HARNESS ONLY. The product never binds a plaintext listener
/// ("only encrypted data in transit"); this and its two variants exist for
/// in-process tests of the router and are compiled out of the production
/// library (`cfg(any(test, feature = "test-support"))`).
///
/// Mirrors the `else` branch of `serve()` in pre-W6 `main.rs` (the non-TLS
/// path). Builds the production `Router` via `build_router`, binds a
/// `TcpListener` to `addr`, and runs `axum::serve` with a graceful-shutdown
/// future that resolves when `shutdown.notify_one()` is called.
///
/// Tests pass a known port (pick one via `free_port()` and pass
/// `127.0.0.1:<port>`). The function returns when shutdown completes;
/// callers can `tokio::spawn` it and `notify` to stop.
#[cfg(any(test, feature = "test-support"))]
pub async fn serve_http_with_shutdown(
    addr: &str,
    api_key_state: ApiKeyState,
    app_state: AppState,
    shutdown: Arc<Notify>,
) -> Result<()> {
    serve_http_with_shutdown_future(addr, api_key_state, app_state, async move {
        shutdown.notified().await;
    })
    .await
}

/// Variant of [`serve_http_with_shutdown`] that takes an arbitrary shutdown
/// future. This is an in-process harness surface; production [`serve`] uses
/// `axum_server::Handle` for a bounded grace period and performs writer drains
/// plus final certification only after the listener has quiesced.
#[cfg(any(test, feature = "test-support"))]
pub async fn serve_http_with_shutdown_future<F>(
    addr: &str,
    api_key_state: ApiKeyState,
    app_state: AppState,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    serve_http_with_shutdown_future_and_timeout(
        addr,
        api_key_state,
        app_state,
        Duration::from_secs(crate::config::DEFAULT_REQUEST_TIMEOUT_SECS),
        shutdown,
    )
    .await
}

/// v0.7.0 H7 (round-2) — variant of [`serve_http_with_shutdown_future`]
/// that accepts an explicit per-request timeout. Used by tests to
/// drive the slow-POST edge directly.
#[cfg(any(test, feature = "test-support"))]
pub async fn serve_http_with_shutdown_future_and_timeout<F>(
    addr: &str,
    api_key_state: ApiKeyState,
    app_state: AppState,
    request_timeout: Duration,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let app = crate::build_router_with_timeout(api_key_state, app_state, request_timeout);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {addr}"))?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .context("axum::serve")?;
    Ok(())
}
