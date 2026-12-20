// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Sync and curator daemon entrypoints extracted from `src/daemon_runtime.rs`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::sync::Notify;

use super::store_factory::ensure_and_load_daemon_keypair;
use super::sync_daemon;

/// Run a single sync cycle against one peer — pull then push.
pub async fn sync_cycle_once(
    client: &reqwest::Client,
    db_path: &Path,
    local_agent_id: &str,
    peer_url: &str,
    api_key: Option<&str>,
    batch_size: usize,
    outbound_scope: &crate::federation::outbound_scope::PeerOutboundScope,
) -> Result<()> {
    sync_cycle_once_reporting(
        client,
        db_path,
        local_agent_id,
        peer_url,
        api_key,
        batch_size,
        outbound_scope,
    )
    .await
    .map(|_| ())
}

/// #8743 — [`sync_cycle_once`], returning the pull window's
/// [`crate::federation::PullOutcome`] so a caller can see deferred/refused rows.
pub async fn sync_cycle_once_reporting(
    client: &reqwest::Client,
    db_path: &Path,
    local_agent_id: &str,
    peer_url: &str,
    api_key: Option<&str>,
    batch_size: usize,
    outbound_scope: &crate::federation::outbound_scope::PeerOutboundScope,
) -> Result<crate::federation::PullOutcome> {
    let prepared = sync_daemon::prepare_sync_pull(db_path, local_agent_id, peer_url, batch_size)?;
    let mut req = client
        .get(&prepared.pull_url)
        .header(crate::HEADER_AGENT_ID, local_agent_id)
        .header(
            crate::federation::peer_attestation::PEER_ID_HEADER,
            local_agent_id,
        );
    if let Some(key) = api_key {
        req = req.header(crate::HEADER_API_KEY, key);
    }
    let pull_signing_key = crate::governance::audit::load_daemon_signing_key(local_agent_id)
        .ok()
        .flatten();
    if let Some((sig, nonce)) =
        crate::federation::signing::sign_get_url(pull_signing_key.as_ref(), &prepared.pull_url)
    {
        req = req
            .header(crate::federation::signing::SIGNATURE_HEADER, sig)
            .header(crate::federation::signing::NONCE_HEADER, nonce);
    }
    sync_daemon::execute_sync_pull_and_push(
        client,
        req,
        prepared,
        db_path,
        local_agent_id,
        api_key,
        batch_size,
        outbound_scope,
    )
    .await
}

/// Run the sync-daemon main loop with a programmable shutdown.
pub async fn run_sync_daemon_with_shutdown(
    db_path: PathBuf,
    local_agent_id: String,
    peers: Vec<String>,
    api_key: Option<String>,
    interval_secs: u64,
    batch_size: usize,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    run_sync_daemon_with_shutdown_using_client(
        client,
        db_path,
        local_agent_id,
        peers,
        api_key,
        interval_secs,
        batch_size,
        shutdown,
    )
    .await
}

/// Variant of [`run_sync_daemon_with_shutdown`] that takes a caller-built `reqwest::Client`.
pub async fn run_sync_daemon_with_shutdown_using_client(
    client: reqwest::Client,
    db_path: PathBuf,
    local_agent_id: String,
    peers: Vec<String>,
    api_key: Option<String>,
    interval_secs: u64,
    batch_size: usize,
    shutdown: Arc<Notify>,
) -> Result<()> {
    crate::federation::peer_posture::enforce_at_boot(!peers.is_empty(), None)?;
    sync_daemon::run_sync_daemon_loop(
        client,
        db_path,
        local_agent_id,
        peers,
        api_key,
        interval_secs,
        batch_size,
        shutdown,
        |client, db_path, local_agent_id, peer_url, api_key, batch_size, scope| async move {
            sync_cycle_once(
                &client,
                &db_path,
                &local_agent_id,
                &peer_url,
                api_key.as_deref(),
                batch_size,
                &scope,
            )
            .await
        },
    )
    .await
}

/// Run the curator daemon with a programmable shutdown.
pub async fn run_curator_daemon_with_shutdown(
    db_path: PathBuf,
    cfg: crate::curator::CuratorConfig,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let (kp_opt, _outcome) = ensure_and_load_daemon_keypair()?;
    let active_keypair = kp_opt.map(Arc::new);
    sync_daemon::run_curator_daemon_blocking(
        db_path,
        None,
        cfg,
        active_keypair,
        crate::config::AppConfig::default().effective_archive_on_gc(),
        shutdown,
    )
    .await
}

/// Curator-daemon loop body, primitive-arg flavour for the binary.
#[allow(clippy::too_many_arguments)]
pub async fn run_curator_daemon_with_primitives(
    db_path: PathBuf,
    interval_secs: u64,
    max_ops_per_cycle: usize,
    dry_run: bool,
    include_namespaces: Vec<String>,
    exclude_namespaces: Vec<String>,
    compaction_enabled: bool,
    archive_on_gc: bool,
    llm: Option<Arc<crate::llm::OllamaClient>>,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let cfg = crate::curator::CuratorConfig {
        interval_secs,
        max_ops_per_cycle,
        dry_run,
        include_namespaces,
        exclude_namespaces,
        compaction: crate::curator::CompactionConfig {
            enabled: compaction_enabled,
            ..Default::default()
        },
    };
    let (kp_opt, _outcome) = ensure_and_load_daemon_keypair()?;
    let active_keypair = kp_opt.map(Arc::new);
    sync_daemon::run_curator_daemon_blocking(
        db_path,
        llm,
        cfg,
        active_keypair,
        archive_on_gc,
        shutdown,
    )
    .await
}
