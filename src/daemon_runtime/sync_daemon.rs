// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Sync-daemon pull/push cycle and curator-daemon runner helpers for
//! [`crate::daemon_runtime`]. Acyclic leaf module (imports only `crate::*`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::sync::Notify;

use crate::db;

/// Resolve the enrolled logical peer ID for a `sync-daemon` peer URL (`#10830`
/// `SEC-P0-1`/`SEC-P0-3`): prefers an explicit `peer_ids` binding from
/// `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE` (preferring an entry enrolled in
/// `AI_MEMORY_FED_PEER_ATTESTATION`), falling back to `stable_peer_id(peer_url)`
/// rather than the raw URL `peer_key`.
fn resolve_sync_daemon_peer_id(
    peer_url: &str,
    attest_cfg: &crate::federation::peer_attestation::PeerAttestationConfig,
) -> String {
    let stable = crate::federation::peer_id::stable_peer_id(peer_url);
    if let Ok(raw) = std::env::var(crate::federation::outbound_scope::OUTBOUND_SCOPE_ENV)
        && let Ok(entries) = crate::federation::outbound_scope::policy::parse_entries(&raw)
        && let Some(entry) = entries.get(&stable)
    {
        if let Some(enrolled) = entry
            .peer_ids
            .iter()
            .find(|id| attest_cfg.peers.contains_key(id.as_str()))
        {
            return enrolled.clone();
        }
        if let Some(first) = entry.peer_ids.first() {
            return first.clone();
        }
    }
    stable
}

/// Pre-pull cursor + URL metadata derived from local SQLite `sync_state`.
pub(super) struct PreparedSyncPull {
    pub(super) peer_url: String,
    pub(super) peer_key: String,
    pub(super) since: Option<String>,
    pub(super) seq_cursor: crate::storage::sync_seq::PullSeqCursor,
    pub(super) pull_url: String,
}

/// Validate `peer_url`, rekey legacy raw-URL `sync_state` rows, load the
/// timestamp & sequence cursors, and format the outbound `/api/v1/sync/since` URL.
pub(super) fn prepare_sync_pull(
    db_path: &Path,
    local_agent_id: &str,
    peer_url: &str,
    batch_size: usize,
) -> Result<PreparedSyncPull> {
    let peer_url = peer_url.trim_end_matches('/').to_string();
    let peer_key = crate::url_display::url_origin_and_path(&peer_url);
    if let Some(why) = crate::url_display::durable_key_refusal(&peer_url) {
        anyhow::bail!("peer {peer_key} refused: no unique sync key; {why}");
    }
    let (since, seq_cursor) = {
        let conn = db::open(db_path)?;
        if db::sync_state_rekey::rekey_peer(&conn, local_agent_id, &peer_url, &peer_key)? {
            tracing::info!(
                "sync-daemon: moved the sync_state cursor for peer {peer_key} off its raw \
                 URL key (#3675)"
            );
        }
        let since = db::sync_state_load(&conn, local_agent_id)?
            .entries
            .get(&peer_key)
            .cloned();
        (
            since,
            crate::federation::pull_seq::load_cursor(&conn, local_agent_id, &peer_key),
        )
    };
    let mut pull_url = format!(
        "{peer_url}/api/v1/sync/since?limit={batch_size}&peer={}&{}={}",
        urlencoding_minimal(local_agent_id),
        crate::federation::pull_seq::AFTER_SEQ,
        seq_cursor.after_seq()
    );
    if let Some(ref s) = since {
        pull_url.push_str("&since=");
        pull_url.push_str(&urlencoding_minimal(s));
    }
    Ok(PreparedSyncPull {
        peer_url,
        peer_key,
        since,
        seq_cursor,
        pull_url,
    })
}

/// Attach outbound CA credential headers, execute the signed pull request,
/// apply & persist cursors, and run the scoped outbound push window.
#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_sync_pull_and_push(
    client: &reqwest::Client,
    mut req: reqwest::RequestBuilder,
    prepared: PreparedSyncPull,
    db_path: &Path,
    local_agent_id: &str,
    api_key: Option<&str>,
    batch_size: usize,
    outbound_scope: &crate::federation::outbound_scope::PeerOutboundScope,
) -> Result<crate::federation::PullOutcome> {
    let PreparedSyncPull {
        peer_url,
        peer_key,
        since,
        seq_cursor,
        ..
    } = prepared;
    let peer_key = peer_key.as_str();
    let peer_url = peer_url.as_str();

    if let Some(cred) = crate::federation::identity::outbound::current() {
        match cred.to_header_value() {
            Ok(value) => {
                req = req.header(
                    crate::federation::identity::credential::CREDENTIAL_HEADER,
                    value,
                );
            }
            Err(e) => {
                tracing::warn!(
                    target: crate::federation::SIGNING_TRACE_TARGET,
                    error = %e,
                    "sync-daemon: failed to encode outbound federation credential header; omitting"
                );
            }
        }
        let intermediates = crate::federation::identity::outbound::current_intermediates();
        match crate::federation::identity::chain::intermediates_to_header_value(&intermediates) {
            Ok(Some(value)) => {
                req = req.header(crate::federation::identity::chain::CHAIN_HEADER, value);
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(
                    target: crate::federation::SIGNING_TRACE_TARGET,
                    error = %e,
                    "sync-daemon: failed to encode outbound federation chain header; omitting"
                );
            }
        }
    }

    let resp = req.send().await.map_err(|e| {
        anyhow::anyhow!(
            "sync-daemon: pull {}",
            ai_memory_security::url_display::network_failure(&e)
        )
    })?;
    if !resp.status().is_success() {
        anyhow::bail!("sync-daemon: pull status {}", resp.status());
    }
    let pulled: SyncSinceResponse = crate::federation::capped_body::read_sync_page(resp)
        .await
        .map_err(|e| anyhow::anyhow!("sync-daemon: pull body {e}"))?;
    {
        let conn = db::open(db_path)?;
        let cadence = crate::federation::freshness::catchup_interval().map(|d| d.as_secs());
        db::sync_peer_record_contact(&conn, local_agent_id, peer_url, cadence)?;
    }
    let pull_count = pulled.memories.len();
    let page_limit = batch_size.min(pulled.limit);
    let rest_val = serde_json::Value::Object(pulled.rest);
    let seq = crate::federation::pull_seq::classify(&rest_val, seq_cursor, peer_key)
        .ok_or_else(|| anyhow::anyhow!("sync-daemon: malformed sequence answer"))?;
    let mut tracker = crate::federation::pull_seq::tracker_for(&seq, since, page_limit);
    {
        let conn = db::open(db_path)?;
        // `#10830` (`SEC-P0-1` / `SEC-P0-3`) — resolve the peer's enrolled
        // logical peer ID (from `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE` `peer_ids`
        // matching `AI_MEMORY_FED_PEER_ATTESTATION`, or `stable_peer_id(url)`)
        // instead of passing the raw URL `peer_key`.
        let attest_cfg = crate::federation::peer_attestation::PeerAttestationConfig::from_env();
        let enrolled_peer_id = resolve_sync_daemon_peer_id(peer_url, &attest_cfg);
        let require_push_ns_scope =
            crate::federation::receive_auth::require_push_namespace_scope_enabled();
        let (pulled_stops, pulled_intents) =
            crate::federation::rewind_intent::extract_pulled_fleet_control(&rest_val);
        let has_pulled_control = !pulled_stops.is_empty() || !pulled_intents.is_empty();
        // Actuation order: Lift -> memories -> rewind_intents -> Engage.
        if !pulled_stops.is_empty() {
            let _ = crate::federation::rewind_intent::apply_pulled_fleet_stops_sqlite(
                &conn,
                &pulled_stops,
                &enrolled_peer_id,
                Some(crate::federation::rewind_intent::FleetRecordStopAction::Lift),
            );
        }
        crate::federation::pull_cursor::apply_sync_cycle_window(
            &conn,
            &pulled.memories,
            &mut tracker,
            &enrolled_peer_id,
        );
        if has_pulled_control {
            let _ = crate::federation::rewind_intent::apply_pulled_rewind_intents_sqlite(
                &conn,
                &pulled_intents,
                &enrolled_peer_id,
                &attest_cfg,
                require_push_ns_scope,
            );
            let _ = crate::federation::rewind_intent::apply_pulled_fleet_stops_sqlite(
                &conn,
                &pulled_stops,
                &enrolled_peer_id,
                Some(crate::federation::rewind_intent::FleetRecordStopAction::Engage),
            );
        }
        crate::federation::pull_seq::persist_cursor(
            &conn,
            &mut tracker,
            &seq,
            pulled.next_since.as_deref(),
            pull_count,
            local_agent_id,
            peer_key,
        )?;
    }
    let outcome = tracker.outcome();
    crate::federation::pull_cursor::log_pull_outcome(
        crate::cli::sync::SYNC_DAEMON_VERB,
        peer_key,
        &outcome,
    );

    let push_count = crate::federation::sync_daemon_push::push_window(
        client,
        db_path,
        local_agent_id,
        peer_url,
        peer_key,
        api_key,
        batch_size,
        outbound_scope,
    )
    .await?;

    tracing::info!("sync-daemon: peer={peer_key} pulled={pull_count} pushed={push_count}");
    Ok(outcome)
}

/// Drive the sync-daemon peer fan-out loop until `shutdown` is notified,
/// invoking `cycle_once` for each `(client, db_path, local_agent_id, peer_url, api_key, batch_size, scope)`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_sync_daemon_loop<F, Fut>(
    client: reqwest::Client,
    db_path: PathBuf,
    local_agent_id: String,
    peers: Vec<String>,
    api_key: Option<String>,
    interval_secs: u64,
    batch_size: usize,
    shutdown: Arc<Notify>,
    cycle_once: F,
) -> Result<()>
where
    F: Fn(
            reqwest::Client,
            Arc<Path>,
            Arc<str>,
            Arc<str>,
            Option<Arc<str>>,
            usize,
            Arc<crate::federation::outbound_scope::PeerOutboundScope>,
        ) -> Fut
        + Send
        + Sync
        + 'static,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let peer_report = crate::federation::peer_posture::observe(Some((!peers.is_empty(), None)));
    crate::config::shape::detector::enforce_pre_open(None, &peer_report)?;
    for peer in &peers {
        crate::tls::validate_peer_url_scheme(peer).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    let peer_set = crate::federation::shared_source::resolve_peers(
        crate::federation::shared_source::SYNC_DAEMON_PEERS_FLAG,
        &peers,
    )?;
    let peers = peer_set.peers().to_vec();
    let interval = interval_secs.max(1);
    let batch_size = batch_size.max(1);
    let _cadence =
        crate::federation::freshness::publish_catchup_interval(Duration::from_secs(interval));

    let db_path_owned: Arc<Path> = Arc::from(db_path.as_path());
    let local_agent_id_arc: Arc<str> = Arc::from(local_agent_id.as_str());
    let api_key_arc: Option<Arc<str>> = api_key.as_deref().map(Arc::from);
    let peers_arc: Vec<Arc<str>> = peers.iter().map(|s| Arc::from(s.as_str())).collect();
    let scopes = crate::federation::shared_source::sync_daemon_scopes(&peer_set)
        .context("sync-daemon outbound scope")?;
    let cycle_once = Arc::new(cycle_once);
    loop {
        let mut set: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        for (peer_url, scope) in peers_arc.iter().zip(&scopes) {
            let scope = Arc::clone(scope);
            let client = client.clone();
            let db_path = db_path_owned.clone();
            let local_agent_id = local_agent_id_arc.clone();
            let peer_url = peer_url.clone();
            let api_key = api_key_arc.clone();
            let cycle_fn = Arc::clone(&cycle_once);
            set.spawn(async move {
                if let Err(e) = cycle_fn(
                    client,
                    db_path,
                    local_agent_id,
                    peer_url.clone(),
                    api_key,
                    batch_size,
                    scope,
                )
                .await
                {
                    tracing::warn!(
                        "sync-daemon: peer {} cycle failed: {e}",
                        crate::url_display::url_origin_and_path(&peer_url)
                    );
                }
            });
        }
        while set.join_next().await.is_some() {}

        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(interval)) => {}
            () = shutdown.notified() => {
                tracing::info!("sync-daemon: shutdown signal received");
                return Ok(());
            }
        }
    }
}

/// Run the blocking curator daemon on `spawn_blocking` with a `Notify` shutdown bridge.
pub(super) async fn run_curator_daemon_blocking(
    db_path: PathBuf,
    llm: Option<Arc<crate::llm::OllamaClient>>,
    cfg: crate::curator::CuratorConfig,
    active_keypair: Option<Arc<crate::identity::keypair::AgentKeypair>>,
    archive_on_gc: bool,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let shutdown_flag_for_signal = shutdown_flag.clone();
    tokio::spawn(async move {
        shutdown.notified().await;
        shutdown_flag_for_signal.store(true, Ordering::Relaxed);
    });
    tokio::task::spawn_blocking(move || {
        #[cfg(feature = "sal")]
        crate::curator::run_daemon_with_gate(
            db_path,
            llm,
            cfg,
            shutdown_flag,
            active_keypair,
            archive_on_gc,
            Some(crate::mcp::governance_gates::pre_compaction_gate()),
        );
        #[cfg(not(feature = "sal"))]
        crate::curator::run_daemon(
            db_path,
            llm,
            cfg,
            shutdown_flag,
            active_keypair,
            archive_on_gc,
        );
    })
    .await
    .map_err(|e| anyhow::anyhow!("curator daemon join: {e}"))?;
    Ok(())
}

// -----------------------------------------------------------------------
// helpers
// -----------------------------------------------------------------------

/// Minimal URL-component encoder — only the characters the sync-daemon
/// queries actually emit (RFC3339 timestamps with `:` and `+`, and
/// agent ids with `:`/`@`/`/`). Mirror of the pre-W6
/// `main.rs::urlencoding_minimal`.
pub(super) fn urlencoding_minimal(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

/// Mirrors the pre-W6 `main.rs::SyncSinceResponse` — the fields we
/// deserialize from the peer's `/api/v1/sync/since` body. `count` is
/// present in the wire payload but unused on the receive side; `limit` is
/// the page size the peer applied (#8743 page-full test).
#[derive(serde::Deserialize)]
struct SyncSinceResponse {
    #[allow(dead_code)]
    count: usize,
    limit: usize,
    memories: Vec<crate::models::Memory>,
    /// #2441 — the peer's PULL CURSOR, derived from the rows it
    /// EXAMINED rather than the rows it projected. Absent on a
    /// pre-#2441 peer (`#[serde(default)]` → `None`), in which case
    /// [`sync_cycle_once`] falls back to the legacy
    /// `memories.last().updated_at` so a mixed-version mesh keeps
    /// working exactly as before.
    #[serde(default)]
    next_since: Option<String>,
    /// #9082 — every other field; the sequence walk's answer
    /// (`next_seq` / `after_seq` / `seq_epoch`) is read from it by name.
    #[serde(flatten)]
    rest: serde_json::Map<String, serde_json::Value>,
}
