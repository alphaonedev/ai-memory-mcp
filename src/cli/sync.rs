// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `cmd_sync` and `cmd_sync_daemon` migrations. The daemon-mode body
//! delegates to `daemon_runtime::run_sync_daemon_with_shutdown_using_client`
//! (W3 work); this module owns only the wrapper + the in-process sync
//! body (pull/push/merge/dry-run).

mod attest;
mod merge;
mod types;

pub use types::{SYNC_REMOTE_MISSING_REFUSAL, SyncArgs, SyncDaemonArgs};

use crate::cli::CliOutput;
use crate::{identity, tls};
use anyhow::Result;
use std::path::Path;
use std::sync::Arc;

pub(crate) fn parse_ca_certificate(ca_pem: &[u8], source: &Path) -> Result<reqwest::Certificate> {
    crate::tls::parse_validated_ca_certificate(ca_pem)
        .map_err(|e| anyhow::anyhow!("parse --ca-cert: input at {}: {e}", source.display()))
}

/// #1794 — build the optional reqwest mTLS client identity from the
/// `--client-cert` / `--client-key` PEM pair (both-or-neither). Shared by the
/// CA-validated and accept-any sync TLS arms (the pinning arm threads the cert
/// through `build_rustls_pinning_client_config` instead).
pub(crate) fn sync_client_identity(
    client_cert: Option<&Path>,
    client_key: Option<&Path>,
) -> Result<Option<reqwest::Identity>> {
    match (client_cert, client_key) {
        (Some(cert), Some(key)) => {
            let cert_pem =
                std::fs::read(cert).map_err(|e| anyhow::anyhow!("read --client-cert: {e}"))?;
            let key_pem =
                std::fs::read(key).map_err(|e| anyhow::anyhow!("read --client-key: {e}"))?;
            let mut pem = cert_pem;
            pem.extend_from_slice(b"\n");
            pem.extend_from_slice(&key_pem);
            let identity = reqwest::Identity::from_pem(&pem)
                .map_err(|e| anyhow::anyhow!("build mTLS identity: {e}"))?;
            Ok(Some(identity))
        }
        _ => Ok(None),
    }
}

/// `sync` handler.
pub fn run(
    db_path: &Path,
    args: &SyncArgs,
    json_out: bool,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    // v1.0.0 #2572 — REFUSE the LOCAL-store leg on a Postgres deployment BEFORE
    // opening the local sqlite (see `refuse_pg_store`). The `--remote-db` leg is
    // an explicit second sqlite FILE argument, not the configured store, so it
    // is unaffected.
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "sync", out)?;
    merge::run_sqlite_sync(db_path.as_path(), args, json_out, cli_agent_id, out)
}

/// Environment variable fallback for `ai-memory sync-daemon`'s peer
/// `X-API-Key` (#10791). Distinct from `AI_MEMORY_API_KEY`, which is a
/// container-entrypoint-only variable not read directly by `src/`.
pub const SYNC_API_KEY_ENV: &str = "AI_MEMORY_SYNC_API_KEY";

/// Shared CLI verb label for `ai-memory sync-daemon` (avoids scattered literals).
pub(crate) const SYNC_DAEMON_VERB: &str = "sync-daemon";

const SYNC_API_KEY_SPEC: crate::cli::helpers::SecretChannelSpec<'static> =
    crate::cli::helpers::SecretChannelSpec {
        verb: SYNC_DAEMON_VERB,
        argv_flag: "--api-key",
        file_flag: "--api-key-file",
        env_name: SYNC_API_KEY_ENV,
    };

pub(crate) fn resolve_sync_api_key_from(
    args: &SyncDaemonArgs,
    env_val: Option<std::ffi::OsString>,
) -> Result<Option<String>> {
    crate::cli::helpers::resolve_optional_secret(
        &SYNC_API_KEY_SPEC,
        args.api_key.as_deref(),
        args.api_key_file.as_deref(),
        env_val,
    )
}

/// `sync-daemon` handler. Delegates the inner loop to `daemon_runtime`.
pub async fn run_daemon(
    db_path: &Path,
    args: SyncDaemonArgs,
    cli_agent_id: Option<&str>,
) -> Result<()> {
    if args.peers.is_empty() {
        anyhow::bail!("at least one --peers URL is required");
    }
    crate::federation::peer_posture::enforce_at_boot(true, None)?;
    let api_key = resolve_sync_api_key_from(&args, std::env::var_os(SYNC_API_KEY_ENV))?;
    let interval = args.interval.max(1);
    let batch_size = args.batch_size.max(1);
    let local_agent_id = identity::resolve_agent_id(cli_agent_id, None)?;

    // v1.0.0 #3436 — same shared console funnel `serve` uses; logs go to
    // STDERR so `sync-daemon`'s stdout stays a data channel.
    crate::logging::init_console_tracing(&["tower_http=info"]);

    crate::tls::install_default_tls_crypto_provider();
    let client = build_sync_client(&args).await?;

    // #3667/#3711 — the boot line is a sink: each peer renders as its origin
    // + path (#3675 identity), never its userinfo or query.
    let peers: Vec<String> = args
        .peers
        .iter()
        .map(|p| crate::url_display::url_origin_and_path(p))
        .collect();
    tracing::info!(
        "sync-daemon: local_agent_id={local_agent_id} peers={peers:?} interval={interval}s"
    );

    let shutdown = Arc::new(tokio::sync::Notify::new());
    let shutdown_for_signal = shutdown.clone();
    // #8193: install before spawning so SIGTERM is graceful too.
    let mut stop = crate::stop_signal::StopListener::install();
    tokio::spawn(async move {
        stop.wait().await;
        shutdown_for_signal.notify_one();
    });

    crate::daemon_runtime::run_sync_daemon_with_shutdown_using_client(
        client,
        db_path.to_path_buf(),
        local_agent_id,
        args.peers,
        api_key,
        interval,
        batch_size,
        shutdown,
    )
    .await
}

/// #9630 (ERRORS-06) — unwrap the loaded pin set for [`tls::SyncTlsMode::Pinning`]
/// as a typed error instead of panicking via `.expect(...)`.
///
/// # Errors
/// Returns an error when `pins` is `None`.
pub fn require_sync_tls_pins(
    pins: Option<tls::PinnedFingerprints>,
) -> Result<tls::PinnedFingerprints> {
    let Some(pins) = pins else {
        anyhow::bail!("sync-daemon: TLS pinning mode selected without a loaded pin set");
    };
    Ok(pins)
}

/// #2448 — the sync-daemon's outbound TLS client, extracted from
/// [`run_daemon`] so the TLS posture is constructible (and therefore
/// assertable end-to-end against a real handshake) without entering the
/// daemon's infinite sync loop.
///
/// Applies, in order: the pre-existing mTLS gate on
/// `--insecure-skip-server-verify`, then [`tls::select_sync_tls_mode`]
/// (pinning > accept-any > CA-validate), whose accept-any arm is itself
/// fail-closed behind [`tls::server_verify_required`].
///
/// # Errors
/// - `--insecure-skip-server-verify` without both `--client-cert` and
///   `--client-key`.
/// - `--insecure-skip-server-verify` while server verification is required
///   (#2448 — the default).
/// - Unreadable / unparseable pin file, `--ca-cert`, or client cert/key PEM.
pub async fn build_sync_client(args: &SyncDaemonArgs) -> Result<reqwest::Client> {
    // #2477 — the SECOND peer-URL door. `ai-memory sync-daemon --peers` is a
    // fully independent path from `FederationConfig::build`: it wires the
    // #2448 accept-any-cert ceremony but validated no scheme whatsoever, so
    // `--peers http://host:9077` replicated plaintext memory content while
    // the ceremony was still nominally in force. A refusal scoped to
    // `federation/peer.rs` alone would have been theatre — this door and
    // that one share ONE validator.
    for peer in &args.peers {
        crate::tls::validate_peer_url_scheme(peer).map_err(|e| anyhow::anyhow!("{e}"))?;
    }

    if args.insecure_skip_server_verify && (args.client_cert.is_none() || args.client_key.is_none())
    {
        anyhow::bail!(
            "sync-daemon: --insecure-skip-server-verify requires both --client-cert \
             and --client-key as a compensating mTLS control. Running with neither side \
             of the TLS handshake verified is an open MITM surface and is refused."
        );
    }

    // #1794 (5-agent vote 4d3ea1c5) — the CLI sync outbound-TLS posture now
    // mirrors the production quorum client (federation/peer.rs): the SECURE
    // DEFAULT is normal CA validation (reqwest's bundled webpki roots + an
    // optional --ca-cert for self-signed peers), NOT the prior accept-any
    // `DangerousAnyServerVerifier`. Precedence: pinning > insecure-opt-out >
    // CA-validate (see `tls::select_sync_tls_mode`).
    //
    // #2448 (3x3 adversarial vote) — the insecure-opt-out arm is now itself
    // fail-closed: `select_sync_tls_mode` REFUSES it unless the operator also
    // sets AI_MEMORY_FED_REQUIRE_SERVER_VERIFY to a falsy token. Federation
    // ships PLAINTEXT content, so an unauthenticated peer server must never be
    // one flag away.
    let pins = tls::peer_fingerprint_map_from_env()?;
    let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(30));
    builder = match tls::select_sync_tls_mode(
        args.insecure_skip_server_verify,
        pins.is_some(),
        tls::server_verify_required(),
    )? {
        tls::SyncTlsMode::Pinning => {
            // #1678/#1794/#9630 — per-host server-cert pinning, fail-closed for
            // unpinned hosts, carrying the optional mTLS client identity.
            let pins = require_sync_tls_pins(pins)?;
            let pinning_config = tls::build_rustls_pinning_client_config(
                pins,
                args.client_cert.as_deref(),
                args.client_key.as_deref(),
            )?;
            builder.use_preconfigured_tls(pinning_config)
        }
        tls::SyncTlsMode::AcceptAny => {
            // --insecure-skip-server-verify (gated above on a client cert):
            // accept ANY server cert. Loud, explicit opt-out only.
            tracing::warn!(
                "sync-daemon: --insecure-skip-server-verify set — peer server certificates \
                 will NOT be validated; peer authenticity relies entirely on the peer pinning \
                 our mTLS client cert. Do NOT use on hostile networks."
            );
            let mut b = builder.use_rustls_tls().danger_accept_invalid_certs(true);
            if let Some(id) =
                sync_client_identity(args.client_cert.as_deref(), args.client_key.as_deref())?
            {
                b = b.identity(id);
            }
            b
        }
        tls::SyncTlsMode::CaValidated => {
            // Secure default — CA-validate the peer (bundled webpki roots +
            // optional --ca-cert) enforcing the active TLS profile (#10521).
            let tls_profile = tls::resolve_tls_profile()?;
            let ca_pem_bytes = if let Some(ca_path) = &args.ca_cert {
                let ca_pem = tokio::fs::read(ca_path)
                    .await
                    .map_err(|e| anyhow::anyhow!("read --ca-cert: {e}"))?;
                let _ = parse_ca_certificate(&ca_pem, ca_path)?;
                Some(ca_pem)
            } else {
                None
            };
            let client_config = tls::build_rustls_ca_client_config_with_profile(
                tls_profile,
                ca_pem_bytes.as_deref(),
                args.client_cert.as_deref(),
                args.client_key.as_deref(),
            )?;
            builder.use_preconfigured_tls(client_config)
        }
    };
    Ok(builder.build()?)
}

#[cfg(test)]
#[path = "sync/sync_tests.rs"]
mod tests;
