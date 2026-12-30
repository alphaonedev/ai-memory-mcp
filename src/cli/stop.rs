// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #1955 [P1][R45] — `ai-memory stop [--resume] [--status]` CLI verb.
//!
//! The record-plane stop actuator. `ai-memory stop` freezes the
//! substrate's OWN record plane: every mutating record-plane operation
//! (store / update / link / delete / promote / consolidate + the
//! federation-receive convergence writes) refuses with a typed
//! `RECORD_STOPPED` error until `ai-memory stop --resume`. **Reads stay
//! live** (get / list / search / recall / verify) so the record remains
//! auditable while stopped. Engaging / releasing emits ONE signed
//! `substrate.record_stop` / `substrate.record_resume` attestation to the
//! append-only audit chain — which IS the persisted flag (it survives a
//! daemon restart).
//!
//! ## Vocabulary binding — record-stop, NOT kill-switch (§2.3)
//!
//! This stops the SUBSTRATE'S record plane; it CANNOT stop, pause, or
//! redirect any external cognition that uses the substrate. The veto is
//! authority over the *witness*, not the *witnessed*. What is
//! ATTESTABLE is the signed stop/resume events on the audit chain; the
//! operational claim is exactly "this substrate's mutating record plane
//! is frozen," and ungovernable copies of the substrate remain
//! ungovernable — a permanent limit, not a bug.
//!
//! ## Backend selection
//!
//! Mirrors `ai-memory curator` / `undo-edit`: `--store-url` selects the
//! SAL adapter (Postgres or SQLite by scheme); absent it, the SQLite
//! store at `--db` is opened. The actuator runs through the backend-blind
//! [`crate::store::MemoryStore`] trait so both adapters behave
//! identically.

use std::path::Path;

use anyhow::Result;
use clap::Args;
#[cfg(feature = "sal")]
use serde_json::json;

use crate::cli::CliOutput;
use crate::config::AppConfig;

/// CLI args for `ai-memory stop`.
#[derive(Args, Debug, Clone)]
pub struct StopArgs {
    /// RELEASE a prior record-stop (resume the record plane) instead of
    /// engaging one. Mutually informative with `--status`.
    #[arg(long)]
    pub resume: bool,

    /// Report the current record-stop status (stopped?, who, scope)
    /// WITHOUT changing it. Wins over `--resume`.
    #[arg(long)]
    pub status: bool,

    /// Principal to attribute the stop/resume attestation to. Defaults
    /// to the reserved operator principal.
    #[arg(long, value_name = "AGENT_ID")]
    pub issued_by: Option<String>,

    /// Full SAL store URL (Postgres or SQLite by scheme) — mirrors
    /// `serve --store-url` / `curator --store-url`. Absent → the SQLite
    /// path derived from `--db`.
    #[cfg(feature = "sal")]
    #[arg(long, value_name = "URL")]
    pub store_url: Option<String>,

    /// Emit machine-readable JSON instead of the human-readable line.
    #[arg(long)]
    pub json: bool,

    /// #10646 (`G-02`) — also freeze caller reads (`get`/`list`/`search`/
    /// `recall`) while stopped (default `false` preserves #1955 read-liveness).
    #[arg(long)]
    pub freeze_reads: bool,

    /// #10646 (`G-02`) — broadcast a signed `FleetRecordStop` to configured
    /// federation peers (best-effort via `AI_MEMORY_QUORUM_PEERS` /
    /// `--quorum-peers` or `--fleet-peers`).
    #[arg(long)]
    pub fleet: bool,

    /// Optional comma-separated peer base URLs for `--fleet` broadcast.
    #[arg(long, value_name = "URLS")]
    pub fleet_peers: Option<String>,

    /// Optional operator reason recorded in the fleet record-stop payload.
    #[arg(long, value_name = "TEXT")]
    pub reason: Option<String>,
}

#[cfg(feature = "sal")]
fn stop_store_url(args: &StopArgs) -> Option<&str> {
    args.store_url.as_deref()
}

/// Run `ai-memory stop`. Returns the process exit code (0 = success).
///
/// # Errors
///
/// Returns an error when the store handle cannot be built or the
/// actuation / status read fails at the storage layer.
#[cfg(feature = "sal")]
pub async fn cmd_stop(
    db_path: &Path,
    args: &StopArgs,
    app_config: &AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    use crate::store::CallerContext;
    use crate::store::record_stop::{SCOPE_RECORD_AND_READ_PLANE, SCOPE_RECORD_PLANE};

    let store =
        crate::daemon_runtime::build_curator_store(stop_store_url(args), db_path, app_config)
            .await?;

    // Operator-tool context (bypass_visibility): the actuator is an
    // operator action, attributed to the resolved issuer.
    let ctx = CallerContext::for_admin(crate::identity::sentinels::AI_OPERATOR);
    let issued_by = args
        .issued_by
        .clone()
        .unwrap_or_else(|| crate::identity::sentinels::AI_OPERATOR.to_string());

    if args.status {
        let st = store.record_stop_status(&ctx).await?;
        if args.json {
            writeln!(
                out.stdout,
                "{}",
                serde_json::to_string_pretty(&json!({
                    "stopped": st.stopped,
                    (crate::storage::record_stop::FREEZE_READS_FIELD): st.freeze_reads,
                    "issued_by": st.issued_by,
                    "scope": st.scope,
                }))?
            )?;
        } else if st.stopped {
            writeln!(
                out.stdout,
                "record plane STOPPED (issued_by={}, scope={}, freeze_reads={})",
                st.issued_by, st.scope, st.freeze_reads
            )?;
        } else {
            writeln!(out.stdout, "record plane RUNNING (scope={})", st.scope)?;
        }
        return Ok(0);
    }

    let engage = !args.resume;
    let freeze_reads = engage && args.freeze_reads;
    let scope = if freeze_reads {
        SCOPE_RECORD_AND_READ_PLANE
    } else {
        SCOPE_RECORD_PLANE
    };
    let changed = store.record_stop(&ctx, engage, &issued_by, scope).await?;

    let mut fleet_report = serde_json::Value::Null;
    if args.fleet {
        let peers: Vec<String> = args
            .fleet_peers
            .clone()
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if !peers.is_empty() {
            let origin_node_id =
                crate::federation::identity::resolver::resolve_federation_identity(None);
            let signing_key =
                crate::federation::rewind_intent::load_local_signing_key(&origin_node_id);
            if let Some(sk) = signing_key {
                let stop_action = if engage {
                    crate::federation::rewind_intent::FleetRecordStopAction::Engage
                } else {
                    crate::federation::rewind_intent::FleetRecordStopAction::Lift
                };
                let signed = crate::federation::rewind_intent::SignedFleetRecordStop::sign(
                    &sk,
                    origin_node_id.clone(),
                    stop_action,
                    freeze_reads,
                    args.reason
                        .clone()
                        .unwrap_or_else(|| "cli record-stop --fleet".to_string()),
                    origin_node_id.clone(),
                );
                if let Ok(Some(mut cfg)) = crate::federation::FederationConfig::build(
                    1,
                    &peers,
                    std::time::Duration::from_secs(5),
                    None,
                    None,
                    None,
                    origin_node_id.clone(),
                    crate::handlers::transport::boot_shared_key(app_config.api_key.as_deref()),
                ) {
                    cfg.signing_key = Some(std::sync::Arc::new(sk));
                    match crate::federation::rewind_intent::broadcast_fleet_record_stop_quorum(
                        &cfg, &signed,
                    )
                    .await
                    {
                        Ok(tracker) => {
                            let acks = tracker.finalise(std::time::Instant::now()).unwrap_or(1);
                            fleet_report = json!({
                                "stop_id": signed.stop_id,
                                "quorum_acks": acks,
                                "peers_total": cfg.peers.len(),
                            });
                        }
                        Err(e) => {
                            fleet_report = json!({
                                "stop_id": signed.stop_id,
                                "error": e.to_string(),
                            });
                        }
                    }
                }
            }
        }
    }

    let action = if engage { "stopped" } else { "resumed" };
    if args.json {
        writeln!(
            out.stdout,
            "{}",
            serde_json::to_string_pretty(&json!({
                "action": action,
                "changed": changed,
                "issued_by": issued_by,
                "scope": scope,
                (crate::storage::record_stop::FREEZE_READS_FIELD): freeze_reads,
                "fleet": fleet_report,
            }))?
        )?;
    } else if changed {
        writeln!(
            out.stdout,
            "record plane {action} by {issued_by} (scope={scope}, freeze_reads={freeze_reads}); \
             signed attestation appended to the audit chain"
        )?;
    } else {
        writeln!(
            out.stdout,
            "record plane already {action}; no change, no attestation emitted"
        )?;
    }
    Ok(0)
}

/// Stub for builds without the `sal` feature: the actuator is SAL-only
/// (it routes through the [`crate::store::MemoryStore`] trait).
#[cfg(not(feature = "sal"))]
pub async fn cmd_stop(
    _db_path: &Path,
    _args: &StopArgs,
    _app_config: &AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    writeln!(
        out.stderr,
        "stop requires a binary built with --features sal"
    )?;
    Ok(2)
}
