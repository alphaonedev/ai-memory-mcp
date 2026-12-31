// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP daemon state bootstrap phases for [`crate::daemon_runtime`].
//!
//! Splits the monolithic `bootstrap_serve` body into cohesive, testable phases
//! while preserving an acyclic dependency DAG (imports only sibling leaf
//! modules `builders`, `constants`, `supervisors`, `tls_posture`, plus
//! `crate::*`).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::config::AppConfig;
use crate::db;
use crate::embeddings::Embedder;
use crate::federation;
use crate::handlers::{ApiKeyState, AppState, Db};
use crate::hnsw;
use crate::store_url::refuse_postgres_store_url_without_feature;
use crate::tls;

use super::builders::{build_embedder, build_llm_client, spawn_vector_index_boot_load};
use super::constants::{
    AGENT_QUOTA_RESET_INTERVAL_SECS, FamilyEmbeddingsCache, PENDING_TIMEOUT_DEFAULT_SECS,
    PENDING_TIMEOUT_SWEEP_INTERVAL_SECS, TRANSCRIPT_LIFECYCLE_SWEEP_INTERVAL_SECS,
    WAL_CHECKPOINT_INTERVAL_SECS,
};
use super::security_gates::resolve_verify_require_nonce;
use super::supervisors::{
    run_sqlite_embedding_space_boot_maintenance, spawn_agent_quota_reset_loop_with_cancel,
    spawn_family_embedding_precompute_if_enabled, spawn_gc_loop_with_shadow_retention_tracked,
    spawn_pending_timeout_sweep_loop_with_cancel, spawn_sqlite_fold_loop_if_enabled,
    spawn_transcript_lifecycle_sweep_loop_with_cancel, spawn_wal_checkpoint_loop_with_cancel,
};
#[cfg(feature = "sal")]
use super::supervisors::{
    spawn_postgres_agent_quota_reset_loop, spawn_postgres_fold_loop_if_enabled,
    spawn_postgres_maintenance_loop_with_shadow_retention, spawn_postgres_offload_ttl_sweep_loop,
    spawn_postgres_pending_timeout_sweep_loop, spawn_postgres_transcript_lifecycle_sweep_loop,
};
use super::tls_posture::{
    TlsMaterial, api_key_bind_guard, boot_security_posture_warnings,
    enforce_admin_header_trust_boot_gate, enforce_unattested_admin_boot_gate, host_is_loopback,
    resolve_admin_agent_ids, resolve_tls_material,
};

const T_SHAPE: &str = crate::config::shape::detector::TRACING_TARGET;
const T_AUTH: &str = crate::handlers::HTTP_AUTH_TRACE_TARGET;

const M_SHAPE: &str = "deployment shape assessed (#3700)";
const M_KEYLESS_LOOPBACK_DIR: &str = "#7251: could not resolve key directory for keyless loopback bootstrap API key; in v1.1.0 (#2046) API-key authentication flips ON by default even on loopback";
const M_INERT_RULES: &str = "L1-6 #3430: enabled governance rule(s) are DROPPED by the load gate and enforce nothing. Re-sign with `ai-memory rules sign-seed --key <path>` (or re-run `ai-memory governance install-defaults`, which re-signs the post-state) using the key whose public half this node resolves. `ai-memory doctor` reports the same posture.";
const M_AUDIT_RULES: &str = "L1-6 #3430: could not audit rule enforcement posture at boot; run `ai-memory doctor` to check whether any enabled rule is inert";
const M_DEFERRED_AUDIT_SPAWNED: &str = "policy-engine item 3: deferred-audit drainer spawned (chain-logs storage refusals as `governance.refusal` rows in signed_events)";

fn log_deferred_audit_spawned() {
    tracing::info!("{M_DEFERRED_AUDIT_SPAWNED}");
}
const M_DURABILITY_A: &str = "durability model: ";
const M_DURABILITY_B: &str = " (multi-node: ";
const M_FED_A: &str = "federation enabled: W=";
const M_FED_B: &str = " over ";
const M_FED_C: &str = " peer(s), timeout ";
const M_CATCHUP_A: &str = "catchup loop enabled: polling ";
const M_CATCHUP_B: &str = " peer(s) every ";
#[cfg(all(feature = "sal", feature = "sal-postgres"))]
const M_DLQ_DOWNCAST: &str = "federation push DLQ: PostgresStore downcast failed;                          falling back to sqlite sink (DLQ writes WILL error on                          postgres-backed daemons until the cast is restored)";
const M_DLQ_REPLAY: &str = "federation push DLQ replay worker enabled: polling every ";
#[cfg(feature = "sal-postgres")]
const M_KG_DRAINER_A: &str = "kg_projection drainer enabled (age_projection_mode=";
#[cfg(feature = "sal-postgres")]
const M_KG_DRAINER_B: &str = "): draining kg_projection_outbox every ";
#[cfg(feature = "sal-postgres")]
const M_AGE_NO_DRAINER: &str = "AI_MEMORY_AGE_PROJECTION_MODE=deferred but store is not PostgresStore; deferred AGE projection has no drainer — falling back to inline-equivalent (links still commit; AGE graph will lag). Use sync mode on non-postgres.";
#[cfg(feature = "sal")]
const M_BACKFILL_A: &str = "embedding backfill (serve boot, #1579 A4): ";
#[cfg(feature = "sal")]
const M_BACKFILL_B: &str = " row(s) embedded";
const M_CRED_RENEWAL: &str =
    "federation outbound credential renewal worker enabled: refreshing every ";
const M_PG_WAVE3: &str = "v0.7.0 Wave-3: postgres-backed daemon — handlers that have not yet migrated to the SAL trait surface 501 Not Implemented. See docs/postgres-age-guide.md for the supported endpoint inventory.";
const M_KEYS_LOAD_A: &str = "#2044/#8588: failed to load agent_api_keys (";
const M_KEYS_LOAD_B: &str = "); per-agent-key registry starts in LoadFailed (credential-route header-trust bootstrap refused fail-closed until the #3418 refresh loop succeeds)";

/// Aggregated state produced by [`bootstrap_serve`].
pub struct ServeBootstrap {
    /// v1.0.0 #3705/#3709 — the TLS material the listener MUST use: the
    /// operator's `--tls-cert/--tls-key` pair, or the local CA-issued
    /// certificate generated into the key directory on first boot
    /// (`managed = true`, renewed automatically). Never `None`: a listener
    /// without TLS is refused before this struct exists.
    pub tls_material: TlsMaterial,
    pub app_state: AppState,
    pub api_key_state: ApiKeyState,
    pub db_state: Db,
    pub archive_max_days: Option<crate::validate::RetentionDays>,
    pub task_handles: Vec<JoinHandle<()>>,
    /// Round-3 F12 — lifecycle outcome of the daemon's signing-keypair
    /// auto-gen path, captured by [`ensure_and_load_daemon_keypair`].
    /// Read by [`serve`] when composing the F8/F12 startup banner so
    /// operators see whether a fresh key was created on first boot.
    pub daemon_keypair_outcome: Option<crate::identity::keypair::EnsureOutcome>,
    /// v0.7.0 H7 (round-2) — resolved per-request HTTP timeout. The
    /// `serve` path passes this to [`crate::build_router_with_timeout`]
    /// so the timeout middleware is wired with the operator's
    /// `request_timeout_secs` (default 60 s).
    pub request_timeout: std::time::Duration,
    /// v0.7.0 Policy-Engine Item 3 — shared atomic metrics handle for the
    /// deferred-audit drainer. `serve` polls these on the shutdown path
    /// (after the HTTP server has quiesced) to wait for every submitted
    /// refusal to flush into `signed_events` before the WAL checkpoint +
    /// process exit. The producer-side queue itself lives on `AppState`
    /// and inside the process-wide governance-hook `OnceLock`s, so this
    /// metrics handle is the only drain-observability surface `serve`
    /// retains after the queue is moved into `AppState`.
    pub deferred_audit_metrics: crate::governance::deferred_audit::DeferredAuditMetrics,
    /// Receiver-owned shutdown barrier for the deferred-audit supervisor.
    pub(crate) deferred_audit_shutdown: crate::governance::deferred_audit::DeferredAuditShutdown,
    pub(crate) blocking_tasks: Arc<AtomicUsize>,
    /// `#10830` (`PERF-P0-4`) — joinable OS thread handle for the SQLite
    /// single-consumer `atomise_worker`, joined during graceful shutdown after
    /// `app_state.atomise_queue` drops.
    pub(crate) atomise_worker_handle: Option<std::thread::JoinHandle<()>>,
}

/// Borrowed view of `ServeArgs` threaded into bootstrap phases so
/// `bootstrap.rs` never imports `ServeArgs` from `daemon_runtime` (acyclic DAG).
pub(super) struct ServeBootstrapParams<'a> {
    pub(super) host: &'a str,
    pub(super) port: u16,
    pub(super) tls_cert: Option<&'a Path>,
    pub(super) tls_key: Option<&'a Path>,
    pub(super) mtls_allowlist: Option<&'a Path>,
    pub(super) quorum_writes: usize,
    pub(super) quorum_peers: &'a [String],
    pub(super) quorum_timeout_ms: u64,
    pub(super) quorum_client_cert: Option<&'a Path>,
    pub(super) quorum_client_key: Option<&'a Path>,
    pub(super) quorum_ca_cert: Option<&'a Path>,
    pub(super) federation_identity: Option<&'a str>,
    pub(super) catchup_interval_secs: u64,
    pub(super) require_strict_auth: bool,
    pub(super) gc_interval_secs: u64,
    #[cfg(feature = "sal")]
    pub(super) store_url: Option<&'a str>,
}

/// Phase-1 state handed back to `bootstrap_serve` before governance hooks install.
pub(super) struct SqliteBootContext {
    pub(super) peer_set: federation::shared_source::ServePeerSet,
    pub(super) explicit_api_key: Option<String>,
    pub(super) normalized_api_key: Option<String>,
    pub(super) tls_material: TlsMaterial,
    pub(super) resolved_ttl: crate::config::ResolvedTtl,
    pub(super) archive_on_gc: bool,
    pub(super) conn: Option<rusqlite::Connection>,
    pub(super) sqlite_registered_agents: usize,
    pub(super) deferred_audit: Option<(
        crate::governance::deferred_audit::DeferredAuditQueue,
        crate::governance::deferred_audit::DeferredAuditShutdown,
        crate::governance::deferred_audit::DeferredAuditMetrics,
    )>,
    pub(super) rule_cache: Arc<crate::governance::rule_cache::RuleCache>,
}

/// Phase-2 state (embedder, vector index, LLM, federation, reranker).
pub(super) struct ComputeBootContext {
    pub(super) tier_config: crate::config::TierConfig,
    pub(super) embedder_arc: Arc<Option<Embedder>>,
    pub(super) vector_index_state:
        Arc<tokio::sync::RwLock<Option<Box<dyn hnsw::VectorSearchIndex>>>>,
    pub(super) llm: Option<crate::llm::OllamaClient>,
    pub(super) db_state: Db,
    pub(super) federation: Option<federation::FederationConfig>,
    pub(super) task_handles: Vec<JoinHandle<()>>,
    pub(super) blocking_tasks: Arc<AtomicUsize>,
    pub(super) resolved_profile: crate::profile::Profile,
    pub(super) mcp_config_for_http: Option<crate::config::McpConfig>,
    pub(super) family_embeddings: FamilyEmbeddingsCache,
}

/// Phase 1: pre-open shape/scheme/auth/TLS guards, SQLite open, governance
/// rule posture audit, deferred-audit drainer, and per-instance rule cache.
#[allow(clippy::too_many_lines)]
pub(super) fn preflight_and_open_sqlite(
    db_path: &Path,
    params: &ServeBootstrapParams<'_>,
    app_config: &AppConfig,
) -> Result<SqliteBootContext> {
    // v1.0.0 #3700 — SECOND: the deployment-shape detector. Uses the
    // pre-runtime assessment when the process booted through the binary; a
    // direct library caller is assessed here. Configuration that looks like
    // a stricter shape than declared is warned and recorded, never
    // re-postured; the registry signal is folded in after the store opens.
    let peer_report = crate::federation::peer_posture::observe(Some((
        !params.quorum_peers.is_empty(),
        params.mtls_allowlist,
    )));
    let shape_assessment =
        crate::config::shape::detector::enforce_pre_open(Some(app_config), &peer_report)?;
    let declared = shape_assessment.declared.as_str();
    let observed_floor = shape_assessment.observed.observed_floor.as_str();
    let undeclared_promotion = shape_assessment.undeclared_promotion;
    let posture = &shape_assessment.posture;
    let origin = shape_assessment.origin.as_str();
    tracing::info!(target: T_SHAPE, declared, observed_floor, undeclared_promotion, %posture, origin, "{M_SHAPE}");
    // v1.0.0 #3705 — every configured peer URL meets the encrypted-transit
    // floor HERE, before anything else uses it and regardless of
    // `--quorum-writes`: `FederationConfig::build` is skipped at 0, so a
    // plaintext peer would otherwise ride along unrefused (loopback included).
    for peer in params.quorum_peers {
        crate::tls::validate_peer_url_scheme(peer).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    // #10059 — under the posture the peers and scopes are the shared source's.
    let peer_set = federation::shared_source::resolve_peers(
        federation::shared_source::SERVE_PEERS_FLAG,
        params.quorum_peers,
    )?;
    if let Some(scopes) = &app_config.monitoring
        && !scopes.peer_ids.is_empty()
    {
        let bindings = tls::cert_peer_binding_map_from_env()?;
        anyhow::ensure!(
            params.tls_cert.is_some()
                && params.tls_key.is_some()
                && params.mtls_allowlist.is_some()
                && bindings.as_ref().is_some_and(|map| scopes
                    .peer_ids
                    .iter()
                    .all(|id| map.values().any(|v| v == id))),
            "monitoring peer scopes require TLS, the mTLS allowlist, and an existing certificate binding for every scoped peer"
        );
    }
    // S5-C1 (v0.7.0 fix campaign 2026-05-13): refuse default-off auth
    // on non-loopback binds. When `api_key` is unset, the `api_key_auth`
    // middleware is a pass-through — every privileged endpoint (write,
    // approve, reject, governance state) is reachable by any caller
    // that can open a TCP connection. The K10 SSE/approval path is
    // HMAC-gated and the legacy /approve + /reject paths are now also
    // HMAC-gated (see `handlers::approve_pending` and
    // `handlers::reject_pending`), but the broader write surface
    // (POST /api/v1/memories, /links, /agents, /subscriptions, …)
    // still rides on `api_key_auth`. Refusing to bind to a routable
    // address with no API key configured is the safe default;
    // operators who *intentionally* run a public daemon must set
    // `[api] api_key` (or `--api-key` on the CLI) explicitly.
    // #1903 — normalize the configured api_key so an EMPTY / whitespace-only
    // value (e.g. an unset templated/env-substituted `api_key = ""`) is treated
    // as UNCONFIGURED, not as a present-but-trivially-guessable secret. Without
    // this, `api_key = ""` made `is_some()` true: the bind guard returned Ok
    // (silent public 0.0.0.0 bind, no keyless-bind refusal) while the auth
    // middleware then "required" a match against the empty string, which any
    // caller supplies (`x-api-key:` / `?api_key=`). The retained value is the
    // ORIGINAL string when it carries any non-whitespace content (secrets are
    // compared verbatim); only empty/blank collapses to `None`. Constructed
    // once here and fed to BOTH the bind guard and `ApiKeyState` below.
    // #2679 — fail closed on a postgres:// store URL from ANY channel
    // (AI_MEMORY_STORE_URL_FILE > AI_MEMORY_STORE_URL > --store-url) BEFORE
    // `db::open` creates a local SQLite file and the daemon reports healthy.
    // Ungated: the default build must refuse, not silently wrong-store-write.
    // `ServeArgs::store_url` exists only under `feature = "sal"`; env/file
    // channels are still resolved when the CLI flag is absent.
    #[cfg(feature = "sal")]
    refuse_postgres_store_url_without_feature(params.store_url)?;
    #[cfg(not(feature = "sal"))]
    refuse_postgres_store_url_without_feature(None)?;

    let explicit_api_key: Option<String> =
        crate::handlers::transport::boot_shared_key(app_config.api_key.as_deref());
    let mut normalized_api_key: Option<String> = explicit_api_key.clone();
    // #2046 (v1.1.0) — API-key auth defaults ON (`require_strict_auth == true`),
    // backed on loopback by automatic `<key_dir>/loopback-api-key` adoption
    // after TLS material resolution below. Explicit `AI_MEMORY_REQUIRE_API_KEY=1`
    // (or `asi-hard`, `#1458`) disables loopback auto-adoption and refuses any
    // keyless bind immediately. Non-loopback binds with no explicit key are
    // ALWAYS refused immediately here (before TLS/bootstrap).
    let adopt_loopback_key = normalized_api_key.is_none()
        && host_is_loopback(params.host)
        && params.require_strict_auth
        && !super::security_gates::require_api_key_explicit_strict();
    let keyless_loopback_boot = if adopt_loopback_key {
        true
    } else {
        match api_key_bind_guard(
            normalized_api_key.is_some(),
            params.host,
            params.require_strict_auth,
        ) {
            Ok(None) => false,
            Ok(Some(warning)) => {
                tracing::warn!("{warning}");
                true
            }
            Err(reason) => anyhow::bail!("{reason}"),
        }
    };

    // R-04 / R-12 (#1798 full-spectrum review) — loud non-loopback
    // security-posture WARNs. Resolved from `app_config` (ordering-safe) so
    // the matrix reflects the operator's configured posture, not a process
    // global that bootstrap may not have populated yet.
    {
        let (effective_mode, _) = crate::governance::resolve_v07_default_mode(
            app_config.permissions.as_ref().and_then(|p| p.mode),
        );
        let permission_rule_count = app_config.permissions.as_ref().map_or(0, |p| p.rules.len());
        for warning in boot_security_posture_warnings(
            params.host,
            effective_mode,
            permission_rule_count,
            // #1985 — the HTTP daemon's write surface is `HttpDirect`; report
            // that surface's attestation posture in the boot WARN matrix.
            crate::identity::attest::require_agent_attestation_for(
                crate::identity::attest::WriteSurface::HttpDirect,
            ),
        ) {
            tracing::warn!("{warning}");
        }
    }

    // v1.0.0 #3705 — "only encrypted data in transit": the selector token
    // and the removed downgrade paths (read-only; the binary already ran
    // this pre-runtime, library callers get it here), then the bind
    // decision itself — in-process TLS or no listener, loopback included.
    crate::transit_encryption::enforce_process_floor()?;
    crate::transit_encryption::enforce_config_urls(app_config)?;
    // v1.0.0 #3709 item 1 — zero-config TLS: with no flags the listener
    // serves the local CA-issued certificate generated into the key
    // directory. Any failure here is a refusal that names its fix.
    let tls_material = resolve_tls_material(
        params.tls_cert,
        params.tls_key,
        params.host,
        params.port,
        shape_assessment.declared,
    )?;

    // #7251 + #2046 (v1.1.0 auth-on-by-default):
    // on loopback boot with no explicit `api_key`:
    //   - under v1.1.0 default (`adopt_loopback_key == true`): atomically mint
    //     or read `<key_dir>/loopback-api-key` (`0600`) and ADOPT it into
    //     `ApiKeyState` so loopback endpoints are authenticated by default
    //     without breaking zero-config single-operator UX.
    //   - under explicit `AI_MEMORY_REQUIRE_API_KEY=0` opt-out: preserve the
    //     #7251 pre-gen UX without enforcing the key.
    if keyless_loopback_boot {
        let key_dir = crate::identity::keypair::default_key_dir();
        match key_dir {
            Ok(key_dir) => {
                let outcome =
                    crate::storage::loopback_key_bootstrap::bootstrap_keyless_loopback_api_key(
                        &key_dir,
                        &mut std::io::stderr(),
                    )
                    .context("keyless loopback bootstrap API key failed (#7251/#2046)")?;
                if adopt_loopback_key {
                    let adopted = match outcome {
                        crate::storage::loopback_key_bootstrap::LoopbackKeyOutcome::Minted {
                            key,
                            ..
                        } => key.to_string(),
                        crate::storage::loopback_key_bootstrap::LoopbackKeyOutcome::AlreadyPresent {
                            path,
                        } => crate::storage::loopback_key_bootstrap::read_loopback_bootstrap_api_key(
                            &path,
                        )
                        .context("adopting existing loopback bootstrap API key failed (#2046)")?
                        .to_string(),
                    };
                    normalized_api_key = Some(adopted);
                }
            }
            Err(e) => {
                if adopt_loopback_key {
                    return Err(e)
                        .context("resolving key directory for #2046 loopback API key adoption");
                }
                tracing::warn!(error = %e, "{M_KEYLESS_LOOPBACK_DIR}");
            }
        }
    }

    // v1.0.0 #3474 — record whether THIS listener may carry a freshly minted
    // bearer credential. (Before #3705 the #2032 M2 guard only WARNed on a
    // plaintext non-loopback bind; the guard above now refuses every
    // plaintext bind, #4006.) The
    // mint route consults this marker and refuses; the REVOKE route does not,
    // because refusing a revocation is strictly worse than performing one over
    // a channel the operator already accepted. Default is `false` (refuse), so
    // a router built outside this bootstrap never mints.
    // #3705/#3709 — a listener exists only with in-process TLS (operator
    // material or the local certificate), so the transport is TLS-protected;
    // loopback no longer counts on its own.
    crate::handlers::agent_api_key::mark_credential_transport_confidential(true);

    // `#10830` (`STD5-P2-12`) — bridge `[verify].require_nonce = true` into
    // `asi-hard`: default `true` when `[verify]` is absent under `asi-hard`,
    // and refuse boot when `[verify].require_nonce = false` is explicitly set.
    let verify_require_nonce =
        resolve_verify_require_nonce(app_config, crate::security_profile::is_asi_hard())?;
    // #2032 LM3 (v1.0.0) — WARN-carrier for the `[verify] require_nonce`
    // secure-default flip. Fires only when the knob is still at the
    // permissive default; announces the v1.1.0 flip to fail-closed.
    crate::handlers::warn_verify_require_nonce_default_once(verify_require_nonce);

    // v0.10.0 Gate-1' WARN carrier (#1972): the federation secure-default
    // -flip boot WARN. One-shot that self-suppresses unless its condition
    // holds — fires only when the write-sig / signal-sig knobs are UNSET
    // (#1954). Does not flip any default this release. (The sibling
    // RECALL_TOUCH_SYNC deprecation WARN this comment used to describe was
    // removed at v1.0.0 along with the knob itself, #1953 — recall is now
    // unconditionally pure.)
    crate::federation::receive_auth::warn_fed_sig_default_flip_once();

    // `#10830` (`STD5-P1-1`) — compute whether the configured store URL targets
    // PostgreSQL BEFORE opening the local SQLite sidecar. On PG daemons,
    // `PostgresStore::connect*` enforces `AI_MEMORY_REQUIRE_ROLLBACK_CHECK=1`
    // against PG `signed_events`, and `wire_store_and_spawn_workers` runs SEC-2
    // / `#3430` and installs the PG deferred-audit drainer — opening the empty
    // local SQLite sidecar with SQLite's rollback check would brick every
    // `asi-hard` PG daemon restart against a PG-written `head-anchor.log`.
    #[cfg(feature = "sal")]
    let targeting_postgres = crate::store_url::resolve_store_url(params.store_url)
        .ok()
        .flatten()
        .is_some_and(|u| u.starts_with("postgres://") || u.starts_with("postgresql://"));
    #[cfg(not(feature = "sal"))]
    let targeting_postgres = false;

    let resolved_ttl = app_config.effective_ttl();
    let archive_on_gc = app_config.effective_archive_on_gc();
    let conn = if targeting_postgres {
        db::open_sidecar_skip_rollback_check(db_path)?
    } else {
        db::open(db_path)?
    };
    // #10830 (`STD2-NHI-P1-7`) — bind durable peer-reputation ledger next to
    // the database so degraded/quarantined peer records survive daemon restarts.
    if db_path.as_os_str() != ":memory:" && db_path.parent().is_some() {
        let rep_path = db_path.with_file_name("peer_reputation.json");
        crate::federation::peer_reputation::global_peer_reputation()
            .bind_persistence_path(rep_path);
    }
    // S3-P0-4 (#10830) — arm SQLite row_attestations and the session write-seal
    // funnel on `serve` when AI_MEMORY_MCP_SIGNING_KEY_FILE is configured
    // (clean no-op when unset; fails closed on key drift or unanchored key).
    let serve_session_agent = crate::identity::resolve_mcp_read_visibility_caller()?;
    crate::storage::session_signer::install_from_env(&conn, serve_session_agent.as_deref(), false)?;
    db::boot_warn_corrupt_governance_standards(&conn); // #4285
    // v1.0.0 #3700 — read the sqlite agent registry while the connection is
    // still ours (it moves into the shared `Db` state below); the shape gate
    // consumes it after the SAL handle is built. A registry that cannot be
    // read refuses (fail closed: an unobserved fleet is not a singleton).
    let sqlite_registered_agents = db::list_agents(&conn)
        .context("#3700: agent registry could not be read")?
        .len();

    // v0.7.0 SEC-2 (Cluster D, issue #767) — fail-OPEN diagnostic + the
    // operator-opt-in fail-CLOSED knob. When `governance_rules` has any
    // `enabled = 1` row AND no operator pubkey is resolved, the L1-6
    // loader honours every enabled row without signature verification
    // (pre-L1-6 compat mode). A SQL-write gadget that mutates
    // `governance_rules` can therefore install / flip rules without
    // operator consent.
    //
    // Default: surface a once-per-process `tracing::error!` so the
    // operator sees the fail-OPEN posture on every daemon start.
    //
    // Operator opt-in: `[governance] require_operator_pubkey = true`
    // promotes the diagnostic to a hard refusal — `bootstrap_serve`
    // returns an `anyhow::Error` and the daemon does NOT start. This
    // is the right posture for hardened deployments that want strict
    // enforcement BEFORE the pubkey lands.
    let enabled_rule_count = if targeting_postgres {
        0
    } else {
        crate::governance::rules_store::count_enabled_rules(&conn).unwrap_or(0)
    };
    let pubkey_resolved = crate::governance::rules_store::resolve_operator_pubkey().is_some();
    if enabled_rule_count > 0 && !pubkey_resolved {
        crate::governance::rules_store::log_missing_operator_pubkey_once(enabled_rule_count);
        // v1.0.0 #1961 (R23/R7) — the `asi-hard` posture forces this
        // config-backed governance knob to `true` (it is not env-backed, so
        // the boot pin-set cannot carry it — the posture bridges it here).
        let require_operator_pubkey = app_config
            .governance
            .as_ref()
            .is_some_and(|g| g.require_operator_pubkey)
            || crate::security_profile::is_asi_hard();
        if require_operator_pubkey {
            anyhow::bail!(
                "SEC-2 fail-closed: `[governance] require_operator_pubkey = true` is set but \
                 `governance_rules` contains {enabled_rule_count} enabled row(s) AND no \
                 operator pubkey is resolved (AI_MEMORY_OPERATOR_PUBKEY unset AND \
                 ~/.config/ai-memory/operator.key.pub absent). Refusing to start: a fail-OPEN \
                 L1-6 loader would honour every enabled rule without signature verification. \
                 Run `ai-memory rules keygen` + `ai-memory rules sign-seed` to activate L1-6, \
                 or unset `require_operator_pubkey` to accept the pre-L1-6 posture."
            );
        }
    }

    // v1.0.0 #3430 — the OTHER half of the SEC-2 story: a pubkey IS
    // resolved, rules ARE enabled, and yet the L1-6 load gate drops
    // every one of them (unsigned rows, or — the #3430 shape — signed
    // rows whose `enabled` was flipped beneath the signature by a raw
    // `UPDATE`). The block above stays silent there because a pubkey is
    // present, so the daemon used to boot with a ruleset the operator
    // believes is live while it enforces NOTHING. Name it at boot.
    // Diagnostic only: a dead rule is a degraded posture, not a reason
    // to refuse to start, and `ai-memory doctor` carries the same facts.
    if enabled_rule_count > 0 && pubkey_resolved {
        let operator_pubkey = crate::governance::rules_store::resolve_operator_pubkey();
        match crate::governance::rules_store::list(&conn) {
            Ok(rules) => {
                let inert: Vec<String> = rules
                    .into_iter()
                    .filter(|r| r.enabled)
                    .filter_map(|r| {
                        let state = crate::governance::rules_store::enforcement_state(
                            &r,
                            operator_pubkey.as_ref(),
                        );
                        (!state.is_enforced()).then(|| format!("{}({})", r.id, state.as_str()))
                    })
                    .collect();
                if !inert.is_empty() {
                    let inert_rules = inert.join(",");
                    tracing::warn!(%inert_rules, enabled_rule_count, "{M_INERT_RULES}");
                }
            }
            // Never swallow the read failure: a silent `unwrap_or_default`
            // here would report "no inert rules" for a table we could not
            // read, which is the exact class of lie #3430 is about.
            Err(e) => tracing::warn!(error = %e, "{M_AUDIT_RULES}"),
        }
    }

    // v0.7.0 L1-6 Deliverable E (issue #691) — install the substrate
    // governance pre-write hook BEFORE any write paths come live. The
    // hook consults the operator-signed `governance_rules` table for
    // a refusal verdict at every `storage::insert*` callsite; a
    // refusal short-circuits the SQL `INSERT` cleanly (no row
    // written, MemoryError::RefusedByGovernance bubbled).
    //
    // Layering: the hook is a `OnceLock<Box<Fn>>` in `src/storage/mod.rs`
    // — installation is one-shot for the process lifetime. CLI
    // one-shot binaries (`ai-memory store`, `ai-memory mine`, …)
    // never reach this codepath and so leave the hook empty by
    // design (operator standing directive: rules gate AGENT writes,
    // not the operator's direct CLI ops).
    //
    // The closure opens a fresh `Connection` per call (via
    // `db::open` against the same db_path) so it does NOT contend
    // with the substrate writer's lock held during `storage::insert`.
    // SQLite WAL mode allows the rule-read to proceed in parallel.
    // Failure to open the rule-consultation connection defaults to a
    // fail-closed synthetic refusal. The explicit consultation-only
    // fail-open override can permit it only after that refusal is durably
    // admitted to the deferred audit path.
    //
    // v0.7.0 Policy-Engine Item 3 (2026-05-14) — the hook now also
    // submits every refusal to the process-wide deferred-audit
    // queue via `check_agent_action_deferred`. The queue's
    // background drainer task chain-logs each refusal as a
    // `governance.refusal` row in `signed_events` AFTER the
    // in-flight `storage::insert` transaction has released its
    // lock. This closes the cryptographic-log gap that the prior
    // `_no_audit` variant left open (refusals were typed but not
    // chain-logged; the deadlock-avoidance came at the cost of
    // breaking the bypass-impossibility audit story for storage
    // writes).
    // v0.8.0 PE-4 (#1732) — crash-durable journal variant: boot recovery
    // (replay pre-crash refusals into signed_events) runs first, then the
    // queue is built with the journal so every submit is durable before
    // the mpsc send. Runs BEFORE the governance hooks install below
    // (replay-all-then-go-live).
    // `#10830` (`STD5-P1-1`) — skip spawning the SQLite deferred-audit drainer
    // when targeting PostgreSQL; `wire_store_and_spawn_workers` installs the
    // native PG drainer and wires both governance hooks to the selected queue.
    let deferred_audit = if targeting_postgres {
        None
    } else {
        let (queue, shutdown) =
            crate::storage::deferred_audit::install_deferred_audit_drainer_with_shutdown(db_path);
        let metrics = queue.metrics();
        log_deferred_audit_spawned();
        Some((queue, shutdown, metrics))
    };

    // v0.7.0 #991 — per-instance rule cache shared by the substrate
    // `GOVERNANCE_PRE_WRITE` storage hook, the `wire_check::GOVERNANCE_PRE_ACTION`
    // action hook, and the `AppState.rule_cache` field (HTTP handler call sites).
    let rule_cache: Arc<crate::governance::rule_cache::RuleCache> =
        Arc::new(crate::governance::rule_cache::RuleCache::new());

    Ok(SqliteBootContext {
        peer_set,
        explicit_api_key,
        normalized_api_key,
        tls_material,
        resolved_ttl,
        archive_on_gc,
        conn: Some(conn),
        sqlite_registered_agents,
        deferred_audit,
        rule_cache,
    })
}

/// Phase 2: embedder, HNSW boot warm-up, LLM client, federation config,
/// durability model disclosure, reranker install, and family-embedding precompute.
#[allow(clippy::too_many_lines)]
pub(super) async fn init_embedder_llm_and_federation(
    db_path: &Path,
    params: &ServeBootstrapParams<'_>,
    app_config: &AppConfig,
    sqlite: &mut Option<SqliteBootContext>,
) -> Result<ComputeBootContext> {
    let sq = sqlite
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("internal error: sqlite boot context already consumed"))?;
    let peer_set = &sq.peer_set;
    let resolved_ttl = sq.resolved_ttl.clone();
    let archive_on_gc = sq.archive_on_gc;
    let conn = sq
        .conn
        .take()
        .ok_or_else(|| anyhow::anyhow!("internal error: sqlite connection already moved"))?;
    // Issue #219: build the embedder + HNSW index up front so HTTP write
    // paths can populate them. Previously the daemon never constructed an
    // embedder, silently excluding every HTTP-authored memory from semantic
    // recall. Build only when the configured feature tier enables it —
    // keyword-only deployments keep their zero-dep, zero-RAM profile.
    // Daemon has no per-invocation tier override; honour the config tier.
    let feature_tier = app_config.effective_tier(None);
    let tier_config = feature_tier.config();
    let embedder = build_embedder(feature_tier, app_config, db_path).await;
    // #1579 B3 — async boot HNSW. The daemon binds with an EMPTY
    // index and becomes ready immediately; a background loader
    // (`spawn_vector_index_boot_load`) reads the stored embeddings
    // over its own connection, builds the graph on the #968 rebuild
    // thread, and swaps it in (INFO line on swap). Until then,
    // semantic recall serves its keyword/FTS blend and the #519
    // proactive conflict check uses its bounded-scan fallback. The
    // pre-#1579 synchronous build held boot for 40 s at 10k vectors
    // and >28 min at 100k (P1 audit).
    // v0.9 #1005 (G2) — the index is constructed with the
    // operator-resolved `[limits].vector_index_capacity` /
    // AI_MEMORY_VECTOR_INDEX_CAPACITY cap + the opt-in
    // hard-fail-at-cap mode, wiring the knob the eviction-rate ERROR
    // has named since v0.7.0 M8. Defaults preserve the legacy
    // 100k-evict-oldest behavior byte-identically.
    let index_limits = app_config.resolve_limits();
    // v1.0.0 #1860 — resolved through the backend-selecting funnel
    // (default backend unless the opt-in `vectorlite` feature + env
    // knob select the extension backend; fails closed to default).
    let vector_index_state: Arc<tokio::sync::RwLock<Option<Box<dyn hnsw::VectorSearchIndex>>>> =
        Arc::new(tokio::sync::RwLock::new(embedder.is_some().then(|| {
            hnsw::boxed_configured_index(
                index_limits.vector_index_capacity,
                index_limits.vector_index_hard_fail_at_cap,
            )
        })));
    if let Some(emb) = embedder.as_ref() {
        // v1.0.0 #2167 — boot ORDER is load-bearing (§3.3): embedder →
        // §5 adoption → §6 census → vector-index seed. Adoption stamps
        // legacy NULL-space rows so the seed filter (`AND embedding_space
        // = active`) does not drop them; the census WARNs on any residual
        // foreign/NULL space. Best-effort over a private connection — a
        // read-only / locked DB degrades to a skipped WARN, never an error
        // (recall then treats those rows as excluded — safe, degraded).
        let active_fp = emb.space_fingerprint();
        // v1.0.0 #2167 (S8) — seed the process-wide active-space so the
        // archive-RESTORE heal can classify a restored row's carried space
        // (active → keep vector; foreign/NULL → NULL the trio → backfill
        // re-embeds). Seeded here (not only at census) so restore works
        // even when the boot-maintenance DB open below fails.
        crate::embeddings::set_active_embedding_space(Some(active_fp.clone()));
        run_sqlite_embedding_space_boot_maintenance(db_path, &active_fp, emb.dim());
        let _boot_index_loader = spawn_vector_index_boot_load(
            db_path.to_path_buf(),
            active_fp,
            // v1.0.0 #2606 — the space fingerprint omits the dim, so the seed
            // filter needs the live embedder's width alongside it.
            emb.dim(),
            Arc::clone(&vector_index_state),
        );
    }

    // v0.7.0 L5 — build the LLM client for autonomy-hook capable tiers
    // (smart/autonomous). The HTTP `create_memory` handler reaches for
    // `app.llm` to call `auto_tag` (mirroring MCP `handle_store` at
    // `crate::mcp::handle_store` (auto-tag block)). When the configured tier has no
    // `llm_model` (keyword/semantic) or the Ollama endpoint is
    // unreachable, the client stays `None` and the hook silently
    // degrades to operator-supplied tags only.
    let llm = build_llm_client(feature_tier, app_config, db_path).await;

    let db_state: Db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        resolved_ttl,
        archive_on_gc,
    )));

    // Federation: parsed from --quorum-writes / --quorum-peers. Disabled
    // entirely when either is absent — daemon behaves exactly like
    // v0.6.0 in that case.
    let mut federation = federation::FederationConfig::build(
        params.quorum_writes,
        peer_set.peers(),
        std::time::Duration::from_millis(params.quorum_timeout_ms),
        params.quorum_client_cert,
        params.quorum_client_key,
        params.quorum_ca_cert,
        // v0.7.0 epic (ADR-001) — federation identity is resolved, not
        // hardcoded. Precedence: AI_MEMORY_FED_IDENTITY env >
        // `--federation-identity` operator config > the historical
        // `host:<hostname>` default. A blank flag is skipped by the
        // resolver, so it can never collapse the identity to empty.
        federation::identity::resolve_federation_identity(params.federation_identity),
        // v0.7.0 fold-A2A1.4 (#702) + #9382 + B6-H2 — thread ONLY the
        // normalized explicitly configured `[api] api_key` (blank/whitespace
        // collapsed to `None`, computed once in preflight so `#9354` emits
        // at most one boot WARN), NEVER `sq.normalized_api_key` (which may hold
        // the host-local `#2046` `<key_dir>/loopback-api-key` bootstrap key
        // that must never leak to outbound remote federation peers).
        sq.explicit_api_key.clone(),
    )
    .context("federation config")?;
    // #9996 — peers are deny-scoped unless AI_MEMORY_FED_PEER_OUTBOUND_SCOPE
    // opens them (a malformed value refuses boot); one WARN per unscoped peer.
    federation = federation::shared_source::install_for_serve(federation, peer_set)
        .context("federation outbound scope")?;

    // v1.0.0 TRACT G16 (#1830) — durability-model boot disclosure: the first
    // production consumer of `resolve_durability_model` (the #2213 audit's F6
    // no-consumer note). Reports the DOMINANT durability posture computed from
    // the REAL resolved config (synchronous PRAGMA level, quorum wiring, the
    // #2064 erasure cold tier) so operators see the durability they actually
    // have, not the durability they assume. `federation.is_some()` is the
    // peers-configured signal: `FederationConfig::build` returns `Some` only
    // when `--quorum-writes > 0` AND peers are configured.
    let durability_model = crate::durability::resolve_durability_model(
        crate::storage::connection::db_synchronous(),
        params.quorum_writes,
        federation.is_some(),
        crate::erasure::erasure_cold_tier_enabled(),
    );
    let dm = durability_model.label();
    let mn = durability_model.is_multi_node();
    tracing::info!("{M_DURABILITY_A}{dm}{M_DURABILITY_B}{mn})");

    let mut task_handles: Vec<JoinHandle<()>> = Vec::new();
    let blocking_tasks = Arc::new(AtomicUsize::new(0));

    if let Some(ref fed) = federation {
        let (w, n, t) = (fed.policy.w, fed.peer_count(), params.quorum_timeout_ms);
        tracing::info!("{M_FED_A}{w}{M_FED_B}{n}{M_FED_C}{t}ms");
        // v0.6.0.1 (#320) — post-partition catchup poller. Closes the gap
        // where a rejoining node only sees post-resume writes.
        //
        // v0.7.0 M3 — the catchup loop now plumbs the SAL store handle
        // through (instead of `db::insert_if_newer`) so postgres-backed
        // daemons route peer pushes to postgres. The actual spawn is
        // deferred until after `build_store_handle` resolves the
        // `Arc<dyn MemoryStore>` — see the post-store-build block below.
        if params.catchup_interval_secs > 0 {
            let (n, s) = (fed.peer_count(), params.catchup_interval_secs);
            tracing::info!("{M_CATCHUP_A}{n}{M_CATCHUP_B}{s}s");
        } else {
            tracing::info!("catchup loop disabled (--catchup-interval-secs=0)");
        }
    }

    // v0.7.0 A5 — resolve the effective MCP tool profile for the HTTP
    // path so `/capabilities` v3 reports honest loaded/total counts.
    // Mirrors the MCP-mode resolution at src/daemon_runtime.rs:501;
    // unresolvable profile (e.g., bad config.toml) falls back to
    // Profile::core() rather than blocking HTTP boot.
    let resolved_profile = app_config
        .effective_profile(None)
        .unwrap_or_else(|_| crate::profile::Profile::core());
    let mcp_config_for_http = app_config.mcp.clone();

    // v0.7.0 B3-fix2 — gate the family-descriptor embedding precompute
    // behind `AI_MEMORY_PRECOMPUTE_FAMILY_EMBEDDINGS=1`, default OFF.
    //
    // ## Why default-OFF
    //
    // The B3 precompute is forward-infrastructure for B2's
    // `memory_smart_load(intent)`, which is not yet wired into any HTTP
    // or MCP handler — `best_family_match` is dead code in production
    // today (only one unit test calls it). Running 8 detached embeds at
    // boot therefore buys nothing for current callers but does compete
    // for the embedder's `std::sync::Mutex<BertModel>` against every
    // request that needs to embed (notify content, sync_push row
    // refresh, recall query, single-row create_memory).
    //
    // Under heavy parallel `cargo test` load (every integration test
    // spawns its own `ai-memory serve` subprocess, saturating CPU),
    // that contention pushes federation-quorum windows over the 5 s
    // ack budget — observed locally as `http_notify_fans_out_…` 503s
    // and `test_serve_mtls_…` POST timeouts that did not occur on
    // `origin/main` and disappear when the precompute is gated off.
    // Even the prior B3-fix's "detached spawn_blocking" form does not
    // help: the contention is on the embedder mutex inside `embed()`,
    // not on the tokio scheduler.
    //
    // ## Cell semantics preserved
    //
    // `AppState::family_embeddings` stays `Arc<RwLock<Option<…>>>` so
    // B2 can flip the env var on (or remove the gate entirely) the
    // day the smart loader actually consumes the cache, without an
    // `AppState` field-shape change. `None` continues to mean "not
    // yet populated" and `best_family_match` already short-circuits
    // to its non-embedding fallback in that state.
    let family_embeddings: Arc<
        tokio::sync::RwLock<Option<Vec<(crate::profile::Family, Vec<f32>)>>>,
    > = Arc::new(tokio::sync::RwLock::new(None));
    let embedder_arc = Arc::new(embedder);

    let precompute_family_embeddings_enabled =
        std::env::var("AI_MEMORY_PRECOMPUTE_FAMILY_EMBEDDINGS")
            .ok()
            .as_deref()
            == Some("1");
    spawn_family_embedding_precompute_if_enabled(
        &mut task_handles,
        &blocking_tasks,
        precompute_family_embeddings_enabled,
        &family_embeddings,
        &embedder_arc,
    );

    Ok(ComputeBootContext {
        tier_config,
        embedder_arc,
        vector_index_state,
        llm,
        db_state,
        federation,
        task_handles,
        blocking_tasks,
        resolved_profile,
        mcp_config_for_http,
        family_embeddings,
    })
}

/// Phase 3: post-open shape assessment, DLQ/catchup/AGE/backfill/credential
/// workers, enrolled agent-key registry & boot gates, FTS integrity, `AppState`
/// assembly, periodic maintenance loops, and `ApiKeyState` construction.
#[allow(clippy::too_many_lines, clippy::too_many_arguments, deprecated)]
pub(super) async fn wire_store_and_spawn_workers(
    db_path: &Path,
    params: &ServeBootstrapParams<'_>,
    app_config: &AppConfig,
    sqlite: SqliteBootContext,
    compute: ComputeBootContext,
    active_keypair: Option<crate::identity::keypair::AgentKeypair>,
    daemon_keypair_outcome: Option<crate::identity::keypair::EnsureOutcome>,
    storage_backend: crate::handlers::StorageBackend,
    #[cfg(feature = "sal")] store_handle: Arc<dyn crate::store::MemoryStore>,
    #[cfg(feature = "sal-postgres")] pg_store: Option<Arc<crate::store::postgres::PostgresStore>>,
    #[cfg(feature = "sal")] backfill_admin_ctx: crate::store::CallerContext,
    #[cfg(feature = "sal")] pg_maint_admin_ctx: crate::store::CallerContext,
) -> Result<(ServeBootstrap, bool)> {
    #[allow(unused_mut)]
    let SqliteBootContext {
        normalized_api_key,
        tls_material,
        resolved_ttl,
        sqlite_registered_agents,
        mut deferred_audit,
        rule_cache,
        ..
    } = sqlite;
    let ComputeBootContext {
        tier_config,
        embedder_arc,
        vector_index_state,
        llm,
        db_state,
        mut federation,
        mut task_handles,
        blocking_tasks,
        resolved_profile,
        mcp_config_for_http,
        family_embeddings,
    } = compute;

    // v1.0.0 #3700 — the store-derived shape signal: a registry of
    // `FLEET_REGISTRY_MIN_AGENTS` or more agents is multi-agent by
    // declaration. Read from the REAL store of this deployment (the SAL
    // handle on postgres, the local connection on sqlite). A registry that
    // cannot be read refuses (fail closed: an unobserved fleet is not a
    // singleton).
    {
        #[cfg(feature = "sal")]
        let registered_agents =
            if matches!(storage_backend, crate::handlers::StorageBackend::Sqlite) {
                sqlite_registered_agents
            } else {
                crate::store::MemoryStoreIntrospectionKg::list_agents(&*store_handle)
                    .await
                    .context("#3700: agent registry could not be read from the store")?
                    .len()
            };
        #[cfg(not(feature = "sal"))]
        let registered_agents = sqlite_registered_agents;
        // A registry-raised observed floor is a WARN and a recorded mismatch —
        // never a refusal and never a re-posture (promotion is an operator act).
        let peers = crate::federation::peer_posture::observe(None);
        let _ = crate::config::shape::detector::assess_post_open(registered_agents, &peers);
    }

    // v1.0.0 #2167 §5/§6 pg twin — on a POSTGRES-backed daemon the sqlite
    // boot-maintenance above ran against the LOCAL (empty) sqlite file, so
    // the postgres corpus was never adopted/censused: every pre-v84 legacy
    // row is `embedding_space NULL` and the S4 recall predicate excludes it
    // PERMANENTLY with no signal and no heal (#2179). Run the postgres twins
    // here — now that `build_store_handle` has returned the typed store —
    // against the actual pg corpus, in the same load-bearing adopt→census
    // order, [G1]/[G2]-guarded identically to the sqlite path. Synchronous
    // (awaited before the router serves) so the first post-upgrade recall is
    // identical to pre-v84 (the §5 no-nuke proof obligation), on BOTH
    // backends. The serve-boot backfill sweep (spawned below) heals any
    // [G1]/[G2]-blocked NULL-space rows by re-embedding from durable text.
    #[cfg(feature = "sal-postgres")]
    if matches!(storage_backend, crate::handlers::StorageBackend::Postgres)
        && let Some(ref pg) = pg_store
    {
        // `#10830` (`STD5-P1-1`) — PostgreSQL parity for SEC-2
        // `require_operator_pubkey` + `#3430` inert-rules boot audit, plus
        // native PostgreSQL deferred-audit drainer writing `governance.refusal`
        // rows into PostgreSQL `signed_events` instead of the SQLite sidecar.
        let require_operator_pubkey = app_config
            .governance
            .as_ref()
            .is_some_and(|g| g.require_operator_pubkey)
            || crate::security_profile::is_asi_hard();
        pg.audit_governance_rules_posture(require_operator_pubkey)
            .await
            .context("postgres governance rules posture audit (#10830 STD5-P1-1)")?;
        if let Some((_, old_shutdown, _)) = deferred_audit.take() {
            let _ = old_shutdown.close_and_flush(Duration::from_secs(2)).await;
        }
        let (pg_queue, pg_shutdown) = pg.install_deferred_audit_drainer();
        let pg_metrics = pg_queue.metrics();
        log_deferred_audit_spawned();
        deferred_audit = Some((pg_queue, pg_shutdown, pg_metrics));

        if let Some(emb) = embedder_arc.as_ref() {
            let active_fp = emb.space_fingerprint();
            pg.embedding_space_boot_maintenance(&active_fp, emb.dim())
                .await;
        }
    }

    let (deferred_audit_queue, deferred_audit_shutdown, deferred_audit_metrics) = deferred_audit
        .unwrap_or_else(|| {
            let (queue, shutdown) =
                crate::storage::deferred_audit::install_deferred_audit_drainer_with_shutdown(
                    db_path,
                );
            let metrics = queue.metrics();
            log_deferred_audit_spawned();
            (queue, shutdown, metrics)
        });

    // `#10830` (`STD5-P1-1`) / v0.7.0 `#1017` — install both process-wide
    // governance hooks AFTER selecting the active backend's deferred-audit
    // drainer so PG daemons bind the live PG `deferred_audit_queue` rather than
    // a closed SQLite sidecar queue, and use the sidecar-safe open on PG so an
    // empty local SQLite sidecar cannot trip `AI_MEMORY_REQUIRE_ROLLBACK_CHECK=1`.
    let hook_conn_res = if matches!(storage_backend, crate::handlers::StorageBackend::Postgres) {
        db::open_sidecar_skip_rollback_check(db_path)
    } else {
        db::open(db_path)
    };
    let hook_consultation_conn: Option<Arc<std::sync::Mutex<rusqlite::Connection>>> =
        match hook_conn_res {
            Ok(c) => Some(Arc::new(std::sync::Mutex::new(c))),
            Err(e) => {
                tracing::warn!(
                    target: "ai_memory::daemon_runtime",
                    "v0.7.0 #1017: failed to open hook consultation connection at {}: {}; \
                     governance hooks will fail closed unless the explicit consultation-only \
                     fail-open override is enabled and durable audit admission succeeds",
                    crate::url_display::db_path_display(db_path),
                    e,
                );
                None
            }
        };
    crate::hooks::governance_install::install_governance_pre_write_hook(
        db_path,
        &deferred_audit_queue,
        &rule_cache,
        hook_consultation_conn.clone(),
    );
    crate::hooks::governance_install::install_governance_pre_action_hook(
        db_path,
        &deferred_audit_queue,
        &rule_cache,
        hook_consultation_conn,
    );

    // v0.7.0 Track D #933 — federation push DLQ sink. Resolved here
    // (after `build_store_handle` returns the typed store) so the
    // `broadcast_store_quorum` fanout can land DLQ rows on per-peer
    // failure. Sqlite-backed daemons get the shared `Db` mutex sink;
    // postgres-backed daemons get the pool-backed sink. The chosen
    // sink is also handed to the `replay_federation_push_dlq` worker
    // spawned below so the same DLQ rows the broadcast wrote are the
    // ones the worker drains.
    //
    // #2678 — wire the federation push DLQ on EVERY build. Pre-fix this
    // was `#[cfg(feature = "sal")]`, so the default shipped binary dropped
    // failed fanouts while the table + depth gauge still advertised a
    // healthy empty DLQ. SqliteDlqSink is not postgres-gated; only the
    // PostgresDlqSink arm needs sal-postgres.
    if let Some(ref mut fed) = federation {
        #[cfg(feature = "sal")]
        let sink: std::sync::Arc<dyn federation::FederationDlqSink> = match storage_backend {
            #[cfg(feature = "sal-postgres")]
            crate::handlers::StorageBackend::Postgres => {
                if let Some(ref pg) = pg_store {
                    std::sync::Arc::new(federation::push_dlq::PostgresDlqSink::new(
                        std::sync::Arc::clone(pg),
                    ))
                } else {
                    // err-lowercase-msg / obs-structured-fields: single format
                    // string (adjacent literals are NOT valid inside tracing! args).
                    tracing::warn!("{M_DLQ_DOWNCAST}");
                    std::sync::Arc::new(
                        federation::push_dlq::SqliteDlqSink::new(db_state.clone())
                            .await
                            .map_err(|e| anyhow::anyhow!(e))?,
                    )
                }
            }
            // #1580 / F5.11 — dedicated connection so the replay worker
            // never contends the shared HTTP writer mutex.
            _ => std::sync::Arc::new(
                federation::push_dlq::SqliteDlqSink::new(db_state.clone())
                    .await
                    .map_err(|e| anyhow::anyhow!(e))?,
            ),
        };
        #[cfg(not(feature = "sal"))]
        let sink: std::sync::Arc<dyn federation::FederationDlqSink> = std::sync::Arc::new(
            federation::push_dlq::SqliteDlqSink::new(db_state.clone())
                .await
                .map_err(|e| anyhow::anyhow!(e))?,
        );
        fed.dlq_sink = Some(sink);
    }

    // v1.0.0 #2446 — erasure-outbox drainability marker. The MCP / CLI
    // erasure funnels queue a federated erasure ONLY when this marker is
    // present, so the marker is what BOUNDS the outbox: a deployment
    // nothing will drain accumulates ZERO rows, forever.
    //
    // Stamped only when ALL THREE hold: federation is configured, the
    // build carries `--features sal` (the whole push-DLQ surface is gated
    // on it, so a default-features binary has no replay worker), and the
    // resolved sink is the SQLITE one — i.e. the worker drains the SAME
    // file the MCP / CLI processes write to. A postgres-backed `serve`
    // drains the POSTGRES table and never this sqlite file, so promising
    // propagation there would be a lie (and MCP stdio is sqlite-only by
    // construction anyway, CLAUDE.md #1675/n24). Every other boot CLEARS
    // it, so turning federation off self-heals on the next start.
    {
        #[cfg(feature = "sal")]
        let drainable_peers: Option<usize> = federation.as_ref().and_then(|fed| {
            matches!(storage_backend, crate::handlers::StorageBackend::Sqlite)
                .then(|| fed.peer_count())
        });
        #[cfg(not(feature = "sal"))]
        let drainable_peers: Option<usize> = None;
        let guard = db_state.lock().await;
        federation::erasure_outbox::apply_drainability(&guard.0, drainable_peers);
    }

    // v0.7.0 M3 — spawn the federation catchup loop now that the SAL
    // store handle has resolved. The loop dispatches each peer-pulled
    // memory through `store.apply_remote_memory` (postgres-aware) on
    // `--features sal` builds; legacy builds fall back to the
    // `db::insert_if_newer` sqlite path.
    if let Some(ref fed) = federation
        && params.catchup_interval_secs > 0
    {
        let interval = std::time::Duration::from_secs(params.catchup_interval_secs);
        // #1580 — dedicated connection for the catchup/replication loop so
        // its sync-state reads (`sync_state_load`) and writes
        // (`sync_state_observe`, the legacy `insert_if_newer` fallback)
        // never contend the shared HTTP writer mutex. The loop only ever
        // reads tuple field `.0` (the connection), so the resolved-TTL /
        // archive flag carried alongside are inert here but kept so the
        // `Db` tuple shape matches.
        let catchup_db: Db = {
            let conn = if matches!(storage_backend, crate::handlers::StorageBackend::Postgres) {
                db::open_sidecar_skip_rollback_check(db_path)?
            } else {
                db::open(db_path)?
            };
            let (resolved_ttl, archive_on_gc) = {
                let guard = db_state.lock().await;
                (guard.2.clone(), guard.3)
            };
            Arc::new(Mutex::new((
                conn,
                db_path.to_path_buf(),
                resolved_ttl,
                archive_on_gc,
            )))
        };
        #[cfg(feature = "sal")]
        {
            task_handles.push(federation::spawn_catchup_loop_with_store(
                fed.clone(),
                catchup_db,
                Some(store_handle.clone()),
                interval,
            ));
        }
        #[cfg(not(feature = "sal"))]
        {
            task_handles.push(federation::spawn_catchup_loop(
                fed.clone(),
                catchup_db,
                interval,
            ));
        }

        // v0.7.0 Track D #933 — federation push DLQ replay worker.
        // Polls the DLQ at the same cadence as the catchup loop and
        // re-attempts `post_once` against each peer until the row
        // Acks. The worker maintains the
        // `ai_memory_federation_push_dlq_depth` Prometheus gauge.
        // #2678 — replay worker follows the sink, not the sal feature.
        if let Some(sink) = fed.dlq_sink.clone() {
            task_handles.push(federation::spawn_replay_federation_push_dlq(
                fed.clone(),
                sink,
                interval,
            ));
            tracing::info!("{M_DLQ_REPLAY}{}s", params.catchup_interval_secs);
        }
    }

    // #1735 (Pillar-4 4.C) — spawn the cold-path AGE-projection drainer on a
    // postgres backend. Independent of federation: deferred link writes enqueue
    // to `kg_projection_outbox` in the same tx as the relational row, and this
    // worker projects them into `memory_graph` out-of-band (drain-once
    // boot-recovery + periodic tick, supervised).
    //
    // v1.0.0 batch-2 (cross-backend parity) — spawned in SYNC mode too. Sync
    // mode used to enqueue nothing, so the drainer was pointless there; it now
    // RECORDS an unreconciled item whenever an AGE runtime failure prevents the
    // inline projection (link insert) or unprojection (hard delete), instead of
    // swallowing the failure and leaving the graph permanently divergent from
    // the relational source of truth. Those records need the same self-heal.
    // On a healthy sync deployment the queue is empty and each tick is one
    // indexed no-op count — the cost of the always-on drainer is negligible
    // against a silent, permanent relational-vs-graph divergence.
    #[cfg(feature = "sal-postgres")]
    {
        let deferred = matches!(
            crate::config::age_projection_mode(),
            crate::config::AgeProjectionMode::Deferred
        );
        if let Some(ref pg) = pg_store {
            let interval = std::time::Duration::from_secs(if params.catchup_interval_secs > 0 {
                params.catchup_interval_secs
            } else {
                30
            });
            task_handles.push(std::sync::Arc::clone(pg).spawn_drainer(interval));
            let mode = if deferred { "deferred" } else { "sync" };
            let secs = interval.as_secs();
            tracing::info!("{M_KG_DRAINER_A}{mode}{M_KG_DRAINER_B}{secs}s");
        } else if deferred {
            tracing::warn!("{M_AGE_NO_DRAINER}");
        }
    }

    // #1579 A4 — serve-boot embedding-backfill sweep over the SAL
    // store. The legacy backfill (`crate::mcp::run_embedding_backfill*`)
    // is rusqlite-`Connection`-bound and runs ONLY at MCP stdio boot,
    // so postgres-backed daemons (which exist exclusively behind
    // `serve --store-url postgres://…`) never re-embedded the rows the
    // v29 embedding-dim migration NULLed — fleet semantic recall was
    // dead (P3 audit: 37/7,994 rows embedded, 0 backfill journal
    // lines). This sweep drains `MemoryStore::list_unembedded` in
    // bounded `[embeddings].backfill_batch` chunks through the daemon
    // embedder. v1.0.0 #2639 — SQLite-backed serve daemons are NO LONGER a
    // structural no-op here: `SqliteStore` now implements `list_unembedded`,
    // so an HTTP-only `ai-memory serve --db x.db` (which never runs the MCP
    // stdio boot backfill) finally repairs its own unembedded rows instead of
    // leaving them permanently invisible to semantic / hybrid recall. Detached
    // task: boot readiness never blocks on the sweep.

    #[cfg(feature = "sal")]
    if embedder_arc.is_some() {
        let backfill_store = store_handle.clone();
        let backfill_embedder = embedder_arc.clone();
        let backfill_batch = usize::try_from(app_config.resolve_embeddings().backfill_batch)
            .unwrap_or(crate::mcp::DEFAULT_EMBED_BACKFILL_BATCH_SIZE);
        task_handles.push(tokio::spawn(async move {
            let Some(emb) = backfill_embedder.as_ref() else {
                return;
            };
            let written = crate::store::run_embedding_backfill_on_store(
                backfill_store.as_ref(),
                &backfill_admin_ctx,
                emb,
                backfill_batch,
            )
            .await;
            if written > 0 {
                tracing::info!("{M_BACKFILL_A}{written}{M_BACKFILL_B}");
            }
        }));
    }

    // FED-P3b — outbound credential renewal worker. When this node holds a
    // CA-issued credential file (`AI_MEMORY_FED_CRED_PATH`), keep it fresh:
    // an external issuer rewrites the short-lived credential on renewal and
    // this worker swaps it into the live send path without a daemon
    // restart. Independent of the catchup interval; a no-op (not spawned)
    // when no credential path is configured.
    if federation.is_some()
        && std::env::var(federation::identity::credential::FED_CREDENTIAL_PATH_ENV).is_ok()
    {
        let renewal_interval = Duration::from_secs(
            federation::identity::renewal::DEFAULT_RENEWAL_INTERVAL_SECS.unsigned_abs(),
        );
        task_handles.push(
            federation::identity::renewal::spawn_refresh_outbound_credential(
                db_state.clone(),
                renewal_interval,
            ),
        );
        tracing::info!("{M_CRED_RENEWAL}{}s", renewal_interval.as_secs());
    }

    if matches!(storage_backend, crate::handlers::StorageBackend::Postgres) {
        tracing::warn!("{M_PG_WAVE3}");
    }

    // #2044 (v1.0.0, #2032-A / H1 IDOR + M1 admin spoof) — boot-seed the
    // per-agent api-key principal map ONCE + resolve the identity-binding
    // posture. ONE `Arc` is shared (cloned) into BOTH `AppState` (the gates
    // re-derive the caller's AuthLevel from it) and `ApiKeyState` (the
    // middleware accepts + binds per-agent keys), so both surfaces observe the
    // same enrolled set. Pure in-memory afterwards — no per-request DB hit on
    // the hot path (respects the #2032 M3/L2 expensive-verify DoS layering).
    let http_identity_mode = crate::config::http_attested_identity_mode();
    let enrolled_agent_keys: crate::handlers::identity_binding::EnrolledAgentKeys = {
        #[cfg(feature = "sal")]
        {
            match store_handle.list_agent_api_keys().await {
                Ok(rows) => crate::handlers::identity_binding::EnrolledAgentKeys::from_map(
                    rows.into_iter().collect(),
                ),
                Err(e) => {
                    tracing::warn!(target: T_AUTH, "{M_KEYS_LOAD_A}{e}{M_KEYS_LOAD_B}");
                    crate::handlers::identity_binding::EnrolledAgentKeys::load_failed()
                }
            }
        }
        #[cfg(not(feature = "sal"))]
        {
            let guard = db_state.lock().await;
            match crate::db::list_agent_api_keys(&guard.0) {
                Ok(rows) => crate::handlers::identity_binding::EnrolledAgentKeys::from_map(
                    rows.into_iter().collect(),
                ),
                Err(e) => {
                    tracing::warn!(target: T_AUTH, "{M_KEYS_LOAD_A}{e}{M_KEYS_LOAD_B}");
                    crate::handlers::identity_binding::EnrolledAgentKeys::load_failed()
                }
            }
        }
    };

    let enrolled_agent_keys = Arc::new(enrolled_agent_keys.with_monitoring(
        app_config.monitoring.clone().unwrap_or_default(),
        params.tls_cert.is_some() && params.tls_key.is_some(),
    ));

    // #3065 (Wave-2 Cluster B, cert-core) — the ADMIN_HEADER_TRUST identity
    // boot-gate. Header-asserted identity (AI_MEMORY_ADMIN_HEADER_TRUST=1 +
    // X-Agent-Id) is sound ONLY behind a SINGLE-fingerprint mTLS proxy: one
    // client cert ⇒ one asserted identity. Under the certified / asi-hard
    // posture the daemon REFUSES to boot when header-trust is on AND per-agent
    // binding is inactive AND the inbound mTLS allowlist does not admit exactly
    // one fingerprint. Decided ONCE here at boot (never a per-request
    // cardinality flip — that would split-brain a mid-rollout mesh). The
    // input-resolution + refusal wiring is factored into
    // `enforce_admin_header_trust_boot_gate` so it is unit-testable end-to-end.
    enforce_admin_header_trust_boot_gate(
        http_identity_mode,
        enrolled_agent_keys.len(),
        params.mtls_allowlist,
    )
    .await?;

    // #7707 — admin elevation is key-attested once keys are enrolled; say so at
    // boot for every allowlisted admin id that has no enrolled key (REFUSE under
    // the certified / asi-hard posture, as #3065 does).
    enforce_unattested_admin_boot_gate(
        http_identity_mode,
        enrolled_agent_keys.snapshot().as_ref(),
        &resolve_admin_agent_ids(app_config.admin.as_ref()),
    )?;

    // v1.0.0 #3418 — LIVE refresh of the per-agent api-key registry.
    //
    // The enrolled set above is a boot snapshot; without this loop an
    // enrollment needs a daemon restart to be honoured and — the security
    // half — a REVOKED key keeps authenticating until that restart. The loop
    // re-reads the CONFIGURED backend (so it works on the certified postgres
    // tier, not just sqlite) and installs a whole new snapshot; readers see
    // either the old map or the new one, never a partial one.
    //
    // Degrade, never corrupt: a failed read KEEPS the last known good
    // snapshot and WARNs. Dropping to empty on a transient store blip would
    // silently disarm the identity gate (`enforce_for_request` is inert on an
    // empty map), which is the one outcome worse than staleness.
    //
    // Detached + interval-paced, so a slow store can never add latency to the
    // request auth path (the #2032 M3/L2 expensive-verify layering).
    let agent_key_refresh = crate::handlers::identity_binding::resolve_agent_key_refresh_interval();
    let note = crate::handlers::identity_binding::refresh_posture_note(agent_key_refresh);
    tracing::info!(target: T_AUTH, "{note}");
    if let Some(interval) = agent_key_refresh {
        let registry = enrolled_agent_keys.clone();
        #[cfg(feature = "sal")]
        let refresh_store = store_handle.clone();
        #[cfg(not(feature = "sal"))]
        let refresh_db = db_state.clone();
        task_handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            // A missed tick must not burst-replay: one refresh per window.
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The first tick fires immediately; skip it (we just loaded at boot).
            ticker.tick().await;
            loop {
                ticker.tick().await;
                // #9336 — sealed refresh entrypoints acquire the load ticket
                // and read directly from the authoritative store inside the
                // ticket window (no caller-supplied closure can inject stale
                // pre-read rows).
                #[cfg(feature = "sal")]
                crate::handlers::identity_binding::refresh_agent_keys_from_store(
                    &registry,
                    refresh_store.as_ref(),
                )
                .await;
                #[cfg(not(feature = "sal"))]
                crate::handlers::identity_binding::refresh_agent_keys_from_sqlite(
                    &registry,
                    &refresh_db,
                )
                .await;
            }
        }));
    }

    // #3155 — an operator who deliberately set
    // `AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY=enforce` with ZERO enrolled
    // per-agent keys used to get no signal at all about that posture. Since
    // #9341 B-1 the funnel refuses every unproven named caller in it, so only
    // the anonymous principal and certificate-mapped callers are served. Boot
    // says so — WARN under
    // the default posture (never a silently-tightened default), REFUSE under
    // `asi-hard`, which does not permit a security control to be disabled.
    // Same shape as the #1570 admin-gate boot WARN below and the #3065 gate
    // above. The verdict itself is the pure
    // `identity_binding::inert_enforce_boot_reason`.
    if let Some(reason) = crate::handlers::identity_binding::inert_enforce_boot_reason(
        http_identity_mode,
        enrolled_agent_keys.len(),
    ) {
        if crate::security_profile::is_asi_hard() {
            anyhow::bail!(reason);
        }
        tracing::warn!(target: crate::handlers::HTTP_AUTH_TRACE_TARGET, "{reason}");
    }

    // v1.0.0 #2579 — the cached FTS5 integrity verdict `/health` renders.
    // Built BEFORE the router so the handler and the background checker
    // share one `Arc`; the checker itself is spawned below, on its own
    // connection, so its multi-second O(corpus) pass can never block the
    // O(1) probe (which would silently re-create the probe-timeout kill
    // this change exists to remove).
    //
    // SQLITE ONLY, and that is a correctness gate rather than an
    // optimisation: `db_path` names the local sqlite file, which on a
    // `--store-url postgres://…` daemon is a near-empty sidecar, NOT the
    // corpus being served. Checking it there and rendering the verdict at
    // `/health` would assert integrity over a database nobody reads — the
    // #2444 "reports success while doing nothing" shape, manufactured by
    // the very change that removes it. A postgres daemon leaves the status
    // at its `Default` (interval `0`), so `/health` renders
    // `fts_integrity: disabled` next to `checks.fts_index: not_applicable`
    // (postgres has no FTS5 index — it uses a stored `tsvector` + GIN).
    let fts_integrity_enabled =
        !matches!(storage_backend, crate::handlers::StorageBackend::Postgres);
    let fts_integrity_interval = if fts_integrity_enabled {
        crate::background::fts_integrity::resolve_interval()
    } else {
        Duration::from_secs(0)
    };
    let fts_integrity_status =
        Arc::clone(&crate::runtime_context::RuntimeContext::global_arc().fts_integrity);
    fts_integrity_status.set_interval_secs(fts_integrity_interval.as_secs());

    // v1.0.0 #2630 — adopt a DURABLY-recorded failed verdict before the router
    // is built, so the very first `/health` scrape of this process already
    // answers 503. Without this, an orchestrator's response to a failing
    // liveness probe (restart the container) CLEARED the fail-closed verdict:
    // the new process started `Pending` → 200 → served keyword recall over a
    // corrupt index for the whole startup-spread window → re-failed → restart,
    // a flap driven by the very signal meant to take the node out of rotation.
    // Gated on the same sqlite-only predicate as the checker itself: on a
    // postgres-backed daemon the local sqlite file is a near-empty sidecar, not
    // the served corpus, so a verdict about it must not fence the node. Gated
    // AGAIN on a non-zero cadence inside the helper: an adopted failure is
    // cleared only by a fresh passing check, so adopting one on a node whose
    // checker is DISABLED would fence it at 503 with no in-band way back.
    if fts_integrity_enabled {
        crate::background::fts_integrity::adopt_persisted_verdict_if_enforceable(
            db_path,
            &fts_integrity_status,
            fts_integrity_interval,
        );
    }

    let mut app_state = AppState {
        db: db_state.clone(),
        resolved_ttl: Arc::new(resolved_ttl),
        embedder: embedder_arc,
        vector_index: vector_index_state,
        federation: Arc::new(federation),
        tier_config: Arc::new(tier_config),
        scoring: Arc::new(app_config.effective_scoring()),
        profile: Arc::new(resolved_profile),
        mcp_config: Arc::new(mcp_config_for_http),
        active_keypair: Arc::new(active_keypair),
        family_embeddings,
        storage_backend,
        #[cfg(feature = "sal")]
        store: store_handle.clone(),
        llm: Arc::new(crate::reload::SwappableLlm::new(llm)),
        // v0.7.0 L15 — dedicated auto_tag model from config.toml. #3819: use
        // the effective resolver so `[llm.auto_tag].model` (the #1146
        // replacement `config migrate` writes) is honoured, not silently
        // dropped in favour of the legacy flat `auto_tag_model` alone.
        auto_tag_model: Arc::new(app_config.effective_auto_tag_model()),
        // v0.7.0 H8 (round-2) — per-LLM-call timeout (default 30s).
        llm_call_timeout: Duration::from_secs(app_config.effective_llm_call_timeout_secs()),
        // v0.7.0 H5 (round-2) — fresh per-process replay cache + the
        // resolved `[verify] require_nonce` toggle. Default `false`
        // preserves verify-anytime semantics for unmigrated clients;
        // operators opt into strict mode via `config.toml`.
        replay_cache: Arc::new(crate::identity::replay::ReplayCache::new()),
        verify_require_nonce: resolve_verify_require_nonce(
            app_config,
            crate::security_profile::is_asi_hard(),
        )?,
        // #9192 — a bounded hit cache only. The durable claim runs at each
        // call site against the store the request uses (`app.store` on
        // PostgreSQL, `app.db` on sqlite), so a nonce is admitted at most once
        // per store; a store failure is 503 `nonce_store_unavailable`.
        federation_nonce_cache: Arc::new(crate::identity::replay::FederationNonceCache::new()),
        // v0.7.0 (issue #519) — resolved autonomous_hooks flag for the
        // HTTP create_memory path's proactive conflict-detection
        // helper. Falls back to false when unset (preserves v0.6.x
        // post-hoc-only contradiction surface).
        autonomous_hooks: app_config.effective_autonomous_hooks(),
        // #2587 — placeholder; the real `Sender` is wired below via
        // `auto_tag_worker::spawn`, which itself needs `app_state.clone()`
        // (a chicken-and-egg the placeholder-then-assign shape resolves:
        // the worker's OWN clone of `AppState` never sends to itself, so
        // its `auto_tag_queue` field being `None` at spawn time is
        // irrelevant).
        auto_tag_queue: None,
        // #2984/#2986 — placeholder; the real handle is wired below (and
        // only on a SQLITE-backed daemon — see the spawn site).
        atomise_queue: None,
        // `#10830` (`PERF-P1-4`) — placeholder; wired below onto
        // `app_state.runtime.background_tasks` + `shutdown_token`.
        recall_obs_queue: None,
        // v0.7.0 (issue #518) — resolved recall_scope defaults from
        // `[agents.defaults.recall_scope]`. None preserves v0.6.x
        // recall semantics (no splice on session_default=true).
        recall_scope: Arc::new(app_config.effective_recall_scope().cloned()),
        // v0.7.0 Policy-Engine Item 3 — deferred-audit producer handle.
        // Always Some on bootstrap_serve (the drainer was spawned
        // above before the storage hook installed). Wrapped in
        // Arc<Option<...>> per the AppState clone-cheap idiom.
        deferred_audit_queue: Arc::new(Some(deferred_audit_queue)),
        // v0.7.0 SHIP cluster (#946 / #957 / #960 / #961, 2026-05-20)
        // — operator-configured `[admin] agent_ids = [...]` allowlist.
        // `validated_agent_ids()` drops malformed entries with a
        // `warn` log so a single typo cannot lock the operator out;
        // an absent `[admin]` block resolves to an empty Vec which
        // closes every admin-class endpoint by default.
        //
        // #976 (2026-05-20): `AI_MEMORY_ADMIN_AGENT_IDS` env var
        // overrides the config-file allowlist. Comma-separated list of
        // agent_ids; `*` is the wildcard (everyone is admin —
        // appropriate for test daemons + container deploys where the
        // allowlist comes from orchestration secrets, not config.toml).
        // Same `validate_agent_id` filter applies; malformed entries
        // warn + drop. Precedence: env var > `[admin]` config block.
        admin_agent_ids: Arc::new(resolve_admin_agent_ids(app_config.admin.as_ref())),
        // v0.7.0 #991 — share the per-instance rule cache constructed
        // above (and already wired into both hook closures) with the
        // HTTP handler entry points. One cache per daemon lifetime.
        rule_cache: Arc::clone(&rule_cache),
        // v0.7.x (issue #1168) — operator-resolved LLM / embeddings /
        // reranker triple. Threaded into the HTTP `/api/v1/capabilities`
        // handler so the wire-reported `models.*` block mirrors the
        // running daemon's actual model wiring (matching the boot
        // banner + the live LLM client), NOT the compiled tier preset.
        // The resolver folds CLI / env / `[llm]` / legacy / compiled-
        // default precedence and the resulting triple is process-stable.
        resolved_models: Arc::new(crate::reload::Swappable::new(app_config.resolve_models())),
        runtime: crate::runtime_context::RuntimeContext::global_arc(),
        // Operator-resolved `[limits].max_page_size` (env
        // `AI_MEMORY_MAX_PAGE_SIZE`) — per-request page / bulk
        // materialization bound for list / search / bulk-create /
        // federation-sync handlers. Falls back to the compiled
        // `MAX_BULK_SIZE` default when unset.
        max_page_size: app_config.resolve_limits().max_page_size,
        enrolled_agent_keys: enrolled_agent_keys.clone(),
        http_identity_mode,
    };

    // `#10830` (`SEC-P1-5` / `PERF-P1-1`) — bind the lock-free per-AppState
    // `RecordStopFlag` immediately at boot so read-freeze middleware never
    // needs to lock `app.db` per HTTP request.
    crate::handlers::record_stop_http::init_app_record_stop_flag(&app_state);

    // #2587 — spawn the bounded async auto_tag worker unconditionally
    // (mirrors the `deferred_audit_queue` "always present, cheap when
    // idle" shape: an idle worker is one parked task awaiting an empty
    // channel). Spawned with a clone of `app_state` whose OWN
    // `auto_tag_queue` field is still the `None` placeholder above — the
    // worker never enqueues to itself, so that is inert. The `Sender`
    // half is assigned onto the real `app_state` immediately after, and
    // the `JoinHandle` joins `task_handles` for the same abort+join
    // shutdown discipline every other background loop in this function
    // follows (see the comment at the shutdown sequence: "Dropping a
    // Tokio JoinHandle would detach the task and permit a late write
    // after the final checkpoint").
    // v1.0.0 #3469 (EPIC #3466) — attach the daemon-side wake-hub forwarder,
    // if and only if `[wake_hub].sink_socket` is set. Placed HERE, after the
    // store handle and `app_state` exist, because the sink must not be on the
    // `agent_notified` bus before the surface that publishes on it is up. The
    // whole decision (including every refusal and its remediation) lives in
    // `wake_sink::boot`; unset is the fail-closed default and starts nothing.
    crate::wake_sink::boot::install_from_config_logged(app_config);

    let (auto_tag_tx, auto_tag_handle) =
        crate::background::auto_tag_worker::spawn(app_state.clone());
    app_state.auto_tag_queue = Some(auto_tag_tx);
    task_handles.push(auto_tag_handle);

    // `#10830` (`PERF-P1-4`) — spawn the bounded async `recall_observations`
    // batcher tracked on `app_state.runtime.background_tasks` and cooperatively
    // flushed on `app_state.runtime.shutdown_token` cancellation.
    #[cfg(feature = "sal")]
    let recall_obs_queue = if matches!(storage_backend, crate::handlers::StorageBackend::Postgres) {
        crate::handlers::recall_obs_batcher::spawn_store(
            store_handle.clone(),
            &app_state.runtime.background_tasks,
            &app_state.runtime.shutdown_token,
        )
    } else {
        crate::handlers::recall_obs_batcher::spawn_sqlite(
            db_state.clone(),
            &app_state.runtime.background_tasks,
            &app_state.runtime.shutdown_token,
        )
    };
    #[cfg(not(feature = "sal"))]
    let recall_obs_queue = crate::handlers::recall_obs_batcher::spawn_sqlite(
        db_state.clone(),
        &app_state.runtime.background_tasks,
        &app_state.runtime.shutdown_token,
    );
    app_state.recall_obs_queue = Some(recall_obs_queue);

    // #2984/#2986 — spawn the bounded, SINGLE-CONSUMER auto-atomise
    // worker. SQLITE ONLY: the atomiser is `rusqlite::Connection`-bound,
    // so a postgres-backed daemon deliberately leaves the handle `None`
    // and the enqueue site reports `skipped_backend_unsupported` rather
    // than ever falling through to a sqlite handle (atoms landing in a
    // different store than their source is mixed-state corruption).
    //
    // The provider closure resolves the atomiser at DRAIN time from the
    // live `SwappableLlm`, so an `[llm]` / egress reload between enqueue
    // and drain is honoured — a boot-pinned client would keep egressing
    // to a revoked vendor and sign `atomisation_complete` payloads naming
    // a model that never ran (#2172). It deliberately captures ONLY the
    // swappable handle + tier + keypair, never `app_state`: capturing the
    // state would keep the queue's own `SyncSender` alive and the worker
    // thread would never exit at shutdown.
    let mut atomise_worker_handle: Option<std::thread::JoinHandle<()>> = None;
    if matches!(
        app_state.storage_backend,
        crate::handlers::StorageBackend::Sqlite
    ) {
        let provider_llm = Arc::clone(&app_state.llm);
        let provider_tier = Arc::clone(&app_state.tier_config);
        let provider_keypair = Arc::clone(&app_state.active_keypair);
        if let Some((queue, handle)) =
            crate::background::atomise_worker::spawn_joinable(Arc::new(move || {
                crate::atomisation::build_atomiser_from_swappable(
                    &provider_llm,
                    provider_tier.tier,
                    provider_keypair.as_ref().as_ref(),
                )
            }))
        {
            app_state.atomise_queue = Some(queue);
            atomise_worker_handle = Some(handle);
        }
    }

    // Automatic GC & SQLite-only periodic maintenance loops (`#10830` `ARCH-02`):
    // gated strictly on `StorageBackend::Sqlite` so PostgreSQL daemons never
    // waste locks/IO polling the empty local SQLite sidecar.
    let shadow_retention_days = app_config.confidence.as_ref().map_or(
        crate::confidence::shadow::DEFAULT_SHADOW_RETENTION_DAYS,
        crate::config::ConfidenceConfig::effective_shadow_retention_days,
    );
    if matches!(
        app_state.storage_backend,
        crate::handlers::StorageBackend::Sqlite
    ) {
        task_handles.push(spawn_gc_loop_with_shadow_retention_tracked(
            db_state.clone(),
            app_config.archive_retention(),
            shadow_retention_days,
            Duration::from_secs(params.gc_interval_secs),
            Arc::clone(&blocking_tasks),
            app_state.runtime.shutdown_token.clone(),
        ));

        // #1690 — offloaded_blobs TTL sweep (SQLite).
        task_handles.push(crate::background::offload_ttl_sweep::spawn(
            db_state.clone(),
            crate::background::offload_ttl_sweep::DEFAULT_INTERVAL,
        ));

        // #1709 Pillar-1 + #10830 (`DIST-P1-4`) — reclaim expired action leases (SQLite).
        let sweep_fed = Arc::clone(&app_state.federation);
        let sweep_kp = Arc::clone(&app_state.active_keypair);
        task_handles.push(crate::background::lease_sweep::spawn_with_on_requeue(
            db_state.clone(),
            crate::background::lease_sweep::DEFAULT_INTERVAL,
            move |requeued, now| {
                let fed = Arc::clone(&sweep_fed);
                let kp = Arc::clone(&sweep_kp);
                async move {
                    if let Some(cfg) = fed.as_ref().as_ref() {
                        crate::federation::sync::broadcast_lease_requeues(
                            cfg,
                            kp.as_ref().as_ref(),
                            &requeued,
                            now,
                        )
                        .await;
                    }
                }
            },
        ));
    }

    // v1.0.0 #2579 — the paced FTS5 integrity checker whose CACHED verdict
    // `/health` renders. It runs on its OWN connection (the db PATH, not the
    // shared `Db` handle) because the FTS5 `'integrity-check'` command is
    // prepared as a WRITER: under the daemon's single mutex it would block
    // every reader — `/health` included — for its whole O(corpus) duration.
    // Jittered so a fleet restarting together does not check in lockstep.
    // A zero interval (postgres backend, or an operator opt-out) makes the
    // spawned task return immediately; the handle is still pushed so the
    // spawn list stays uniform.
    task_handles.push(crate::background::fts_integrity::spawn(
        db_path.to_path_buf(),
        Arc::clone(&fts_integrity_status),
        fts_integrity_interval,
    ));

    // v1.0.0 #2583 — the paced corpus-size gauge refresher, so a Prometheus
    // scrape renders a pre-computed number instead of running `db::stats`
    // (eight statements, of which the scrape used one) per request while
    // holding the DB mutex.
    //
    // v1.0.0 #2621 — the refresher DISPATCHES ON THE ACTIVE BACKEND. `db_state`
    // is the local sqlite handle, which on a postgres-backed daemon is the
    // SIDECAR, not the served corpus — pacing a count off it published `0`
    // for a populated pg corpus (#2621). Postgres routes through the SAL trait
    // (`app_state.store`, the same store the scrape-path cold prime now uses),
    // mirroring the `access_fold::spawn_sal` postgres-loop precedent; sqlite
    // keeps the cheap single-`COUNT` `read_total` loop.
    #[cfg(feature = "sal")]
    if matches!(storage_backend, crate::handlers::StorageBackend::Postgres) {
        task_handles.push(crate::background::memories_gauge::spawn_sal(
            app_state.store.clone(),
            crate::background::memories_gauge::resolve_interval(),
        ));
    } else {
        task_handles.push(crate::background::memories_gauge::spawn(
            db_state.clone(),
            crate::background::memories_gauge::resolve_interval(),
        ));
    }
    #[cfg(not(feature = "sal"))]
    task_handles.push(crate::background::memories_gauge::spawn(
        db_state.clone(),
        crate::background::memories_gauge::resolve_interval(),
    ));

    // v0.9.0 P0-1 (#1869) — recall-access FOLD loops. The dedicated
    // sqlite-ledger loop (default 60 s) + the postgres SAL loop each live
    // behind a small `*_if_enabled` helper so the interval/backend
    // decisions are unit-tested without a full daemon boot (the spawn-
    // then-abort tests below); the loop bodies live in
    // `background::access_fold`.
    let fold_interval_secs = crate::config::access_fold_interval_secs();
    if matches!(
        app_state.storage_backend,
        crate::handlers::StorageBackend::Sqlite
    ) {
        spawn_sqlite_fold_loop_if_enabled(&mut task_handles, &db_state, fold_interval_secs);

        // v0.6.0 GA: periodic WAL checkpoint (SQLite only, cooperative cancel).
        task_handles.push(spawn_wal_checkpoint_loop_with_cancel(
            db_state.clone(),
            Duration::from_secs(WAL_CHECKPOINT_INTERVAL_SECS),
            app_state.runtime.shutdown_token.clone(),
        ));

        // v0.7.0 K2: pending_actions timeout sweeper (SQLite, 60s cadence, cooperative cancel).
        task_handles.push(spawn_pending_timeout_sweep_loop_with_cancel(
            db_state.clone(),
            db_path.to_path_buf(),
            PENDING_TIMEOUT_DEFAULT_SECS,
            Duration::from_secs(PENDING_TIMEOUT_SWEEP_INTERVAL_SECS),
            app_state.runtime.shutdown_token.clone(),
        ));

        // v0.7.0 I3: transcript archive→prune lifecycle sweeper (SQLite, cooperative cancel).
        task_handles.push(spawn_transcript_lifecycle_sweep_loop_with_cancel(
            db_state.clone(),
            app_config.effective_transcripts(),
            Duration::from_secs(TRANSCRIPT_LIFECYCLE_SWEEP_INTERVAL_SECS),
            app_state.runtime.shutdown_token.clone(),
        ));

        // v0.7.0 K8: agent-quota daily-counter reset sweeper (SQLite, cooperative cancel).
        task_handles.push(spawn_agent_quota_reset_loop_with_cancel(
            db_state.clone(),
            Duration::from_secs(AGENT_QUOTA_RESET_INTERVAL_SECS),
            app_state.runtime.shutdown_token.clone(),
        ));
    }
    #[cfg(feature = "sal")]
    spawn_postgres_fold_loop_if_enabled(
        &mut task_handles,
        app_state.storage_backend,
        &app_state.store,
        fold_interval_secs,
    );

    // FBL-22 + `#10830` (`ARCH-02`) — PostgreSQL maintenance loops (gc +
    // archive-purge + shadow_gc + lease-sweep + dedicated 60s pending-timeout
    // sweeper + offload TTL sweep + transcript lifecycle sweep + daily agent
    // quota reset).
    #[cfg(feature = "sal")]
    if matches!(
        app_state.storage_backend,
        crate::handlers::StorageBackend::Postgres
    ) {
        let pg_archive_on_gc = { db_state.lock().await.3 };
        spawn_postgres_maintenance_loop_with_shadow_retention(
            &mut task_handles,
            app_state.storage_backend,
            &app_state,
            pg_maint_admin_ctx,
            pg_archive_on_gc,
            app_config.archive_retention(),
            shadow_retention_days,
        );
        task_handles.push(spawn_postgres_pending_timeout_sweep_loop(
            app_state.clone(),
            Duration::from_secs(PENDING_TIMEOUT_SWEEP_INTERVAL_SECS),
        ));
        task_handles.push(spawn_postgres_offload_ttl_sweep_loop(
            Arc::clone(&app_state.store),
            crate::background::offload_ttl_sweep::DEFAULT_INTERVAL,
        ));
        task_handles.push(spawn_postgres_transcript_lifecycle_sweep_loop(
            Arc::clone(&app_state.store),
            app_config.effective_transcripts(),
            Duration::from_secs(TRANSCRIPT_LIFECYCLE_SWEEP_INTERVAL_SECS),
        ));
        task_handles.push(spawn_postgres_agent_quota_reset_loop(
            Arc::clone(&app_state.store),
            Duration::from_secs(AGENT_QUOTA_RESET_INTERVAL_SECS),
        ));
    }

    // v0.7.0 fold-A2A1.4 (#702) — mtls_enforced is true when the
    // operator configured the full TLS+mTLS stack (cert+key+allowlist).
    // The api_key_auth middleware uses this to bypass the `x-api-key`
    // requirement on `/api/v1/sync/*` paths, because rustls has already
    // verified the client cert against the operator-pinned allowlist
    // — adding a shared-secret check on top is redundant and breaks
    // cross-host federation when the peer doesn't carry the secret.
    let mtls_enforced =
        params.tls_cert.is_some() && params.tls_key.is_some() && params.mtls_allowlist.is_some();
    let api_key_state = ApiKeyState {
        // #1903 — reuse the normalized key: an empty/whitespace-only `api_key`
        // is rejected as unconfigured (loopback-only auth-off posture) rather
        // than installed as a known-empty, attacker-suppliable shared secret.
        key: normalized_api_key,
        mtls_enforced,
        // #2044 — SAME shared `Arc` + posture as `AppState` (loaded above).
        enrolled_agent_keys: enrolled_agent_keys.clone(),
        identity_mode: http_identity_mode,
        // #2502 — production backoff policy (bounded LRU, constants only).
        auth_backoff: crate::handlers::auth_backoff::AuthFailurePolicy::new(),
    };

    // #1775 — boot WARN when archive_on_gc is explicitly false (the GC
    // sweep + memory_forget become permanent hard-delete). One-shot via
    // an internal `std::sync::Once`; safe to call on both serve + mcp boot.
    app_config.warn_if_archive_on_gc_disabled();

    Ok((
        ServeBootstrap {
            tls_material,
            app_state,
            api_key_state,
            db_state,
            archive_max_days: app_config.archive_retention(),
            task_handles,
            daemon_keypair_outcome,
            // H7 (v0.7.0 round-2) — per-request HTTP timeout (default 60s).
            request_timeout: Duration::from_secs(app_config.effective_request_timeout_secs()),
            deferred_audit_metrics,
            deferred_audit_shutdown,
            blocking_tasks,
            atomise_worker_handle,
        },
        mtls_enforced,
    ))
}
