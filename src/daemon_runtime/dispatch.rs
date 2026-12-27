// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Subcommand dispatch helpers and pre-dispatch runtime seeding for
//! [`crate::daemon_runtime::run`]. Acyclic leaf module (imports only
//! `crate::*`).

use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::cli;
use crate::config::{AppConfig, FeatureTier, ResolvedStorage};
use crate::mcp;

/// Run a synchronous CLI handler against freshly bound unlocked `stdout`/`stderr`
/// handles (`#8779`: never holds a process-wide stdio lock across an `.await`).
pub(super) fn with_cli_output<T>(f: impl FnOnce(&mut cli::CliOutput<'_>) -> T) -> T {
    let mut so = std::io::stdout();
    let mut se = std::io::stderr();
    let mut out = cli::CliOutput::from_std(&mut so, &mut se);
    f(&mut out)
}

/// Emit the v1.0.0 §5.3 enterprise-federation posture boot banner when armed.
pub(super) fn log_enterprise_federation_banner(app_config: &AppConfig) {
    let checks = crate::daemon_runtime::enterprise_posture::evaluate(app_config);
    let mut fail_count = 0usize;
    for c in &checks {
        if c.pass {
            tracing::info!(
                target: crate::enterprise_federation_posture::TRACING_TARGET,
                control = %c.control,
                required = %c.required,
                actual = %c.actual,
                "enterprise-federation posture: PASS"
            );
        } else {
            fail_count += 1;
            tracing::warn!(
                target: crate::enterprise_federation_posture::TRACING_TARGET,
                control = %c.control,
                required = %c.required,
                actual = %c.actual,
                remediation = %c.remediation,
                "enterprise-federation posture: FAIL"
            );
        }
    }
    tracing::warn!(
        target: crate::enterprise_federation_posture::TRACING_TARGET,
        checked = checks.len(),
        failing = fail_count,
        "enterprise-federation posture ENGAGED (AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE) \
         — effective posture logged above; `ai-memory doctor --posture enterprise-federation` \
         for the full report"
    );
}

/// Seed process-wide `[limits]` defaults and non-pinned `[storage]` flags.
pub(super) fn seed_runtime_limits_and_storage(
    app_config: &AppConfig,
    resolved_storage: &ResolvedStorage,
) {
    let limits = app_config.resolve_limits();
    crate::quotas::set_quota_defaults(crate::quotas::QuotaDefaults {
        max_memories_per_day: limits.max_memories_per_day,
        max_storage_bytes: limits.max_storage_bytes,
        max_links_per_day: limits.max_links_per_day,
    });
    crate::set_max_inflight_requests(limits.max_inflight_requests);
    crate::set_max_page_size(limits.max_page_size);
    crate::storage::set_db_mmap_size(resolved_storage.db_mmap_size_bytes);
    crate::config::set_age_projection_mode(resolved_storage.age_projection_mode);
}

/// Seed secret-screening, capabilities, swarm guard, compaction report flag,
/// reranker max-seq, confidence decay half-lives, default namespace, and
/// fail-closed compliance-preset overclaim refusal (`#2401`).
pub(super) fn seed_runtime_security_and_compliance(
    app_config: &AppConfig,
    resolved_storage: &ResolvedStorage,
) -> Result<()> {
    // `#10830` (`STD5-P2-12`) — refuse `asi-hard` boot when HTTP admission
    // control is disabled (`max_inflight_requests == 0`).
    if crate::security_profile::is_asi_hard()
        && app_config.resolve_limits().max_inflight_requests == 0
    {
        anyhow::bail!(
            "{}: [limits].max_inflight_requests / AI_MEMORY_MAX_INFLIGHT_REQUESTS = 0 \
             (admission control disabled) is refused under asi-hard; set a positive cap \
             or unset to use the CPU-scaled default",
            crate::security_profile::ASI_HARD_REFUSAL_PREFIX,
        );
    }
    crate::secret_screen::set_screen_mode(app_config.resolve_secret_screen_mode());
    crate::config::set_active_capability_config(app_config.load_capability_config());
    #[cfg(not(test))]
    {
        let sg_cfg = crate::swarm_guard::SwarmGuardConfig::resolve(
            app_config.swarm_guard.as_ref(),
            crate::security_profile::is_asi_hard(),
        );
        crate::swarm_guard::global_guard().reconfigure(sg_cfg);
    }
    #[cfg(not(test))]
    crate::config::set_compaction_enabled(app_config.resolve_compaction_enabled());
    #[cfg(test)]
    let _ = app_config.resolve_compaction_enabled();
    if let Some(compliance) = app_config.effective_audit().compliance.as_ref() {
        let at_rest_active = crate::encryption::encryption_enabled(None);
        let claims = compliance.unenforced_claims(at_rest_active);
        if !claims.is_empty() {
            for claim in &claims {
                tracing::error!(
                    target: "compliance.unenforced",
                    preset = claim.preset,
                    field = claim.field,
                    "COMPLIANCE PRESET OVERCLAIM — [audit.compliance.{preset}].{field} = true is \
                     ADVERTISED but NOT ENFORCED: {does_not}. Remediation: {remediation}.",
                    preset = claim.preset,
                    field = claim.field,
                    does_not = claim.does_not,
                    remediation = claim.remediation,
                );
            }
            return Err(anyhow::anyhow!(
                crate::config::AuditComplianceConfig::overclaim_refusal_message(&claims)
            ));
        }
    }
    crate::reranker::set_rerank_max_seq(app_config.resolve_reranker().max_seq_tokens);
    crate::confidence::decay::set_namespace_half_life_overrides(
        app_config.confidence_decay_half_life_overrides(),
    );
    crate::config::set_configured_default_namespace(
        resolved_storage
            .explicit_default_namespace()
            .map(str::to_string),
    );
    Ok(())
}

/// Supervise the synchronous MCP stdio server on a dedicated blocking thread
/// with graceful stop-signal handling (`#4347`).
pub(super) async fn run_mcp_server_supervised(
    db_path: &Path,
    feature_tier: FeatureTier,
    app_config: &AppConfig,
    resolved_profile: crate::profile::Profile,
) -> Result<()> {
    let db_path_owned = db_path.to_path_buf();
    let app_config_owned = app_config.clone();
    let stop_signals = mcp::shutdown::StopSignals::install().await?;
    let loop_handle = tokio::task::spawn_blocking(move || {
        mcp::run_mcp_server(
            &db_path_owned,
            feature_tier,
            &app_config_owned,
            &resolved_profile,
        )
    });
    mcp::shutdown::supervise(loop_handle, stop_signals).await
}

/// Install the curator pre-event enforcement gate (`#2637`) when configured
/// and run the curator CLI in daemon (sink) or one-shot (stdout/stderr) mode.
pub(super) async fn run_curator(
    db_path: &Path,
    a: &cli::curator::CuratorArgs,
    app_config: &AppConfig,
) -> Result<()> {
    {
        use crate::hooks::{HookEnforceMode, config::HookConfig};
        let mode = app_config.resolve_hooks_enforce_mode();
        let required = app_config.resolve_required_events();
        if mode != HookEnforceMode::Off && !required.is_empty() {
            let all_hooks = HookConfig::load_for_boot()?;
            crate::mcp::install_pre_event_enforce_gate_for_tests(all_hooks, mode, required);
            tracing::info!(
                "#2637 — curator pre-event enforcement gate installed \
                 (pre_compaction gates the autonomous hard-DELETE merge)"
            );
        }
    }
    if a.daemon {
        let mut so = std::io::sink();
        let mut se = std::io::sink();
        let mut out = cli::CliOutput::from_std(&mut so, &mut se);
        cli::curator::run(db_path, a, app_config, &mut out).await
    } else {
        let mut so = std::io::stdout();
        let mut se = std::io::stderr();
        let mut out = cli::CliOutput::from_std(&mut so, &mut se);
        cli::curator::run(db_path, a, app_config, &mut out).await
    }
}

/// Run the full `ai-memory doctor` health pass on `spawn_blocking`.
pub(super) async fn run_doctor_health_pass(
    db_path: PathBuf,
    args: cli::doctor::DoctorArgs,
) -> std::result::Result<Result<i32>, tokio::task::JoinError> {
    tokio::task::spawn_blocking(move || {
        with_cli_output(|out| cli::doctor::run(&db_path, &args, out))
    })
    .await
}

/// Emit the `SessionBoot` audit event and run `ai-memory boot`.
pub(super) fn run_boot(
    db_path: &Path,
    a: &mut cli::boot::BootArgs,
    j: bool,
    cli_agent_id: Option<&str>,
    app_config: &AppConfig,
) -> Result<()> {
    crate::cli::json_contract::apply_global_json_to_format(&mut a.format, j, "text", "json");
    with_cli_output(|out| {
        crate::audit::emit(crate::audit::EventBuilder::new(
            crate::audit::AuditAction::SessionBoot,
            crate::audit::actor(
                cli_agent_id.unwrap_or("anonymous"),
                "explicit_or_default",
                None,
            ),
            crate::audit::target_sweep(a.namespace.as_deref().unwrap_or("auto")),
        ));
        cli::boot::run(db_path, a, app_config, out)
    })
}
