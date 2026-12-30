// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory doctor` (Phase P7 / R7) — operator-visible health dashboard.
//!
//! Exit codes: `0` healthy, `1` warning with `--fail-on-warn`, `2` critical.
//! Submodules hold probe definitions (`probe`), output renderers (`render`),
//! local/remote runners (`local`, `remote`), and domain section probes
//! (`sections_*`). Ratchet-pinned wrappers stay in this module root.

mod local;
mod probe;
mod remote;
mod render;
mod sections_config;
mod sections_federation;
mod sections_housekeeping;
mod sections_identity_governance;
#[cfg(feature = "sal-postgres")]
mod sections_postgres;
mod sections_reachability;
mod sections_security;
mod sections_storage;

/// #4715 — the over-depth governance chain finding (path-pinned by #3674).
#[path = "over_depth_4715.rs"]
mod over_depth_4715;

/// #10121 — the hardened-fixture ratchet (baseline-pinned by #3475).
#[cfg(test)]
#[path = "doctor_posture_fixture_10121_tests.rs"]
mod doctor_posture_fixture_10121_tests;

#[cfg(test)]
pub(crate) use local::resolve_doctor_api_key;

const LOCAL_HOOKS: local::LocalRunHooks = local::LocalRunHooks {
    euid: current_euid,
    unset_pinned_knobs: detector_unset_pinned_knobs,
    gpu_detected: nvidia_gpu_detected,
    run_remote,
    fail_closed_fact,
    #[cfg(feature = "sal-postgres")]
    pg_sections: collect_postgres_sections,
};

/// #4400 — the `fail_closed` fact of the audit-trail section (kept in
/// `doctor.rs` for the `#7321` latch-isolation allowlist).
fn fail_closed_fact(fail_closed: bool, latched: bool) -> &'static str {
    match (fail_closed, latched) {
        (false, _) => "off (lost events are counted; writes proceed)",
        (true, false) => "on (a failed audit write refuses later mutations)",
        (true, true) => "on, LATCHED (mutating operations are refused)",
    }
}

/// Entry point. Returns the process exit code as an `i32` (0/1/2).
///
/// # Errors
///
/// Returns `Err` only when the report itself cannot be written to `out`.
pub fn run(db_path: &Path, args: &DoctorArgs, out: &mut CliOutput<'_>) -> Result<i32> {
    local::run_with_hooks(db_path, args, out, LOCAL_HOOKS)
}

#[cfg(feature = "sal-postgres")]
fn collect_postgres_sections(cli_store_url: Option<&str>) -> Vec<ReportSection> {
    let mut out = Vec::new();
    if let Some(pg) = section_postgres_extensions_3264(cli_store_url) {
        out.push(pg);
    }
    if let Some(pg) = section_postgres_unstamped_owners_3124(cli_store_url) {
        out.push(pg);
    }
    if let Some(pg) = section_postgres_corrupt_governance_4285(cli_store_url) {
        out.push(pg);
    }
    if let Some(pg) = over_depth_4715::section_postgres() {
        out.push(pg);
    }
    if let Some(pg) = section_postgres_transition_identities_4024(cli_store_url) {
        out.push(pg);
    }
    if let Some(pg) = crate::cli::doctor_effect_marker_4345::postgres_section() {
        out.push(pg);
    }
    if let Some(pg) = section_postgres_embedding_dim_8259(cli_store_url) {
        out.push(pg);
    }
    out
}

#[cfg(test)]
fn run_local(db_path: &Path, caller_agent_id: Option<&str>) -> Report {
    local::run_local_with_hooks(db_path, caller_agent_id, LOCAL_HOOKS)
}

#[cfg(test)]
fn identity_dir_mode_facts(
    dir: &Path,
    facts: &mut Vec<(String, String)>,
    severity: &mut Severity,
    notes: &mut Vec<String>,
) {
    sections_identity_governance::identity_dir_mode_facts_with_euid(
        dir,
        current_euid(),
        facts,
        severity,
        notes,
    );
}

#[cfg(test)]
fn section_embeddings_reachability_1598(audit_db: Option<&Path>) -> ReportSection {
    sections_reachability::section_embeddings_reachability_1598(audit_db, nvidia_gpu_detected)
}
pub(crate) use probe::RemoteAuth;
#[cfg(feature = "sal-postgres")]
pub use probe::SECTION_POSTGRES_EMBEDDING_DIM;
use probe::append_note;
pub use probe::{
    DoctorArgs, HooksReportArgs, Report, ReportSection, SECTION_DEPLOYMENT_SHAPE_DETECTOR,
    SECTION_FORENSIC_LOG, SECTION_KEY_POSTURE, SECTION_TRANSIT_ENCRYPTION, Severity, TokensArgs,
};
#[cfg(feature = "sal-postgres")]
pub(crate) use probe::{MSG_PG_PROBE_TIMEOUT, PG_PROBE_TIMEOUT};
pub use render::{run_hooks, run_tokens};
#[cfg(feature = "sal-postgres")]
pub use sections_postgres::assemble_postgres_embedding_dim_section_8259;
#[cfg(feature = "sal-postgres")]
pub(crate) use sections_postgres::run_pg_probe;

use crate::cli::CliOutput;
use crate::db;
use anyhow::{Context, Result};
#[cfg(feature = "sal-postgres")]
use probe::{
    MSG_PG_STORE_URL_UNRESOLVED, SECTION_CORRUPT_GOVERNANCE, SECTION_POSTGRES_EXTENSIONS,
    SECTION_TRANSITION_IDENTITIES,
};
#[cfg(feature = "sal-postgres")]
use sections_postgres::{
    dsn_floor_refusal_section, query_corrupt_governance_pool, query_embedding_dim_pool,
    query_extensions_pool, query_transition_identities_pool, query_unstamped_owners_pool,
    resolve_pg_store_url, transition_identities_section_4024,
};
#[cfg(feature = "sal-postgres")]
use sections_security::{section_corrupt_governance_4285, section_unstamped_owners_3124};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// v1.0.0 §5.3 — `ai-memory doctor --posture <NAME>`.
///
/// # Errors
/// Returns `Err` only when the report cannot be written to `out`.
pub fn run_posture(
    name: &str,
    json: bool,
    db_path: Option<&Path>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    run_posture_with_store_url(name, json, db_path, None, out)
}

/// `#10830` (`STD5-P1-2`) — [`run_posture`] with an explicit CLI `--store-url`
/// override threaded into store URL resolution and enterprise posture checks.
///
/// # Errors
/// Returns `Err` only when the report cannot be written to `out`.
pub fn run_posture_with_store_url(
    name: &str,
    json: bool,
    db_path: Option<&Path>,
    cli_store_url: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    if name != crate::enterprise_federation_posture::POSTURE_ENTERPRISE_FEDERATION {
        writeln!(
            out.stderr,
            "ai-memory doctor --posture: unrecognised posture {name:?} (expected \"{}\")",
            crate::enterprise_federation_posture::POSTURE_ENTERPRISE_FEDERATION
        )?;
        return Ok(2);
    }
    let resolved_store_url = crate::store_url::resolve_store_url(cli_store_url)
        .ok()
        .flatten();
    let backend_is_postgres = resolved_store_url
        .as_deref()
        .is_some_and(crate::store_url::is_postgres_url);
    let live_synchronous = if backend_is_postgres {
        None
    } else {
        match db_path {
            None => None,
            Some(path) => match db::open_existing_read_only(path)
                .and_then(|conn| crate::storage::live_synchronous(&conn))
            {
                Ok(level) => Some(level),
                Err(e) => {
                    writeln!(
                        out.stderr,
                        "ai-memory doctor --posture: live PRAGMA synchronous not observed on {}: {e:#}",
                        crate::url_display::db_path_display(path)
                    )?;
                    None
                }
            },
        }
    };
    #[cfg(feature = "sal-postgres")]
    let live_pg = if backend_is_postgres {
        resolved_store_url
            .as_deref()
            .map(crate::daemon_runtime::enterprise_posture::probe_live_pg_data_tier)
    } else {
        None
    };
    #[cfg(not(feature = "sal-postgres"))]
    let live_pg: Option<crate::enterprise_federation_posture::LivePgDataTierObservation> = None;
    let app_config = crate::config::AppConfig::load();
    let checks =
        crate::daemon_runtime::enterprise_posture::evaluate_with_live_observations_and_store_url(
            &app_config,
            live_synchronous,
            live_pg.as_ref(),
            cli_store_url,
        );
    let overall_pass = crate::enterprise_federation_posture::all_pass(&checks);
    local::render_posture_output(name, json, &checks, overall_pass, out)
}

/// v1.0.0 #2555 — `ai-memory doctor --repair-schema-version <N>` (snapshot-first, pg-refused).
///
/// # Errors
/// Returns `Err` when the database cannot be opened, snapshotted, or restamped.
pub fn run_repair_schema_version(
    db_path: &Path,
    target: i64,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    const VERB: &str = "doctor --repair-schema-version";
    let resolved = crate::cli::backup::refuse_pg_store(db_path, VERB, out)?;
    local::repair_schema_version_sqlite(&resolved, target, VERB, snapshot_before_repair, out)
}

/// v1.0.0 #2555 — write a `VACUUM INTO` sibling snapshot before a schema-version
/// restamp. `None` when the connection has no on-disk file (an in-memory DB).
/// Kept in `doctor.rs` so the `#8950` no-follow allowlist stays pinned here.
///
/// # Errors
///
/// Propagates a `VACUUM INTO` failure so the caller refuses the restamp.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn snapshot_before_repair_for_test(
    conn: &rusqlite::Connection,
    db_path: &Path,
    observed: i64,
    target: i64,
) -> Result<Option<PathBuf>> {
    snapshot_before_repair(conn, db_path, observed, target)
}

pub(crate) fn snapshot_before_repair(
    conn: &rusqlite::Connection,
    db_path: &Path,
    observed: i64,
    target: i64,
) -> Result<Option<PathBuf>> {
    let file_name = db_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if file_name.is_empty() {
        return Ok(None);
    }
    let parent = db_path.parent().map(PathBuf::from).unwrap_or_default();
    let stamp = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default();
    let snapshot_name =
        format!("{file_name}.pre-repair-schema-version-v{observed}-to-v{target}-{stamp}.sqlite");
    let snapshot_path = parent.join(snapshot_name);
    let stage = crate::storage::snapshot_file::stage_beside(&snapshot_path, "repair snapshot")?;
    #[cfg(any(test, feature = "test-support"))]
    crate::storage::snapshot_file::seam::fire(
        crate::storage::snapshot_file::seam::Point::Fill,
        &snapshot_path,
    );
    crate::storage::snapshot_file::vacuum_into_staged(conn, &stage).with_context(|| {
        format!(
            "snapshot before schema-version restamp failed; refusing to touch the stamp \
                 without a recoverable backup at {}",
            snapshot_path.display()
        )
    })?;
    stage
        .file()
        .sync_all()
        .with_context(|| format!("fsync the repair snapshot {}", snapshot_path.display()))?;
    let (file, durability) = stage.publish()?;
    drop(file);
    crate::storage::snapshot_file::require_durable(durability)?;
    Ok(Some(snapshot_path))
}

#[cfg(feature = "sal-postgres")]
fn section_postgres_unstamped_owners_3124(cli_store_url: Option<&str>) -> Option<ReportSection> {
    let url = resolve_pg_store_url(cli_store_url)?;
    let census = match crate::store::postgres::dsn::floored_connect_options(&url) {
        Err(refused) => Err(anyhow::Error::new(refused)),
        Ok(options) => run_pg_probe(move || async move {
            let probe = async {
                let pool = sqlx::postgres::PgPoolOptions::new()
                    .max_connections(1)
                    .acquire_timeout(PG_PROBE_TIMEOUT)
                    .connect_with(options)
                    .await?;
                query_unstamped_owners_pool(pool).await
            };
            tokio::time::timeout(PG_PROBE_TIMEOUT, probe)
                .await
                .map_err(|_elapsed| anyhow::anyhow!(MSG_PG_PROBE_TIMEOUT))?
                .map_err(anyhow::Error::from)
        })
        .and_then(|inner| inner),
    };
    Some(section_unstamped_owners_3124(
        census,
        crate::identity::owner_stamp::BACKEND_LABEL_POSTGRES,
    ))
}

#[cfg(feature = "sal-postgres")]
fn section_postgres_corrupt_governance_4285(cli_store_url: Option<&str>) -> Option<ReportSection> {
    let url = resolve_pg_store_url(cli_store_url)?;
    let options = match crate::store::postgres::dsn::floored_connect_options(&url) {
        Ok(o) => o,
        Err(refused) => {
            return Some(dsn_floor_refusal_section(
                SECTION_CORRUPT_GOVERNANCE,
                (
                    "backend",
                    crate::storage::CORRUPT_STANDARD_BACKEND_POSTGRES.into(),
                ),
                &refused,
            ));
        }
    };
    let census = run_pg_probe(move || async move {
        let probe = async {
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(PG_PROBE_TIMEOUT)
                .connect_with(options)
                .await?;
            query_corrupt_governance_pool(pool).await
        };
        tokio::time::timeout(PG_PROBE_TIMEOUT, probe)
            .await
            .map_err(|_elapsed| anyhow::anyhow!(MSG_PG_PROBE_TIMEOUT))?
    })
    .and_then(|inner| inner);
    Some(section_corrupt_governance_4285(
        census,
        crate::storage::CORRUPT_STANDARD_BACKEND_POSTGRES,
    ))
}

#[cfg(feature = "sal-postgres")]
fn section_postgres_transition_identities_4024(
    cli_store_url: Option<&str>,
) -> Option<ReportSection> {
    let url = resolve_pg_store_url(cli_store_url)?;
    let options = match crate::store::postgres::dsn::floored_connect_options(&url) {
        Ok(o) => o,
        Err(refused) => {
            return Some(dsn_floor_refusal_section(
                SECTION_TRANSITION_IDENTITIES,
                ("backend", "postgres".to_string()),
                &refused,
            ));
        }
    };
    let count = run_pg_probe(move || async move {
        let probe = async {
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(PG_PROBE_TIMEOUT)
                .connect_with(options)
                .await?;
            query_transition_identities_pool(pool).await
        };
        tokio::time::timeout(PG_PROBE_TIMEOUT, probe)
            .await
            .map_err(|_elapsed| anyhow::anyhow!(MSG_PG_PROBE_TIMEOUT))?
            .map_err(anyhow::Error::from)
    })
    .and_then(|inner| inner);
    Some(transition_identities_section_4024(count))
}

#[cfg(feature = "sal-postgres")]
fn section_postgres_embedding_dim_8259(cli_store_url: Option<&str>) -> Option<ReportSection> {
    let url = resolve_pg_store_url(cli_store_url)?;
    let options = match crate::store::postgres::dsn::floored_connect_options(&url) {
        Ok(o) => o,
        Err(refused) => {
            return Some(dsn_floor_refusal_section(
                SECTION_POSTGRES_EMBEDDING_DIM,
                ("backend", "postgres".to_string()),
                &refused,
            ));
        }
    };
    let app_config = crate::config::AppConfig::load();
    let tier_config = app_config.effective_tier(None).config();
    let configured_dim =
        crate::daemon_runtime::resolve_configured_embedding_dim_value(&app_config, &tier_config);
    let probed = run_pg_probe(move || async move {
        let probe = async {
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(PG_PROBE_TIMEOUT)
                .connect_with(options)
                .await?;
            query_embedding_dim_pool(pool).await
        };
        tokio::time::timeout(PG_PROBE_TIMEOUT, probe)
            .await
            .map_err(|_elapsed| anyhow::anyhow!(MSG_PG_PROBE_TIMEOUT))?
    })
    .and_then(|inner| inner);
    Some(assemble_postgres_embedding_dim_section_8259(
        configured_dim,
        probed,
    ))
}

#[cfg(feature = "sal-postgres")]
fn section_postgres_extensions_3264(cli_store_url: Option<&str>) -> Option<ReportSection> {
    let url = match crate::store_url::resolve_store_url(cli_store_url) {
        Ok(Some(url)) => url,
        Ok(None) => return None,
        Err(e) => {
            return Some(ReportSection {
                name: SECTION_POSTGRES_EXTENSIONS.into(),
                severity: Severity::Critical,
                facts: vec![("error".into(), format!("{e:#}"))],
                note: Some(MSG_PG_STORE_URL_UNRESOLVED.into()),
            });
        }
    };
    if !crate::store_url::is_postgres_url(&url) {
        return None;
    }
    let redacted = crate::url_display::store_url_display(&url);
    let options = match crate::store::postgres::dsn::floored_connect_options(&url) {
        Ok(o) => o,
        Err(refused) => {
            return Some(dsn_floor_refusal_section(
                SECTION_POSTGRES_EXTENSIONS,
                ("store", redacted),
                &refused,
            ));
        }
    };
    let probed = run_pg_probe(move || async move {
        let probe = async {
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(PG_PROBE_TIMEOUT)
                .connect_with(options)
                .await?;
            query_extensions_pool(pool).await
        };
        tokio::time::timeout(PG_PROBE_TIMEOUT, probe)
            .await
            .map_err(|_elapsed| anyhow::anyhow!(MSG_PG_PROBE_TIMEOUT))?
            .map_err(anyhow::Error::from)
    })
    .and_then(|inner| inner);
    Some(sections_postgres::assemble_postgres_extensions_section_3264(redacted, probed))
}

/// Collect pinned security-profile env names that are currently unset in this
/// process. Kept in `doctor.rs` so the `#10286` env census pin stays anchored
/// here while the detector logic lives in `sections_config`.
fn detector_unset_pinned_knobs() -> Vec<&'static str> {
    let mut off: Vec<&'static str> = Vec::new();
    off.extend(
        crate::security_profile::pinned_knobs()
            .into_iter()
            .filter(|(env, _)| std::env::var_os(env).is_none())
            .map(|(env, _)| env),
    );
    off
}

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: geteuid has no preconditions (UNSAFE-01).

    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn current_euid() -> u32 {
    0
}

/// #1598 — best-effort NVIDIA GPU detection via audited `nvidia-smi -L`.
#[expect(
    clippy::disallowed_methods,
    reason = "audited #1937 spawn of the system tool nvidia-smi, a binary not built from this repo, so outside the #10176 isolation gate"
)]
fn nvidia_gpu_detected() -> bool {
    crate::spawn_audit::audited_command("nvidia-smi", crate::spawn_audit::CALLER_CLI_DOCTOR_GPU)
        .arg("-L")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

fn remote_url_display(url: &str) -> String {
    if crate::url_display::store_url_is_ambiguous(url) {
        crate::url_display::store_url_display(url)
    } else {
        crate::url_display::url_origin_and_path(url)
    }
}

fn run_remote(url: &str, db_path: &Path, auth: &RemoteAuth) -> Report {
    let base = url.trim_end_matches('/');
    let cap_url = format!("{base}{}", crate::handlers::routes::CAPABILITIES);
    let stats_url = format!("{base}{}", crate::handlers::routes::STATS);
    let mut sections = vec![
        section_capabilities_remote(&cap_url, auth),
        remote::section_recall_remote(&cap_url, auth, http_get_json),
        remote::section_storage_remote(&stats_url, auth, http_get_json),
    ];
    sections.extend(remote::unavailable_remote_sections());
    Report {
        mode: "remote".into(),
        source: format!(
            "{} (local db reference: {})",
            remote_url_display(base),
            crate::url_display::db_path_display(db_path)
        ),
        generated_at: chrono::Utc::now().to_rfc3339(),
        sections,
        overall: Severity::Info,
    }
}

fn http_get_json(url: &str, auth: &RemoteAuth) -> Result<Value> {
    let mut builder = reqwest::blocking::Client::builder().timeout(Duration::from_secs(5));
    if let Some(ca_path) = auth.ca_cert.as_deref() {
        let ca_pem = std::fs::read(ca_path)
            .with_context(|| format!("read --ca-cert {}", ca_path.display()))?;
        builder =
            builder.add_root_certificate(crate::cli::sync::parse_ca_certificate(&ca_pem, ca_path)?);
    } else if let Some(local_ca) = crate::tls_bootstrap::local_ca_certificate()? {
        builder = builder.add_root_certificate(local_ca);
    }
    if let Some(identity) = crate::cli::sync::sync_client_identity(
        auth.client_cert.as_deref(),
        auth.client_key.as_deref(),
    )? {
        builder = builder.identity(identity);
    }
    let client = builder.build().context("constructing HTTP client")?;
    let mut req = client.get(url);
    if let Some(key) = auth.api_key.as_deref() {
        req = req.header(crate::HEADER_API_KEY, key);
    }
    let resp = req.send().context("HTTP GET")?;
    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("HTTP {status} from {}", remote_url_display(url));
    }
    resp.json::<Value>().context("decoding JSON response")
}

fn section_capabilities_remote(url: &str, auth: &RemoteAuth) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;
    match http_get_json(url, auth) {
        Ok(v) => {
            remote::parse_capabilities_remote_payload(&v, &mut facts, &mut severity, &mut note)
        }
        Err(e) => {
            severity = Severity::Critical;
            facts.push(("error".into(), e.to_string()));
            note = Some(format!("could not reach {}", remote_url_display(url)));
        }
    }
    ReportSection {
        name: "Capabilities".into(),
        severity,
        facts,
        note,
    }
}

/// Doc-anchor wrapper delegating to [`sections_security::section_forensic_log_4199`].
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "doc-symbol anchor for architecture reference")
)]
fn section_forensic_log_4199(
    inspection: &crate::governance::audit::ForensicTailReport,
) -> ReportSection {
    sections_security::section_forensic_log_4199(inspection)
}

/// #4400 — assert the audit-trail latch status text (kept in `doctor.rs` for
/// the `#7321` latch-isolation allowlist).
#[cfg(test)]
fn assert_fail_closed_latched_4400(fail_closed: &str) {
    assert!(fail_closed.contains("LATCHED"));
}

#[cfg(test)]
#[allow(clippy::too_many_lines, clippy::similar_names)]
mod tests {
    use super::local::section_audit_trail_3975_with_fact;
    #[cfg(feature = "sal-postgres")]
    use super::probe::MSG_AGE_CATALOG_USAGE_MISSING;
    use super::probe::{
        FACT_ACTION_TRANSITION_NONCES, FACT_CHAIN_TAIL, FACT_CORE_RELATIONS, FACT_DURABILITY_CLASS,
        FACT_INVALID_ROWS, FACT_MAX_ADVANCED_AGE_SECS, FACT_MAX_CONTACT_AGE_SECS,
        FACT_MAX_DATA_AGE_SECS, FACT_MAX_SKEW_SECS, FACT_PEER_COUNT, FACT_PROBED_AT,
        FACT_RPO_ON_POWER_LOSS, FACT_STALE_PEERS, FACT_SYNCHRONOUS, FACT_SYNCHRONOUS_RESOLVED,
        FACT_UNKNOWN_PEERS, FTS_INTEGRITY_READ_ONLY, NOT_OBSERVED, PEER_NEVER_PULLED,
        PEER_NEVER_PUSHED, REACHABLE, SECTION_CORRUPT_GOVERNANCE,
        SECTION_DEPLOYMENT_SHAPE_DETECTOR, SECTION_EMBEDDINGS_REACHABILITY, SECTION_FORENSIC_LOG,
        SECTION_IDENTITY, SECTION_KEY_POSTURE, SECTION_TRANSIT_ENCRYPTION,
        SECTION_UNSTAMPED_OWNERS, SYNC_STATE_UNREADABLE,
    };
    use super::render::{render_hooks_human_with, render_text};
    use super::sections_federation::{section_peer_allowlist_3582, section_sync_at};
    use super::sections_identity_governance::{
        identity_admin_header_trust_refusal_9947, identity_caller_signing_facts,
        identity_signing_facts, section_governance,
    };
    #[cfg(feature = "sal-postgres")]
    use super::sections_postgres::{
        pg_extensions_verdict_3264, transition_identities_section_4024,
    };
    use super::sections_reachability::{
        gpu_policy_warn_applicable, probe_refused_section, section_llm_reachability_1146,
        section_llm_reachability_from_resolved,
    };
    use super::sections_security::{
        forward_agent_key_file_fact, forward_url_posture, section_corrupt_governance_4285,
        section_logging_pipeline_3651,
    };
    use super::sections_storage::{
        section_embedding_space_census_2167, section_index, section_storage, synchronous_escalation,
    };
    use super::*;
    use crate::cli::test_utils::{TestEnv, materialize_empty_schema, seed_memory};
    use fixtures::{
        assert_governance_enforced_3430, assert_governance_inert_3430, assert_index_hnsw_cap,
        assert_schema_behind_output_3434, assert_storage_missing_schema,
        assert_storage_sync_drift_3553, fact, find, mk_report, mk_section, pipeline_status,
        run_local_collect, seed_governance_rule_3430, stamp_schema_behind_3434,
    };
    use rusqlite::params;

    mod audit_unrecorded_9175;
    mod core;
    mod cov_identity_3521;
    mod fixtures;
    #[cfg(feature = "sal-postgres")]
    mod pg_extensions_3264;
    mod reachability_posture;
    mod reflection_health;
    mod remote;
    mod security_governance;
    mod sync_webhook;
    mod tokens_hooks;

    fn run_local_collect_under(
        outer_env: &crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard<
            'static,
        >,
        db_path: &Path,
    ) -> Report {
        let _guard = crate::store_url::StoreUrlEnvGuard::acquire(outer_env);
        // SAFETY: StoreUrlEnvGuard is held for the entire call.
        unsafe {
            std::env::remove_var(crate::store_url::STORE_URL_ENV);
            std::env::remove_var(crate::store_url::STORE_URL_FILE_ENV);
        }
        if !db_path.exists() {
            materialize_empty_schema(db_path);
        }
        let mut report = run_local(db_path, None);
        report.compute_overall();
        report
    }

    #[cfg(not(feature = "sqlcipher"))]
    #[test]
    fn encrypt_at_rest_storage_section_agrees_with_serve_boot_b3() {
        if crate::config::run_env_isolated_child_or_spawn(
            "cli::doctor::tests::encrypt_at_rest_storage_section_agrees_with_serve_boot_b3",
        ) {
            return;
        }
        let lock =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire(
            );
        let guard = crate::test_support::EnvGuard::capture(crate::encryption::ENV_ENCRYPT_AT_REST);
        guard.set("1");
        crate::encryption::set_config_at_rest(false);
        let env = TestEnv::fresh();
        let report = run_local_collect_under(&lock, &env.db_path);
        let storage = find(&report, "Storage");
        assert_eq!(fact(storage, "at_rest"), "ENCRYPT_AT_REST");
        assert_eq!(storage.severity, Severity::Info);
        crate::encryption::set_config_at_rest(false);
    }

    #[test]
    fn governance_section_flags_enabled_but_inert_rules_3430() {
        let (_env, conn, pk_b64) = seed_governance_rule_3430(false);
        let outer =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire(
            );
        let _guard = crate::store_url::StoreUrlEnvGuard::acquire(&outer);
        let prior = std::env::var_os("AI_MEMORY_OPERATOR_PUBKEY");
        // SAFETY: serialised by the process-global env lock held above.
        unsafe { std::env::set_var("AI_MEMORY_OPERATOR_PUBKEY", pk_b64) };
        let section = section_governance(&conn);
        // SAFETY: same lock scope.
        unsafe {
            match prior {
                Some(v) => std::env::set_var("AI_MEMORY_OPERATOR_PUBKEY", v),
                None => std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY"),
            }
        }
        assert_governance_inert_3430(&section);
    }

    #[test]
    fn governance_section_reports_a_correctly_signed_rule_as_enforced_3430() {
        let (_env, conn, pk_b64) = seed_governance_rule_3430(true);
        let outer =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire(
            );
        let _guard = crate::store_url::StoreUrlEnvGuard::acquire(&outer);
        let prior = std::env::var_os("AI_MEMORY_OPERATOR_PUBKEY");
        // SAFETY: serialised by the process-global env lock held above.
        unsafe { std::env::set_var("AI_MEMORY_OPERATOR_PUBKEY", pk_b64) };
        let section = section_governance(&conn);
        // SAFETY: same lock scope.
        unsafe {
            match prior {
                Some(v) => std::env::set_var("AI_MEMORY_OPERATOR_PUBKEY", v),
                None => std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY"),
            }
        }
        assert_governance_enforced_3430(&section);
    }

    #[test]
    fn storage_section_is_critical_when_a_core_relation_was_lost() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("doctor-3113-lost.db");
        drop(crate::db::open(&path).expect("open"));
        let raw = rusqlite::Connection::open(&path).expect("reopen");
        raw.execute_batch(&format!(
            "DROP TABLE IF EXISTS {};",
            crate::storage::schema_integrity::TABLE_GOVERNANCE_RULES
        ))
        .expect("drop core relation");
        let section = section_storage(&raw, &path);
        assert_eq!(section.severity, Severity::Critical, "{:?}", section.facts);
        assert!(section.facts.iter().any(|(k, v)| k == FACT_CORE_RELATIONS
            && v.contains(crate::storage::schema_integrity::TABLE_GOVERNANCE_RULES)));
        assert!(section.note.as_ref().is_some_and(|n| n.contains("ABSENT")));
    }

    #[test]
    fn storage_section_warns_with_stats_error_on_missing_schema() {
        let conn = rusqlite::Connection::open_in_memory().expect("open_in_memory");
        assert_storage_missing_schema(&conn);
    }

    #[test]
    fn storage_section_flags_unfunnelled_synchronous_drift_3553() {
        let conn = rusqlite::Connection::open_in_memory().expect("open_in_memory");
        assert_storage_sync_drift_3553(&conn);
    }

    #[test]
    fn index_section_warns_when_hnsw_within_5pct_of_cap() {
        let conn = rusqlite::Connection::open_in_memory().expect("open_in_memory");
        assert_index_hnsw_cap(&conn);
    }

    type EnvLockProof =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard<'static>;

    struct EnvScope<'a> {
        _lock: &'a EnvLockProof,
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl<'a> EnvScope<'a> {
        fn set(lock: &'a EnvLockProof, pairs: &[(&'static str, &str)]) -> Self {
            let mut prev = Vec::new();
            for (k, v) in pairs {
                prev.push((*k, std::env::var_os(k)));
                // SAFETY: `lock` holds the crate-wide env lock.
                unsafe { std::env::set_var(k, v) };
            }
            prev.push((
                "AI_MEMORY_NO_CONFIG",
                std::env::var_os("AI_MEMORY_NO_CONFIG"),
            ));
            // SAFETY: `lock` holds the crate-wide env lock.
            unsafe { std::env::set_var("AI_MEMORY_NO_CONFIG", "1") };
            Self {
                _lock: lock,
                saved: prev,
            }
        }
    }

    impl Drop for EnvScope<'_> {
        fn drop(&mut self) {
            for (k, v) in self.saved.iter().rev() {
                match v {
                    // SAFETY: `self._lock` borrows a live `EnvLockGuard`.
                    Some(val) => unsafe { std::env::set_var(k, val) },
                    // SAFETY: as above.
                    None => unsafe { std::env::remove_var(k) },
                }
            }
        }
    }

    fn clear_llm_embed_env(_lock: &EnvLockProof) {
        for k in [
            "AI_MEMORY_LLM_BACKEND",
            "AI_MEMORY_LLM_BASE_URL",
            "AI_MEMORY_LLM_API_KEY",
            "AI_MEMORY_LLM_MODEL",
            "AI_MEMORY_EMBED_BACKEND",
            "AI_MEMORY_EMBED_BASE_URL",
            "AI_MEMORY_EMBED_API_KEY",
            "AI_MEMORY_EMBED_MODEL",
        ] {
            // SAFETY: `_lock` holds the crate-wide env lock.
            unsafe { std::env::remove_var(k) };
        }
    }

    #[test]
    fn doctor_schema_behind_is_critical_storage_3434() {
        let mut env = crate::cli::test_utils::TestEnv::fresh();
        drop(crate::db::open(&env.db_path).expect("create"));
        let behind = {
            let conn = rusqlite::Connection::open(&env.db_path).expect("raw reopen");
            stamp_schema_behind_3434(&conn)
        };
        let db_path = env.db_path.clone();
        let mut out = env.output();
        let code = run(&db_path, &DoctorArgs::default(), &mut out).unwrap();
        assert_schema_behind_output_3434(code, &env.stdout);
        let still: i64 = rusqlite::Connection::open(&db_path)
            .expect("raw reopen after refusal")
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |r| r.get(0),
            )
            .expect("stamp readable");
        assert_eq!(still, behind, "doctor must not migrate a behind stamp");
    }
}
