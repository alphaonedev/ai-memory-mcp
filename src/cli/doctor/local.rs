// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Local (`--db`) diagnostic runner, API-key resolution, posture formatting,
//! and schema-version repair helpers for `ai-memory doctor`.

use super::probe;
use super::probe::{
    DiagnosticProbe, DoctorArgs, FACT_BINARY_SUPPORTS_SCHEMA, FACT_DB_SCHEMA, FACT_SCHEMA_STAMP,
    RemoteAuth, Report, ReportSection, SECTION_DEPLOYMENT_SHAPE_DETECTOR,
    SECTION_TRANSIT_ENCRYPTION, Severity,
};
use super::render::render_text;
use super::sections_config;
use super::sections_config::section_deployment_shape_3714;
use super::sections_federation;
use super::sections_identity_governance;
use super::sections_reachability;
use super::sections_security;
use super::sections_security::{
    audit_configured_enabled_3975, forensic_dir_for_doctor, section_corrupt_governance_4285,
    section_key_posture_3717, section_transit_encryption_3705, section_unstamped_owners_3124,
};
use super::sections_storage;
use crate::cli::CliOutput;
use crate::db;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// Dependency-injected root callbacks so `local` never imports back from the
/// `doctor` module root (keeps the module graph strictly acyclic).
#[derive(Clone, Copy)]
pub(super) struct LocalRunHooks {
    pub(super) euid: fn() -> u32,
    pub(super) unset_pinned_knobs: fn() -> Vec<&'static str>,
    pub(super) gpu_detected: fn() -> bool,
    pub(super) run_remote: fn(&str, &Path, &RemoteAuth) -> Report,
    #[cfg(feature = "sal-postgres")]
    pub(super) pg_sections: fn() -> Vec<ReportSection>,
}

/// #2815 / #1927 — resolve the api-key WITHOUT putting it on argv when the
/// operator supplied a file. `--api-key-file` wins over `--api-key`; the file
/// contents are trimmed (a trailing newline is the common shape).
///
/// # Errors
///
/// Returns `Err` when `--api-key-file` names an unreadable path — a silent
/// fallback to "no api key" would surface as an opaque 401 instead of naming
/// the real fault.
pub(crate) fn resolve_doctor_api_key(args: &DoctorArgs) -> Result<Option<String>> {
    if let Some(path) = args.api_key_file.as_deref() {
        // #1790 / #3205 — open ONCE, fstat that handle, read the same
        // handle. A path-then-read pair lets a decoy pass the mode gate
        // and a lax-mode secret be read in its place.
        let mut f = std::fs::File::open(path)
            .with_context(|| format!("read --api-key-file {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = f.metadata().with_context(|| {
                format!(
                    "stat --api-key-file {} for permission check (#1790)",
                    path.display()
                )
            })?;
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                anyhow::bail!(
                    "--api-key-file {} has lax permissions (mode {:o}, group/world bits set); \
                     tighten with `chmod 0600 {}`",
                    path.display(),
                    mode & 0o777,
                    path.display()
                );
            }
        }
        let mut raw = String::new();
        {
            use std::io::Read as _;
            f.read_to_string(&mut raw)
                .with_context(|| format!("read --api-key-file {}", path.display()))?;
        }
        let token = raw.trim().to_string();
        if token.is_empty() {
            anyhow::bail!("--api-key-file {} is empty", path.display());
        }
        return Ok(Some(token));
    }
    Ok(args.api_key.clone())
}

/// Entry point. Returns the process exit code as a `i32` (0/1/2). The
/// caller (daemon_runtime) must `std::process::exit(code)` after the WAL
/// checkpoint has been skipped (doctor never migrates; its one write is the
/// #4121 refused-probe audit row, appended to the existing file).
///
/// # Errors
///
/// Returns `Err` only when the report itself cannot be written to the
/// output stream — DB / HTTP errors are folded into NOT_AVAILABLE
/// sections so a partial report still renders.
pub(super) fn run_with_hooks(
    db_path: &Path,
    args: &DoctorArgs,
    out: &mut CliOutput<'_>,
    hooks: LocalRunHooks,
) -> Result<i32> {
    let mut report = if let Some(url) = &args.remote {
        // #2815 — resolve the transport posture ONCE. A malformed
        // `--api-key-file` fails LOUD here rather than degrading into an
        // unauthenticated probe that renders a misleading `critical`.
        let auth = RemoteAuth {
            ca_cert: args.ca_cert.clone(),
            client_cert: args.client_cert.clone(),
            client_key: args.client_key.clone(),
            api_key: resolve_doctor_api_key(args)?,
        };
        (hooks.run_remote)(url, db_path, &auth)
    } else {
        run_local_with_hooks(db_path, args.agent_id.as_deref(), hooks)
    };
    report.compute_overall();

    if args.json {
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        render_text(&report, out)?;
    }

    let code = match report.overall {
        Severity::Critical => 2,
        Severity::Warning if args.fail_on_warn => 1,
        _ => 0,
    };
    Ok(code)
}

/// v1.0.0 #2555 — write a `VACUUM INTO` sibling snapshot before a schema-version
/// restamp. `None` when the connection has no on-disk file (an in-memory DB).
///
/// `VACUUM INTO` (not a raw file copy) produces a transactionally-consistent,
/// openable image that folds in any pending WAL frames and inherits the
/// source connection's SQLCipher keying — the same choice
/// `snapshot_before_migration` makes.
///
/// # Errors
///
/// Propagates a `VACUUM INTO` failure so the caller REFUSES the restamp — a
/// repair that could not be backed up must not proceed.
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
    // v1.0.0 #8950 — staged privately and published by a link that never
    // follows or replaces an entry planted at the snapshot name.
    let stage = crate::storage::snapshot_file::stage_beside(&snapshot_path, "repair snapshot")?;
    #[cfg(test)]
    crate::storage::snapshot_file::seam::fire(
        crate::storage::snapshot_file::seam::Point::Fill,
        &snapshot_path,
    );
    // Single-quote-escape the target for the SQL string literal (crate-derived
    // path, but doubling quotes is the correct hygiene).
    let escaped = stage.path().to_string_lossy().replace('\'', "''");
    conn.execute(&format!("VACUUM INTO '{escaped}'"), [])
        .with_context(|| {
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
    // #10214: a snapshot whose directory fsync failed IS written (it stays
    // for the operator) but is no proven recovery point, so the restamp is
    // refused with the "written, not confirmed durable" error.
    let (file, durability) = stage.publish()?;
    drop(file);
    crate::storage::snapshot_file::require_durable(durability)?;
    Ok(Some(snapshot_path))
}

pub(super) fn repair_schema_version_sqlite(
    resolved: &Path,
    target: i64,
    verb: &str,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let supported = crate::storage::migrations::current_schema_version();
    if !(1..=supported).contains(&target) {
        writeln!(
            out.stderr,
            "ai-memory {verb}: target {target} is out of range — it must be between 1 and              {supported} (the schema this binary understands). Restamp to the version this              database was last migrated to."
        )?;
        return Ok(2);
    }
    if !resolved.exists() {
        writeln!(
            out.stderr,
            "ai-memory {verb}: no database at {}",
            resolved.display()
        )?;
        return Ok(2);
    }
    let conn = db::open_unmigrated(resolved).context("open database for schema-version repair")?;
    let observed: i64 = conn
        .query_row(
            crate::storage::migrations::SELECT_SCHEMA_VERSION_SQL,
            [],
            |r| r.get(0),
        )
        .context("read current schema_version")?;
    let snapshot = snapshot_before_repair(&conn, resolved, observed, target)
        .context("snapshot-first backup before restamping schema_version")?;
    {
        let tx = crate::storage::connection::WriteTxn::begin(&conn)
            .context("begin schema-version restamp transaction")?;
        conn.execute("DELETE FROM schema_version", [])
            .context("clear schema_version")?;
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            rusqlite::params![target],
        )
        .context("write the repaired schema_version")?;
        tx.commit().context("commit schema-version restamp")?;
    }
    writeln!(
        out.stdout,
        "ai-memory {verb}: restamped {path}\n  observed schema_version: {observed}\n           repaired schema_version: {target}\n  snapshot: {snap}\n  next: run `ai-memory boot`          (or `ai-memory doctor`) to confirm the database now opens; the next open applies the          pending migration ladder.",
        path = resolved.display(),
        snap = snapshot.as_deref().map_or_else(
            || "(in-memory — none)".to_string(),
            |p| p.display().to_string()
        ),
    )?;
    Ok(0)
}

pub(super) fn render_posture_output(
    name: &str,
    json: bool,
    checks: &[crate::enterprise_federation_posture::PostureCheck],
    overall_pass: bool,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    if json {
        let payload = serde_json::json!({
            "posture": name,
            "pass": overall_pass,
            "checks": checks,
        });
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        writeln!(out.stdout, "ai-memory doctor --posture {name}")?;
        writeln!(
            out.stdout,
            "  (v1.0.0 3x7 cutline ruling §5.3 — docs/audit/3x7-v1-cutline-ruling-2026-08-01.md)"
        )?;
        writeln!(out.stdout)?;
        for c in checks {
            let label = if c.pass { "PASS" } else { "FAIL" };
            writeln!(out.stdout, "  [{label}] {}", c.control)?;
            writeln!(out.stdout, "         required: {}", c.required)?;
            writeln!(out.stdout, "         actual:   {}", c.actual)?;
            if !c.pass {
                writeln!(out.stdout, "         fix:      {}", c.remediation)?;
            }
        }
        writeln!(out.stdout)?;
        writeln!(
            out.stdout,
            "overall: {}",
            if overall_pass { "PASS" } else { "FAIL" }
        )?;
    }
    Ok(if overall_pass { 0 } else { 2 })
}

pub(super) fn run_local_with_hooks(
    db_path: &Path,
    caller_agent_id: Option<&str>,
    hooks: LocalRunHooks,
) -> Report {
    let mut sections = Vec::with_capacity(7);

    // #3166 — FIRST, and BEFORE the database open, because the two faults are
    // causally linked: an unusable `config.toml` resolves `db` to the relative
    // `ai-memory.db` in `$PWD`, so the very next step ("could not open
    // database") is a SYMPTOM whose cause would otherwise never be printed.
    let unset_knobs = (hooks.unset_pinned_knobs)();
    let log_status = crate::logging::log_pipeline_status();
    let audit_status = crate::audit::audit_trail_status();
    let peer_report = crate::federation::peer_posture::observe(None);
    let forensic_inspection =
        crate::governance::audit::inspect_forensic_tail(&forensic_dir_for_doctor());

    sections.push(sections_config::ConfigHealthProbe.run());
    if let Some(section) = section_deployment_shape_3714() {
        sections.push(section);
    }
    // v1.0.0 #3700, #3705, #3651, #3975, #3582, #4199/#4203 — pre-open
    // probes evaluated through the uniform `DiagnosticProbe` pipeline.
    let detector_probe = sections_config::DeploymentShapeDetectorProbe {
        registered_agents: None,
        unset_pinned_knobs: &unset_knobs,
    };
    let transit_probe = sections_security::TransitEncryptionProbe(None);
    let logging_probe = sections_security::LoggingPipelineProbe(&log_status);
    let audit_probe = sections_security::AuditTrailProbe {
        status: &audit_status,
        configured_enabled: audit_configured_enabled_3975(),
        fail_closed_text: fail_closed_fact(audit_status.fail_closed, audit_status.latched),
    };
    let peer_probe = sections_federation::PeerAllowlistProbe(&peer_report);
    let forensic_probe = sections_security::ForensicLogProbe(&forensic_inspection);
    probe::run_probes(
        &[
            &detector_probe,
            &transit_probe,
            &logging_probe,
            &audit_probe,
            &peer_probe,
            &forensic_probe,
        ],
        &mut sections,
    );

    // v1.0.0 (#3264) — Postgres extension health, BEFORE the SQLite open for
    // the same reason `section_config_health_3166` is: on a `postgres://`
    // deployment the local SQLite path is not the real store, so the open
    // below may legitimately fail and short-circuit the rest of the report.
    // Omitted entirely on a SQLite deployment (and on a build without the
    // `sal-postgres` feature, which already refuses a `postgres://` store
    // URL outright).
    #[cfg(feature = "sal-postgres")]
    sections.extend((hooks.pg_sections)());

    // Open the connection once, READ-ONLY. A missing path is a refusal,
    // never a create-and-migrate (#3434 — clap advertises "never changes a
    // memory, the schema or the file set"; the one write is the #4121
    // refused-probe audit row, through its own existing-file open).
    // Failures bubble into a single Critical section and the rest of the
    // report is N/A. Identity still renders (the keystore is independent
    // of the database).
    let conn = match db::open_existing_read_only(db_path) {
        Ok(c) => c,
        Err(e) => {
            // v1.0.0 #2445 — name the schema-AHEAD refusal explicitly. `doctor`
            // is the other verb (with `boot`) an operator reaches for when a
            // downgraded node will not start, so the one diagnosis it must not
            // flatten into "could not open database" is the one that says
            // exactly which binary version to install.
            //
            // v1.0.0 #2564 — the LOW-end refusal gets the SAME treatment for
            // the same reason. It is the harder incident to diagnose of the
            // two: a destroyed `schema_version` row leaves a database that
            // looks perfectly healthy from the outside, so flattening it into
            // "could not open database" would hide the single fact the
            // operator needs (the stamp, not the data, is what is wrong) at
            // the exact moment it is needed.
            let ahead = crate::storage::schema_guard::schema_ahead_of(&e);
            let zeroed = crate::storage::schema_guard::schema_stamp_zeroed(&e);
            // v1.0.0 #2555 — the POISONED-ledger refusal gets the same
            // by-name treatment: it is the incident whose remedy differs most
            // from the others (no binary wrote the observed version, so
            // "upgrade" is a dead end — the repair verb is the recovery), so
            // flattening it into "could not open database" would hide the one
            // fact the operator needs.
            let poisoned = crate::storage::schema_guard::schema_version_poisoned(&e);
            let behind = crate::storage::schema_guard::schema_behind_read_only(&e);
            let mut facts = vec![("error".into(), e.to_string())];
            if let Some(a) = ahead {
                facts.push((FACT_DB_SCHEMA.into(), a.observed.to_string()));
                facts.push((FACT_BINARY_SUPPORTS_SCHEMA.into(), a.supported.to_string()));
            }
            if let Some(z) = zeroed {
                facts.push((FACT_DB_SCHEMA.into(), z.observed.to_string()));
                facts.push((FACT_BINARY_SUPPORTS_SCHEMA.into(), z.supported.to_string()));
                facts.push((FACT_SCHEMA_STAMP.into(), "invalid".into()));
            }
            if let Some(p) = poisoned {
                facts.push((FACT_DB_SCHEMA.into(), p.observed.to_string()));
                facts.push(("max_schema_version".into(), p.max.to_string()));
                facts.push((FACT_BINARY_SUPPORTS_SCHEMA.into(), p.supported.to_string()));
                facts.push((FACT_SCHEMA_STAMP.into(), "poisoned".into()));
            }
            if let Some(b) = behind {
                facts.push((FACT_DB_SCHEMA.into(), b.observed.to_string()));
                facts.push((FACT_BINARY_SUPPORTS_SCHEMA.into(), b.supported.to_string()));
                facts.push((FACT_SCHEMA_STAMP.into(), "behind".into()));
            }
            sections.push(section_identity_3147_hook(
                None,
                db_path,
                caller_agent_id,
                (hooks.euid)(),
            ));
            sections.push(section_key_posture_3717(caller_agent_id));
            sections.push(ReportSection {
                name: "Storage".into(),
                severity: Severity::Critical,
                facts,
                note: Some(if ahead.is_some() {
                    format!(
                        "database at {} is on a schema NEWER than this binary — refusing \
                         to operate it. Every other section is N/A. `ai-memory backup` \
                         still works against this database.",
                        crate::url_display::db_path_display(db_path)
                    )
                } else if zeroed.is_some() {
                    format!(
                        "database at {} records an INVALID schema version (zero, negative \
                         or deleted) while holding durable rows — refusing to operate it, \
                         because migrating from a zero stamp would replay the entire \
                         migration ladder over live data with the pre-migration safety \
                         snapshot suppressed. Every other section is N/A. `ai-memory \
                         backup` still works against this database: snapshot it BEFORE \
                         repairing the `schema_version` row.",
                        crate::url_display::db_path_display(db_path)
                    )
                } else if poisoned.is_some() {
                    format!(
                        "database at {} records a POISONED schema version (above the \
                         maximum any real migration ladder can reach) — refusing to \
                         operate it. No ai-memory binary wrote this value, so upgrading \
                         cannot fix it. Every other section is N/A. `ai-memory backup` \
                         still works against this database: snapshot it, then restamp \
                         with `ai-memory doctor --repair-schema-version <N>`.",
                        crate::url_display::db_path_display(db_path)
                    )
                } else if let Some(b) = behind {
                    format!(
                        "database at {} is on schema v{}, behind this binary (v{}) — \
                         refusing to operate it (read-only; {}). {}. \
                         Every other section is N/A.",
                        crate::url_display::db_path_display(db_path),
                        b.observed,
                        b.supported,
                        crate::storage::schema_guard::SCHEMA_BEHIND_READ_ONLY_REFUSAL,
                        crate::storage::schema_guard::schema_behind_repair_clause(
                            crate::storage::schema_guard::BACKEND_SQLITE
                        ),
                    )
                } else if e.to_string().contains(db::MISSING_DATABASE_REFUSAL) {
                    format!(
                        "database at {} does not exist — refusing to create it \
                         (doctor never creates the database). Every other section is N/A.",
                        crate::url_display::db_path_display(db_path)
                    )
                } else {
                    format!(
                        "could not open database at {} — every other section is N/A",
                        crate::url_display::db_path_display(db_path)
                    )
                }),
            });
            return Report {
                mode: "local".into(),
                source: crate::url_display::db_path_display(db_path),
                generated_at: chrono::Utc::now().to_rfc3339(),
                sections,
                overall: Severity::Critical,
            };
        }
    };

    // v1.0.0 #3700 — fold the store-derived registry signal into the shape
    // section at index 1 (a fleet by registry alone is invisible pre-open).
    // A registry that cannot be read stays `unobservable` in the section
    // rather than being reported as an empty registry.
    if let Some(slot) = sections
        .iter_mut()
        .find(|s| s.name == SECTION_DEPLOYMENT_SHAPE_DETECTOR)
    {
        *slot = sections_config::section_deployment_shape_detector_3700_with(
            db::list_agents(&conn).ok().map(|a| a.len()),
            &(hooks.unset_pinned_knobs)(),
        );
    }
    // v1.0.0 #3705 — fold the subscriptions census into the transit section
    // at index 2 (plaintext webhook targets are invisible pre-open).
    if let Some(slot) = sections
        .iter_mut()
        .find(|s| s.name == SECTION_TRANSIT_ENCRYPTION)
    {
        *slot = section_transit_encryption_3705(Some(&conn));
    }
    let identity_probe = sections_identity_governance::IdentityProbe {
        conn: Some(&conn),
        db_path,
        caller_agent_id,
        euid: (hooks.euid)(),
    };
    let key_posture_probe = sections_security::KeyPostureProbe(caller_agent_id);
    let storage_probe = sections_storage::StorageProbe {
        conn: &conn,
        db_path,
    };
    let index_probe = sections_storage::IndexProbe(&conn);
    let embed_space_probe = sections_storage::EmbeddingSpaceCensusProbe(&conn);
    let recall_cov_probe = sections_storage::RecallIndexCoverageProbe(&conn);
    let corpus_life_probe = sections_storage::CorpusLifecycleProbe(&conn);
    probe::run_probes(
        &[
            &identity_probe,
            &key_posture_probe,
            &storage_probe,
            &index_probe,
            &embed_space_probe,
            &recall_cov_probe,
            &corpus_life_probe,
        ],
        &mut sections,
    );
    sections.push(section_unstamped_owners_3124(
        crate::identity::owner_stamp::sqlite_census(&conn).map_err(anyhow::Error::from),
        crate::identity::owner_stamp::BACKEND_LABEL_SQLITE,
    ));
    let recall_probe = sections_config::RecallLocalProbe;
    let gov_probe = sections_identity_governance::GovernanceProbe(&conn);
    probe::run_probes(&[&recall_probe, &gov_probe], &mut sections);
    sections.push(section_corrupt_governance_4285(
        crate::storage::list_corrupt_governance_standards(&conn),
        crate::storage::CORRUPT_STANDARD_BACKEND_SQLITE,
    ));
    let sync_probe = sections_federation::SyncProbe(&conn);
    let webhook_probe = sections_federation::WebhookProbe(&conn);
    let caps_probe = sections_config::CapabilitiesLocalProbe;
    let reflection_probe = sections_config::ReflectionHealthProbe(&conn);
    let atom_probe = sections_config::AtomisationCuratorProbe(&conn);
    // #4121 / #4122 — a refused probe appends one signed EGRESS_INFERENCE_REFUSED
    // row to this database (proved present at the current schema above).
    let llm_probe = sections_reachability::LlmReachabilityProbe(Some(db_path));
    let embed_probe = sections_reachability::EmbeddingsReachabilityProbe {
        audit_db: Some(db_path),
        gpu_detected: hooks.gpu_detected,
    };
    probe::run_probes(
        &[
            &sync_probe,
            &webhook_probe,
            &caps_probe,
            &reflection_probe,
            &atom_probe,
            &llm_probe,
            &embed_probe,
        ],
        &mut sections,
    );
    // v1.0.0 #3471 — the wake-hub posture. Filesystem + `getrlimit` only: the
    // hub opens no store, so this section cannot be affected by (or affect)
    // the database connection above.
    sections.push(crate::cli::doctor_wake_hub::section_wake_hub_3471(
        &crate::config::AppConfig::load(),
    ));

    Report {
        mode: "local".into(),
        source: crate::url_display::db_path_display(db_path),
        generated_at: chrono::Utc::now().to_rfc3339(),
        sections,
        overall: Severity::Info,
    }
}

pub(super) fn section_identity_3147_hook(
    conn: Option<&rusqlite::Connection>,
    db_path: &Path,
    caller_agent_id: Option<&str>,
    euid: u32,
) -> ReportSection {
    sections_identity_governance::section_identity_3147_with_euid(
        conn,
        db_path,
        caller_agent_id,
        euid,
    )
}

#[cfg(test)]
pub(super) fn section_audit_trail_3975(
    status: &crate::audit::AuditTrailStatus,
    configured_enabled: bool,
) -> ReportSection {
    sections_security::section_audit_trail_3975_with(
        status,
        configured_enabled,
        fail_closed_fact(status.fail_closed, status.latched),
    )
}

/// #4400 — the `fail_closed` fact of the audit-trail section.
pub(super) fn fail_closed_fact(fail_closed: bool, latched: bool) -> &'static str {
    match (fail_closed, latched) {
        (false, _) => "off (lost events are counted; writes proceed)",
        (true, false) => "on (a failed audit write refuses later mutations)",
        (true, true) => "on, LATCHED (mutating operations are refused)",
    }
}
