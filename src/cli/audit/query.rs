// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory audit` read/verify/tail/path subcommands.

use super::types::{ShowArgs, TailArgs, VerifyArgs};
use crate::audit::{
    AuditEvent, resolve_audit_path, resolve_audit_path_with_override, verify_chain,
};
use crate::cli::CliOutput;
use crate::config::AppConfig;
use crate::models::field_names;
use anyhow::Result;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;

/// v0.6.4-009 — print rows from the `audit_log` SQLite table.
pub(super) fn run_show(args: &ShowArgs, db_path: &Path, out: &mut CliOutput<'_>) -> Result<i32> {
    let conn = crate::db::open(db_path)?;
    let rows = crate::db::list_capability_expansions(&conn, args.limit, args.principal.as_deref())?;
    if args.json {
        let payload: Vec<serde_json::Value> = rows
            .iter()
            .map(|r| {
                serde_json::json!({
                    "id": r.id,
                    "agent_id": r.agent_id,
                    "event_type": r.event_type,
                    "requested_family": r.requested_family,
                    "granted": r.granted,
                    "attestation_tier": r.attestation_tier,
                    "timestamp": r.timestamp,
                })
            })
            .collect();
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
        return Ok(0);
    }
    if rows.is_empty() {
        writeln!(out.stdout, "audit_log: no rows")?;
        return Ok(0);
    }
    writeln!(
        out.stdout,
        "{:<25} {:<7} {:<12} {:<32} {:<6}",
        "timestamp", "granted", "family", "agent_id", "event"
    )?;
    for r in &rows {
        let aid = r.agent_id.as_deref().unwrap_or("<anonymous>");
        let fam = r.requested_family.as_deref().unwrap_or("-");
        writeln!(
            out.stdout,
            "{:<25} {:<7} {:<12} {:<32} {:<6}",
            r.timestamp,
            if r.granted { "ALLOW" } else { "DENY" },
            fam,
            aid,
            r.event_type
        )?;
    }
    Ok(0)
}

/// Resolve the audit log path honouring (in order): explicit per-subcommand
/// `--path` (legacy `VerifyArgs.path` / `TailArgs.path`), the global
/// `--audit-dir` flag, `AI_MEMORY_AUDIT_DIR`, `[audit] path` in
/// config.toml, and the platform default. Falls back to the loose
/// `resolve_audit_path` if any layer above produces an error so the
/// `audit path` subcommand can still print a useful answer when
/// `--audit-dir` is mistyped.
pub(super) fn resolve_path(
    app_config: &AppConfig,
    cli_audit_dir: Option<&std::path::Path>,
    explicit_per_cmd: Option<&str>,
) -> std::path::PathBuf {
    if let Some(p) = explicit_per_cmd {
        return std::path::PathBuf::from(crate::audit::expand_tilde(p));
    }
    let cfg = app_config.effective_audit();
    if let Ok((p, _src)) = resolve_audit_path_with_override(cli_audit_dir, &cfg) {
        return p;
    }
    resolve_audit_path(&cfg)
}

pub(super) fn run_verify(
    args: &VerifyArgs,
    cli_audit_dir: Option<&std::path::Path>,
    app_config: &AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    // v0.7.0 #697 — forensic verify (Ed25519-signed, daily-rotated)
    // takes priority when `--since` is supplied. The flat `audit.log`
    // verifier ignores the `--since` semantic by design (that log is
    // a single file).
    if let Some(since) = args.since.as_deref() {
        return run_forensic_verify(since, args, cli_audit_dir, app_config, out);
    }
    let path = resolve_path(app_config, cli_audit_dir, args.path.as_deref());
    if !path.exists() {
        if args.json {
            writeln!(
                out.stdout,
                "{}",
                serde_json::json!({
                    "status": "ok",
                    (field_names::TOTAL_LINES): 0,
                    "note": "audit log does not exist (audit may be disabled)",
                    "path": path.display().to_string(),
                })
            )?;
        } else {
            writeln!(
                out.stdout,
                "audit verify: log not present at {} — nothing to check",
                path.display()
            )?;
        }
        return Ok(0);
    }
    let report = verify_chain(&path)?;
    // #4021: gaps are reported on EVERY outcome (additive `gaps` +
    // `gap_count`); the `failure` object keeps its shape and kinds.
    let gaps_json: Vec<serde_json::Value> = report
        .gaps
        .iter()
        .map(|g| serde_json::json!({"from": g.from, "to": g.to}))
        .collect();
    if let Some(failure) = &report.first_failure {
        if args.json {
            writeln!(
                out.stdout,
                "{}",
                serde_json::json!({
                    "status": "fail",
                    (field_names::TOTAL_LINES): report.total_lines,
                    "failure": {
                        (field_names::LINE_NUMBER): failure.line_number,
                        "kind": format!("{:?}", failure.kind),
                        "detail": failure.detail,
                    },
                    "gaps": gaps_json,
                    "gap_count": report.gaps.len(),
                    // #4211: additive; the lines of a TornRecord verdict.
                    "torn_lines": report.torn_lines,
                    "path": path.display().to_string(),
                })
            )?;
        } else {
            writeln!(
                out.stderr,
                "audit verify FAIL at line {}: {:?} — {}",
                failure.line_number, failure.kind, failure.detail
            )?;
        }
        return Ok(2);
    }
    // #4021 (5-agent vote 4d3ea1c5, decision 491afb1f): a gap is a lost event
    // and FAILS by default, as its own class. Only an EXACT acknowledgement
    // passes it.
    let unacknowledged = report.unacknowledged_gaps(&args.acknowledge_gaps);
    if !unacknowledged.is_empty() {
        let message = crate::audit::lost_events_message(&unacknowledged);
        if args.json {
            let missing: Vec<serde_json::Value> = unacknowledged
                .iter()
                .map(|g| serde_json::json!({"from": g.from, "to": g.to}))
                .collect();
            writeln!(
                out.stdout,
                "{}",
                serde_json::json!({
                    "status": "fail",
                    (field_names::TOTAL_LINES): report.total_lines,
                    "failure": {
                        (field_names::LINE_NUMBER): serde_json::Value::Null,
                        "kind": "SequenceGap",
                        "detail": message,
                    },
                    "gaps": gaps_json,
                    "gap_count": report.gaps.len(),
                    "unacknowledged_gaps": missing,
                    "path": path.display().to_string(),
                })
            )?;
        } else {
            writeln!(out.stderr, "audit verify FAIL: {message}")?;
        }
        return Ok(2);
    }
    // An acknowledgement that matched nothing is reported, so a stale one
    // left in a cron line is visible rather than silently inert.
    let unused: Vec<String> = args
        .acknowledge_gaps
        .iter()
        .filter(|a| !report.gaps.contains(a))
        .map(ToString::to_string)
        .collect();
    let status = if report.gaps.is_empty() {
        "ok"
    } else {
        "ok_acknowledged_gaps"
    };
    if args.json {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "status": status,
                (field_names::TOTAL_LINES): report.total_lines,
                "gaps": gaps_json,
                "gap_count": report.gaps.len(),
                "unmatched_acknowledgements": unused,
                "path": path.display().to_string(),
            })
        )?;
    } else if report.gaps.is_empty() {
        writeln!(
            out.stdout,
            "audit verify OK: {} line(s) verified at {}",
            report.total_lines,
            path.display()
        )?;
    } else {
        let ranges = report
            .gaps
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        writeln!(
            out.stdout,
            "audit verify OK WITH ACKNOWLEDGED GAPS: {} line(s) verified at {}; \
             missing sequence ranges {ranges} were acknowledged as lost events",
            report.total_lines,
            path.display()
        )?;
    }
    if !unused.is_empty() {
        writeln!(
            out.stderr,
            "audit verify: --acknowledge-gaps range(s) {} match no gap in this trail",
            unused.join(",")
        )?;
    }
    Ok(0)
}

/// v0.7.0 #697 — forensic verify dispatch. Resolves the forensic
/// directory (default = same as the flat audit-log dir), loads the
/// daemon's Ed25519 public key, and walks every
/// `forensic-<YYYY-MM-DD>.jsonl` file at or after `--since`.
///
/// Exit codes mirror the flat verifier:
/// - `0` — chain intact (signed or unsigned)
/// - `2` — at least one row failed
pub(super) fn run_forensic_verify(
    since: &str,
    args: &VerifyArgs,
    cli_audit_dir: Option<&std::path::Path>,
    app_config: &AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    // Forensic files live alongside the flat audit.log file — same
    // resolution ladder. Walk-up from the resolved audit log file to
    // its directory.
    let log_path = resolve_path(app_config, cli_audit_dir, args.path.as_deref());
    let dir = log_path
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| std::path::PathBuf::from("."));

    // Resolve the agent_id whose pubkey signs the forensic log. The
    // operator can override via `--forensic-agent-id` for off-default
    // signers (e.g. an HSM-rotated key). Falls back to the resolved
    // daemon agent_id.
    let agent_id = args
        .forensic_agent_id
        .clone()
        .or_else(|| crate::identity::resolve_agent_id(None, None).ok())
        .unwrap_or_else(|| "ai-memory".to_string());

    let public_key = crate::governance::audit::load_daemon_verifying_key(&agent_id).unwrap_or(None);

    let report = match crate::governance::audit::verify_since(&dir, since, public_key.as_ref()) {
        Ok(r) => r,
        Err(e) => {
            if args.json {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({
                        "status": "error",
                        "since": since,
                        "dir": dir.display().to_string(),
                        "error": e.to_string(),
                    })
                )?;
            } else {
                writeln!(
                    out.stderr,
                    "forensic verify error: {e} (dir={})",
                    dir.display()
                )?;
            }
            return Ok(2);
        }
    };

    if let Some(failure) = &report.first_failure {
        if args.json {
            writeln!(
                out.stdout,
                "{}",
                serde_json::json!({
                    "status": "fail",
                    (field_names::TOTAL_LINES): report.total_lines,
                    "unsigned_lines": report.unsigned_lines,
                    "failure": {
                        "file": failure.file.display().to_string(),
                        (field_names::LINE_NUMBER): failure.line_number,
                        "kind": format!("{:?}", failure.kind),
                        "detail": failure.detail,
                    },
                    "since": since,
                    "dir": dir.display().to_string(),
                })
            )?;
        } else {
            writeln!(
                out.stderr,
                "forensic verify FAIL at {}:{} — {:?}: {}",
                failure.file.display(),
                failure.line_number,
                failure.kind,
                failure.detail
            )?;
        }
        return Ok(2);
    }

    if args.json {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "status": "ok",
                (field_names::TOTAL_LINES): report.total_lines,
                "unsigned_lines": report.unsigned_lines,
                "since": since,
                "dir": dir.display().to_string(),
            })
        )?;
    } else {
        writeln!(
            out.stdout,
            "forensic verify OK: {} line(s) verified since {} ({} unsigned) at {}",
            report.total_lines,
            since,
            report.unsigned_lines,
            dir.display()
        )?;
    }
    Ok(0)
}

pub(super) fn run_tail(
    args: &TailArgs,
    cli_audit_dir: Option<&std::path::Path>,
    app_config: &AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let path = resolve_path(app_config, cli_audit_dir, args.path.as_deref());
    if !path.exists() {
        return Ok(0);
    }
    let f = fs::File::open(&path)?;
    let buf = BufReader::new(f);
    let mut keep: Vec<AuditEvent> = Vec::new();
    for line in buf.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(ev) = serde_json::from_str::<AuditEvent>(&line) else {
            continue;
        };
        if let Some(actor) = &args.actor
            && !ev.actor.agent_id.contains(actor)
        {
            continue;
        }
        if let Some(ns) = &args.namespace
            && ev.target.namespace != *ns
        {
            continue;
        }
        if let Some(action) = &args.action
            && ev.action.as_str() != action
        {
            continue;
        }
        keep.push(ev);
        if keep.len() > args.lines {
            keep.remove(0);
        }
    }
    let json_format = args.format != "text";
    for ev in &keep {
        if json_format {
            writeln!(out.stdout, "{}", serde_json::to_string(ev)?)?;
        } else {
            writeln!(
                out.stdout,
                "{} seq={} {} {} ns={} id={} outcome={:?}",
                ev.timestamp,
                ev.sequence,
                ev.actor.agent_id,
                ev.action.as_str(),
                ev.target.namespace,
                ev.target.memory_id,
                ev.outcome,
            )?;
        }
    }
    Ok(0)
}

pub(super) fn run_path(
    cli_audit_dir: Option<&std::path::Path>,
    app_config: &AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let p = resolve_path(app_config, cli_audit_dir, None);
    writeln!(out.stdout, "{}", p.display())?;
    Ok(0)
}
