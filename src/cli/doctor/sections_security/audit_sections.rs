// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Forensic-log, logging-pipeline, and audit-trail diagnostic probes.

use super::super::probe::{
    DiagnosticProbe, FACT_CHAIN_TAIL, ReportSection, SECTION_FORENSIC_LOG, Severity,
};
use std::path::{Path, PathBuf};

/// The forensic directory boot uses: the parent of the resolved audit path.
pub(in crate::cli::doctor) fn forensic_dir_for_doctor() -> PathBuf {
    let audit_cfg = crate::config::AppConfig::load().effective_audit();
    let log_path = crate::audit::resolve_audit_path(&audit_cfg);
    log_path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// #4199 / #4203 — the forensic governance log. Critical when its chain tail
/// cannot be established (every process then runs WITHOUT the forensic sink,
/// or refuses under `AI_MEMORY_REQUIRE_FORENSIC_SINK`) or when a file is dated
/// after today (never the tail, left in place as evidence).
pub(in crate::cli::doctor) fn section_forensic_log_4199(
    report: &crate::governance::audit::ForensicTailReport,
) -> ReportSection {
    use crate::governance::audit::{REQUIRE_FORENSIC_SINK_ENV, require_forensic_sink_enabled};
    let require = require_forensic_sink_enabled();
    let mut facts = vec![
        ("directory".to_string(), report.dir.display().to_string()),
        (
            "require_mode".to_string(),
            format!(
                "{REQUIRE_FORENSIC_SINK_ENV}={}",
                if require { "on" } else { "off" }
            ),
        ),
    ];
    let mut notes: Vec<String> = Vec::new();
    match &report.tail {
        Ok(None) => facts.push((
            FACT_CHAIN_TAIL.into(),
            "empty (the next row starts the chain)".into(),
        )),
        Ok(Some(hash)) => facts.push((
            FACT_CHAIN_TAIL.into(),
            hash.chars().take(16).collect::<String>(),
        )),
        Err(cause) => {
            facts.push((FACT_CHAIN_TAIL.into(), "UNAVAILABLE".into()));
            facts.push(("cause".into(), cause.clone()));
            notes.push(if require {
                "every command but `doctor` REFUSES to start (require-mode). Repair or move the \
                 named file."
                    .to_string()
            } else {
                format!(
                    "every process runs WITHOUT the forensic sink (no forensic rows are written; \
                     the chain is not forked). Repair or move the named file; set \
                     {REQUIRE_FORENSIC_SINK_ENV}=1 to refuse boot instead."
                )
            });
        }
    }
    // #4302 — a sink that cannot append drops every row. That used to show
    // up only as a trace line from the background writer.
    match &report.not_writable {
        None => facts.push(("writable".into(), "yes".into())),
        Some(cause) => {
            facts.push(("writable".into(), "NO".into()));
            facts.push(("write_cause".into(), cause.clone()));
            notes.push(if require {
                "the forensic log cannot be appended to: every command but `doctor` REFUSES to \
                 start (require-mode). Make the directory and today's file writable."
                    .to_string()
            } else {
                "the forensic log cannot be appended to: every process runs WITHOUT the \
                 forensic sink. Make the directory and today's file writable."
                    .to_string()
            });
        }
    }
    if !report.future_dated.is_empty() {
        facts.push((
            "future_dated_files".into(),
            report
                .future_dated
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", "),
        ));
        notes.push(
            "files dated after today are never the chain tail and are left in place as \
             evidence (#4203): find out who wrote them."
                .to_string(),
        );
    }
    let critical =
        report.tail.is_err() || report.not_writable.is_some() || !report.future_dated.is_empty();
    ReportSection {
        name: SECTION_FORENSIC_LOG.into(),
        severity: if critical {
            Severity::Critical
        } else {
            Severity::Info
        },
        facts,
        note: (!notes.is_empty()).then(|| notes.join(" ")),
    }
}

/// #3651 — the operational log pipeline of THIS process. It answers whether
/// the configured sink can be initialised, which is what decides whether
/// every other command starts; a running daemon's live delivery counters are
/// the `ai_memory_log_*` metrics on its `/metrics` endpoint.
pub(in crate::cli::doctor) fn section_logging_pipeline_3651(
    status: &crate::logging::LogPipelineStatus,
) -> ReportSection {
    use crate::logging::LogPipelineState;
    const NAME: &str = "Logging pipeline (#3651)";
    let sink = status.sink.map_or("none", crate::config::LogSink::as_str);
    match status.state {
        LogPipelineState::NotConfigured => ReportSection {
            name: NAME.into(),
            severity: Severity::Info,
            facts: vec![(
                "state".into(),
                "not configured ([logging].enabled is off)".into(),
            )],
            note: None,
        },
        LogPipelineState::Active => {
            let failures = status.write_failures.unwrap_or(0);
            let dropped = status.queue_dropped.unwrap_or(0);
            let last = status
                .last_delivery_unix_ms
                .and_then(|ms| i64::try_from(ms).ok())
                .and_then(chrono::DateTime::from_timestamp_millis)
                .map_or_else(|| "none yet".to_string(), |at| at.to_rfc3339());
            let lossy = failures > 0 || dropped > 0;
            ReportSection {
                name: NAME.into(),
                severity: if lossy {
                    Severity::Warning
                } else {
                    Severity::Info
                },
                facts: vec![
                    ("state".into(), "active".into()),
                    ("sink".into(), sink.into()),
                    (
                        "records_delivered".into(),
                        status.records_delivered.unwrap_or(0).to_string(),
                    ),
                    ("write_failures".into(), failures.to_string()),
                    ("queue_dropped".into(), dropped.to_string()),
                    ("last_delivery".into(), last),
                    (
                        "scope".into(),
                        "this doctor process; a daemon reports ai_memory_log_* on /metrics".into(),
                    ),
                ],
                note: lossy.then(|| {
                    "the sink lost records in this process; stderr carries the \
                     rate-limited reason"
                        .into()
                }),
            }
        }
        LogPipelineState::Failed => ReportSection {
            name: NAME.into(),
            severity: Severity::Critical,
            facts: vec![
                ("state".into(), "FAILED".into()),
                ("sink".into(), sink.into()),
                ("error".into(), status.failure.clone().unwrap_or_default()),
            ],
            note: Some(
                "every other ai-memory command refuses to start (exit 78) until the sink \
                 is fixed, another sink is selected, or [logging].enabled = false"
                    .into(),
            ),
        },
    }
}

/// #3975 — whether `[audit].enabled` is set in the configuration this
/// process would boot with (`false` under `AI_MEMORY_NO_CONFIG`).
pub(in crate::cli::doctor) fn audit_configured_enabled_3975() -> bool {
    let app_config = if crate::config::skip_config() {
        crate::config::AppConfig::default()
    } else {
        crate::config::AppConfig::load_for_boot().unwrap_or_default()
    };
    app_config.effective_audit().enabled.unwrap_or(false)
}

/// #3975 — the flat audit trail of THIS process. Critical when events were
/// lost (a write or flush failed) or when auditing is configured on but no
/// trail is recording; `doctor` is the one command that boots past a refused
/// trail (#3651), so it is where that state is visible. A running daemon's
/// live counters are the `ai_memory_audit_*` metrics on its `/metrics`.
pub(in crate::cli::doctor) fn section_audit_trail_3975_with(
    status: &crate::audit::AuditTrailStatus,
    configured_enabled: bool,
    fail_closed_text: &'static str,
) -> ReportSection {
    use crate::audit::AuditTrailState;
    const NAME: &str = "Audit trail (#3975)";
    const SCOPE: &str = "this doctor process; a daemon reports ai_memory_audit_* on /metrics";
    match status.state {
        // #4454 (s4400 F2) — the fail-closed knob is set but there is no trail
        // for it to guard: writes go ahead with nothing recorded, while an
        // operator reading "REQUIRE" may believe they are protected.
        AuditTrailState::NotActive if !configured_enabled && status.fail_closed => ReportSection {
            name: NAME.into(),
            severity: Severity::Warning,
            facts: vec![
                (
                    "state".into(),
                    "not configured ([audit].enabled is off)".into(),
                ),
                (
                    "fail_closed".into(),
                    format!(
                        "{} is set but has no effect: there is no trail to guard",
                        crate::audit::REQUIRE_AUDIT_TRAIL_ENV
                    ),
                ),
            ],
            note: Some(format!(
                "{} only refuses writes when the flat audit trail is on; set \
                 [audit].enabled = true, or unset the knob (#4454)",
                crate::audit::REQUIRE_AUDIT_TRAIL_ENV
            )),
        },
        AuditTrailState::NotActive if !configured_enabled => ReportSection {
            name: NAME.into(),
            severity: Severity::Info,
            facts: vec![(
                "state".into(),
                "not configured ([audit].enabled is off)".into(),
            )],
            note: None,
        },
        AuditTrailState::NotActive => ReportSection {
            name: NAME.into(),
            severity: Severity::Critical,
            facts: vec![
                ("state".into(), "NOT RECORDING".into()),
                ("configured".into(), "[audit].enabled = true".into()),
            ],
            note: Some(
                "auditing is configured on but no trail is recording in this process; \
                 every other ai-memory command refuses to start (exit 78) until the \
                 cause printed on stderr is fixed or [audit].enabled = false"
                    .into(),
            ),
        },
        AuditTrailState::Active => {
            let failures = status.write_failures.unwrap_or(0);
            let last = status
                .last_write_unix_ms
                .and_then(|ms| i64::try_from(ms).ok())
                .and_then(chrono::DateTime::from_timestamp_millis)
                .map_or_else(|| "none yet".to_string(), |at| at.to_rfc3339());
            let note = if status.latched {
                Some(format!(
                    "the trail failed and {} is set: this process REFUSES mutating \
                     operations (reads stay live) until the trail records again; the \
                     next write retries it (#4400)",
                    crate::audit::REQUIRE_AUDIT_TRAIL_ENV
                ))
            } else {
                (failures > 0).then(|| {
                    "audit events may have been LOST in this process (a write or \
                     flush failed); run `ai-memory audit verify` for the actual \
                     gaps; stderr carries the rate-limited reason"
                        .into()
                })
            };
            ReportSection {
                name: NAME.into(),
                severity: if failures > 0 || status.latched {
                    Severity::Critical
                } else {
                    Severity::Info
                },
                facts: vec![
                    ("state".into(), "active".into()),
                    (
                        "records_written".into(),
                        status.records_written.unwrap_or(0).to_string(),
                    ),
                    ("write_failures".into(), failures.to_string()),
                    ("last_write".into(), last),
                    ("fail_closed".into(), fail_closed_text.into()),
                    ("scope".into(), SCOPE.into()),
                ],
                note,
            }
        }
    }
}

/// Probe for [`section_forensic_log_4199`].
pub(in crate::cli::doctor) struct ForensicLogProbe<'a>(
    pub(in crate::cli::doctor) &'a crate::governance::audit::ForensicTailReport,
);

impl DiagnosticProbe for ForensicLogProbe<'_> {
    fn run(&self) -> ReportSection {
        section_forensic_log_4199(self.0)
    }
}

/// Probe for [`section_logging_pipeline_3651`].
pub(in crate::cli::doctor) struct LoggingPipelineProbe<'a>(
    pub(in crate::cli::doctor) &'a crate::logging::LogPipelineStatus,
);

impl DiagnosticProbe for LoggingPipelineProbe<'_> {
    fn run(&self) -> ReportSection {
        section_logging_pipeline_3651(self.0)
    }
}

/// Probe for [`section_audit_trail_3975_with`].
pub(in crate::cli::doctor) struct AuditTrailProbe<'a> {
    pub(in crate::cli::doctor) status: &'a crate::audit::AuditTrailStatus,
    pub(in crate::cli::doctor) configured_enabled: bool,
    pub(in crate::cli::doctor) fail_closed_text: &'static str,
}

impl DiagnosticProbe for AuditTrailProbe<'_> {
    fn run(&self) -> ReportSection {
        section_audit_trail_3975_with(self.status, self.configured_enabled, self.fail_closed_text)
    }
}
