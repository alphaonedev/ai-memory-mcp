// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10840` — `ai-memory doctor` `[swarm_guard]`, `[corroboration]`, and
//! confidence-decay / curator housekeeping telemetry (strictly read-only).

use super::probe::{DiagnosticProbe, ReportSection, Severity, severity_max};

/// Canonical section heading for the `#10840` housekeeping and boid-guard probe.
pub(super) const SECTION_SWARM_GUARD_HOUSEKEEPING: &str = "Swarm Guard & Housekeeping";

/// Age threshold (seconds) above which an enabled confidence-decay configuration
/// without a recent decay timestamp raises a stale-decay warning (24 hours).
const STALE_DECAY_WARNING_SECS: i64 = crate::SECS_PER_DAY;

/// Probe for [`section_swarm_guard_housekeeping_10840`].
pub(super) struct SwarmGuardHousekeepingProbe<'a>(pub(super) &'a rusqlite::Connection);

impl DiagnosticProbe for SwarmGuardHousekeepingProbe<'_> {
    fn run(&self) -> ReportSection {
        section_swarm_guard_housekeeping_10840(self.0)
    }
}

fn parse_utc_timestamp(raw: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw.trim()) {
        return Some(dt.with_timezone(&chrono::Utc));
    }
    chrono::NaiveDateTime::parse_from_str(
        raw.trim(),
        crate::models::field_names::SQLITE_DATETIME_FRAC_FMT,
    )
    .or_else(|_| chrono::NaiveDateTime::parse_from_str(raw.trim(), "%Y-%m-%d %H:%M:%S"))
    .ok()
    .map(|ndt| ndt.and_utc())
}

fn read_last_curator_sweep_at(conn: &rusqlite::Connection) -> Option<String> {
    let from_reports: Option<String> = conn
        .query_row("SELECT MAX(created_at) FROM curator_reports", [], |r| {
            r.get(0)
        })
        .ok()
        .flatten();
    let from_events: Option<String> = conn
        .query_row(
            "SELECT MAX(timestamp) FROM signed_events \
             WHERE event_type IN ('curator.cycle', 'curator.sweep', 'memory.gc', 'memory.archived')",
            [],
            |r| r.get(0),
        )
        .ok()
        .flatten();
    match (from_reports, from_events) {
        (Some(a), Some(b)) => {
            if a >= b {
                Some(a)
            } else {
                Some(b)
            }
        }
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Read-only diagnostic probe surfacing live `[swarm_guard]` status and
/// thresholds, `[corroboration]` posture, and confidence-decay / curator sweep
/// timestamps and ages (`#10840`).
pub(super) fn section_swarm_guard_housekeeping_10840(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts: Vec<(String, String)> = Vec::new();
    let mut severity = Severity::Info;
    let mut notes: Vec<String> = Vec::new();

    // 1. Live `[swarm_guard]` config + circuit breaker status.
    let app_config = if crate::config::skip_config() {
        crate::config::AppConfig::default()
    } else {
        crate::config::AppConfig::load()
    };
    let sg_cfg = crate::swarm_guard::SwarmGuardConfig::resolve(
        app_config.swarm_guard.as_ref(),
        crate::security_profile::is_asi_hard(),
    );
    let sg_status = crate::swarm_guard::global_guard().status();
    facts.push(("swarm_guard_enabled".into(), sg_cfg.enabled.to_string()));
    facts.push((
        "swarm_guard_tripped_namespaces".into(),
        sg_status.tripped_count.to_string(),
    ));
    facts.push((
        "swarm_guard_half_open_namespaces".into(),
        sg_status.half_open_count.to_string(),
    ));
    facts.push((
        "swarm_guard_window_secs".into(),
        sg_cfg.window_secs.to_string(),
    ));
    facts.push((
        "swarm_guard_cooldown_secs".into(),
        sg_cfg.cooldown_secs.to_string(),
    ));
    facts.push((
        "swarm_guard_max_writes_per_window".into(),
        sg_cfg.max_writes_per_window.to_string(),
    ));
    facts.push((
        "swarm_guard_max_tokens_per_window".into(),
        sg_cfg.max_tokens_per_window.to_string(),
    ));
    facts.push((
        "swarm_guard_max_contradictions_per_window".into(),
        sg_cfg.max_contradictions_per_window.to_string(),
    ));
    if sg_status.tripped_count > 0 {
        severity = severity_max(severity, Severity::Warning);
        notes.push(format!(
            "swarm_guard circuit breaker is TRIPPED on {} namespace(s)",
            sg_status.tripped_count
        ));
    }

    // 2. Active `[corroboration]` posture (env > TOML > defaults).
    let corrob =
        crate::corroboration::resolve_corroboration_config(app_config.corroboration.as_ref());
    facts.push((
        "corroboration_require_threshold".into(),
        corrob.require_corroboration.to_string(),
    ));
    facts.push((
        "corroboration_gate_enabled".into(),
        corrob.corroboration_gate_enabled().to_string(),
    ));
    facts.push((
        "corroboration_cap_non_operator_writes".into(),
        corrob.cap_non_operator_writes.to_string(),
    ));
    facts.push((
        "corroboration_same_model_family_discount".into(),
        format!("{:.2}", corrob.same_model_family_discount),
    ));
    facts.push((
        "corroboration_non_operator_max_confidence".into(),
        format!("{:.2}", corrob.non_operator_max_confidence),
    ));
    facts.push((
        "corroboration_non_operator_max_priority".into(),
        corrob.non_operator_max_priority.to_string(),
    ));

    // 3. Confidence-decay & curator/cleanup sweep timestamps and ages.
    let now = chrono::Utc::now();
    let decay_enabled = crate::confidence::decay::decay_enabled();
    let total_live_memories: i64 = conn
        .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
        .unwrap_or(0);
    let last_decay_at: Option<String> = conn
        .query_row(
            "SELECT MAX(confidence_decayed_at) FROM memories WHERE confidence_decayed_at IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .ok()
        .flatten();
    let last_decay_age_secs: Option<i64> = last_decay_at
        .as_deref()
        .and_then(parse_utc_timestamp)
        .map(|dt| (now - dt).num_seconds().max(0));

    let unfolded_observations: i64 = if crate::observations::table_exists(conn) {
        conn.query_row(
            "SELECT COUNT(*) FROM recall_observations WHERE folded = 0",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0)
    } else {
        0
    };

    let last_curator_at = read_last_curator_sweep_at(conn);
    let last_curator_age_secs: Option<i64> = last_curator_at
        .as_deref()
        .and_then(parse_utc_timestamp)
        .map(|dt| (now - dt).num_seconds().max(0));

    facts.push(("confidence_decay_enabled".into(), decay_enabled.to_string()));
    facts.push((
        "last_confidence_decay_at".into(),
        last_decay_at.clone().unwrap_or_else(|| "never".into()),
    ));
    facts.push((
        "last_confidence_decay_age_secs".into(),
        last_decay_age_secs.map_or_else(|| "n/a".into(), |s| s.to_string()),
    ));
    facts.push((
        "unfolded_recall_observations".into(),
        unfolded_observations.to_string(),
    ));
    facts.push((
        "last_curator_sweep_at".into(),
        last_curator_at.unwrap_or_else(|| "never".into()),
    ));
    facts.push((
        "last_curator_sweep_age_secs".into(),
        last_curator_age_secs.map_or_else(|| "n/a".into(), |s| s.to_string()),
    ));

    if decay_enabled && total_live_memories > 0 {
        match last_decay_age_secs {
            None => {
                severity = severity_max(severity, Severity::Warning);
                notes.push(
                    "confidence decay is enabled (AI_MEMORY_CONFIDENCE_DECAY=1) with live \
                     memories present, but no decay pass has recorded confidence_decayed_at yet; \
                     verify recall access folding or the background curator loop is running"
                        .to_string(),
                );
            }
            Some(age) if age >= STALE_DECAY_WARNING_SECS => {
                severity = severity_max(severity, Severity::Warning);
                notes.push(format!(
                    "confidence decay is enabled (AI_MEMORY_CONFIDENCE_DECAY=1) but the last \
                     decay stamp is stale ({age}s old; threshold {STALE_DECAY_WARNING_SECS}s)"
                ));
            }
            Some(_) => {}
        }
    }

    // 4. #10817 — Parked-note review trigger & stalled-blocked telemetry (read-only).
    let parked_sql = format!(
        "SELECT {cols} FROM memories \
         WHERE review_due_at IS NOT NULL OR lifecycle_state = 'blocked' \
         LIMIT 1000",
        cols = crate::models::Memory::READ_COLUMNS
    );
    let parked_rows: Vec<crate::models::Memory> = conn
        .prepare(&parked_sql)
        .and_then(|mut stmt| {
            let rows = stmt.query_map([], crate::storage::row_to_memory_scan)?;
            Ok(rows
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .flatten()
                .collect())
        })
        .unwrap_or_default();
    let parked = crate::curator::review_due::summarize_parked_notes(
        &parked_rows,
        now,
        crate::models::review_due::DEFAULT_STALLED_BLOCKED_AFTER_SECS,
    );
    facts.push((
        "parked_review_overdue_count".into(),
        parked.overdue_count.to_string(),
    ));
    facts.push((
        "parked_stalled_blocked_count".into(),
        parked.stalled_blocked_count.to_string(),
    ));
    facts.push((
        "parked_review_invalid_due_at".into(),
        parked.invalid_due_at.to_string(),
    ));
    if parked.overdue_count > 0 {
        severity = severity_max(severity, Severity::Warning);
        notes.push(format!(
            "{} parked note(s) overdue for review (review_due_at <= now)",
            parked.overdue_count
        ));
    }

    let note = if notes.is_empty() {
        None
    } else {
        Some(notes.join("; "))
    };

    ReportSection {
        name: SECTION_SWARM_GUARD_HOUSEKEEPING.into(),
        severity,
        facts,
        note,
    }
}
