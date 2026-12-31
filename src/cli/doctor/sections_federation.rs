// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Federation peer-allowlist, sync-mesh, and webhook delivery diagnostic probes.

use super::probe::{
    DiagnosticProbe, FACT_INVALID_ROWS, FACT_MAX_ADVANCED_AGE_SECS, FACT_MAX_CONTACT_AGE_SECS,
    FACT_MAX_DATA_AGE_SECS, FACT_MAX_SKEW_SECS, FACT_PEER_COUNT, FACT_PROBED_AT, FACT_STALE_PEERS,
    FACT_UNKNOWN_PEERS, NOT_OBSERVED, PEER_FACT_ADVANCED_AGE, PEER_FACT_CATCHUP_INTERVAL,
    PEER_FACT_CLOCK_LEAD, PEER_FACT_CONTACT_AGE, PEER_FACT_DATA_AGE, PEER_FACT_INVALID,
    PEER_FACT_PREFIX, PEER_FACT_PUSHED_AGE, PEER_FACT_REACHABILITY, PEER_NEVER_PULLED,
    PEER_NEVER_PUSHED, REACHABLE, ReportSection, SYNC_STATE_UNREADABLE, Severity, append_note,
    severity_max, unavailable_fact,
};
use crate::db;

const FACT_FAILED_TOTAL: &str = "failed_total";

pub(super) fn section_peer_allowlist_3582(
    report: &crate::federation::peer_posture::Report,
) -> ReportSection {
    use crate::federation::peer_posture::Verdict;
    let severity = match report.verdict {
        Verdict::Refused => Severity::Critical,
        Verdict::Warning => Severity::Warning,
        Verdict::Unobservable => Severity::NotAvailable,
        Verdict::Allowed | Verdict::NoPeersObserved => Severity::Info,
    };
    let severity = if report.refuses_boot() {
        Severity::Critical
    } else if report.observation_errors.is_empty() {
        severity
    } else {
        severity_max(severity, Severity::Warning)
    };
    let mut facts = vec![
        ("security_posture".into(), report.security_posture.clone()),
        (
            "outbound_peers".into(),
            report.outbound_peers.as_str().into(),
        ),
        (
            "inbound_bindings".into(),
            report.inbound_bindings.as_str().into(),
        ),
        (
            "inbound_enrollment".into(),
            report.inbound_enrollment.as_str().into(),
        ),
        ("listener_mtls".into(), report.listener_mtls.as_str().into()),
        (
            "peer_allowlist".into(),
            format!("{:?}", report.peer_allowlist),
        ),
        (
            "key_enrollment_required".into(),
            report.key_enrollment_required.to_string(),
        ),
        (
            "require_push_namespace_scope".into(),
            report.require_push_namespace_scope.to_string(),
        ),
    ];
    facts.extend(
        report
            .observation_errors
            .iter()
            .map(|e| ("observation_error".into(), e.clone())),
    );
    // #9996 (vote V2-9996 C-5/C-6) — one row per configured peer's outbound
    // scope and per filtered series; an unscoped peer fails under every posture.
    // #10026 M1 — filtered per-namespace counts are read directly here for the
    // local operator `doctor` report rather than carried on the unprivileged
    // capabilities `peer_posture::Report`.
    let outbound_scope_filtered = crate::federation::outbound_scope::filtered_series();
    let (scope_facts, alarm) = crate::federation::outbound_scope::doctor_facts(
        &report.outbound_scope,
        &outbound_scope_filtered,
    );
    facts.extend(scope_facts);
    let severity = match alarm {
        crate::federation::outbound_scope::ScopeAlarm::Unscoped => Severity::Critical,
        crate::federation::outbound_scope::ScopeAlarm::AllNamespaces => {
            severity_max(severity, Severity::Warning)
        }
        crate::federation::outbound_scope::ScopeAlarm::Clear => severity,
    };
    // #9996 (review #10026 C-F3) — one row per peer whose push-DLQ enqueues
    // the per-peer cap refused; any refusal warns (the write reaches that peer
    // only through its `/sync/since` catch-up).
    facts.extend(report.push_dlq_cap_refused.iter().map(|r| {
        (
            format!("push_dlq_cap_refused.{}", r.peer_id),
            r.count.to_string(),
        )
    }));
    let severity = if report.push_dlq_cap_refused.is_empty() {
        severity
    } else {
        severity_max(severity, Severity::Warning)
    };
    let scope_note = crate::federation::outbound_scope::doctor_note(alarm);
    let note = match report.verdict {
        Verdict::Refused | Verdict::Warning => Some(
            "#3582: peer authorization needs attention or shared key enrollment is present/unobservable. \
             Configure AI_MEMORY_FED_PEER_ATTESTATION for federation; {} declares no peers. \
             Key enrollment establishes identity, not namespace authorization, and only warns \
             in either posture. Missing scope with explicit peers or invalid federation \
             configuration refuses asi-hard boot; Standard warns."
                .into(),
        ),
        Verdict::Unobservable => Some(
            "Outbound peer lists and listener mTLS argv are unobservable from this process; \
             use remote doctor for the daemon's boot evaluation."
                .into(),
        ),
        Verdict::Allowed | Verdict::NoPeersObserved => None,
    };
    let note = match (note, scope_note) {
        (Some(a), Some(b)) => Some(format!("{a} {b}")),
        (a, b) => a.or(b),
    };
    ReportSection {
        name: "Federation peer authorization".into(),
        severity,
        facts,
        note,
    }
}

pub(super) fn section_sync(conn: &rusqlite::Connection) -> ReportSection {
    section_sync_at(conn, chrono::Utc::now())
}

/// #3655 — what the doctor concluded about one peer's reachability.
pub(super) enum ReachVerdict {
    /// The last answered pull is inside the #3654 window.
    Reachable,
    /// The last answered pull is older than the window (seconds given).
    Stale { window_secs: i64 },
    /// No contact or no cadence was recorded: nothing can be concluded.
    Unknown,
}

/// #3655 — a peer's reachability verdict plus its rendered label
/// (`reachable` or `unknown:<#3654 reason>`).
pub(super) struct PeerReach {
    label: String,
    verdict: ReachVerdict,
}

/// #3655 — apply the ONE reachability definition the live daemon uses
/// (`federation::freshness::reachability`, #3654) to the durable contact
/// stamp: a pull observation older than
/// `REACHABILITY_STALE_AFTER_CATCHUP_INTERVALS` × the recorded cadence no
/// longer says anything about the peer. The offline doctor has the stamp and
/// the cadence, not the in-process failure streak, so its "stale" is the
/// registry's `pull_observation_stale` and its "no contact" is the
/// registry's `no_pull_observation` — same reason strings, same window.
pub(super) fn peer_reachability(peer: &db::SyncPeerWatermark) -> PeerReach {
    use crate::federation::freshness::{
        REACHABILITY_STALE_AFTER_CATCHUP_INTERVALS, UNKNOWN_NO_CATCHUP_LOOP,
        UNKNOWN_NO_PULL_OBSERVATION, UNKNOWN_PULL_OBSERVATION_STALE,
    };
    let Some(contact_age) = peer.contact_age_secs else {
        return PeerReach {
            label: format!("unknown:{UNKNOWN_NO_PULL_OBSERVATION}"),
            verdict: ReachVerdict::Unknown,
        };
    };
    let Some(cadence) = peer.catchup_interval_secs else {
        return PeerReach {
            label: format!("unknown:{UNKNOWN_NO_CATCHUP_LOOP}"),
            verdict: ReachVerdict::Unknown,
        };
    };
    let window_secs = i64::try_from(
        cadence.saturating_mul(u64::from(REACHABILITY_STALE_AFTER_CATCHUP_INTERVALS)),
    )
    .unwrap_or(i64::MAX);
    if contact_age > window_secs {
        PeerReach {
            label: format!("unknown:{UNKNOWN_PULL_OBSERVATION_STALE}"),
            verdict: ReachVerdict::Stale { window_secs },
        }
    } else {
        PeerReach {
            label: REACHABLE.to_string(),
            verdict: ReachVerdict::Reachable,
        }
    }
}

/// v1.0.0 #3655 — the Sync section, aged against an explicit probe time.
///
/// Four states, kept distinct because each is a different operator action:
/// - **unreadable** (`sync_state` cannot be queried) → **Critical**. The
///   pre-#3655 section turned this into `peer_count = 0` and called the node
///   a singleton.
/// - **empty** (no rows) → **N/A**, the single-node case.
/// - **invalid** rows (NULL / non-RFC 3339 cursors) → **Warning**, counted
///   and named; never silently skipped.
/// - **valid** rows → each cursor is aged against `now`. Reachability uses
///   the ONE definition the live daemon uses (#3654): a peer whose last
///   ANSWERED pull (`sync_peer_contact`, stamped even on an empty window) is
///   older than `REACHABILITY_STALE_AFTER_CATCHUP_INTERVALS` × its recorded
///   catch-up cadence is `unknown:pull_observation_stale` → **Critical** (the
///   "equal but old" case the old `|seen - pulled|` skew could never see); a
///   row with no recorded contact or cadence is `unknown:<reason>` →
///   **Warning** (absent is not zero, and not stale either); a peer whose
///   data is stamped further into this node's future than the daemon's own
///   pull-cursor bound is **Critical** (clocks disagree; its cursors will be
///   refused). A quiet peer — old data watermark, recent contact — is
///   **Info**: that is what an empty window looks like.
pub(super) fn section_sync_at(
    conn: &rusqlite::Connection,
    now: chrono::DateTime<chrono::Utc>,
) -> ReportSection {
    use crate::daemon_runtime::PULL_CURSOR_FUTURE_SKEW_SECS;

    let mut facts: Vec<(String, String)> = vec![(FACT_PROBED_AT.into(), now.to_rfc3339())];
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    let watermarks = match db::doctor_sync_peer_watermarks(conn, now) {
        Ok(w) => w,
        Err(e) => {
            facts.push(("sync_state".into(), SYNC_STATE_UNREADABLE.into()));
            facts.push(("sync_query_error".into(), e.to_string()));
            return ReportSection {
                name: "Sync".into(),
                severity: Severity::Critical,
                facts,
                note: Some(
                    "the sync_state table could not be read — peer health is UNKNOWN; this is \
                     not a single-node deployment until the table can be read"
                        .into(),
                ),
            };
        }
    };

    facts.push((FACT_PEER_COUNT.into(), watermarks.row_count().to_string()));
    if watermarks.row_count() == 0 {
        facts.push((
            FACT_MAX_SKEW_SECS.into(),
            format!("{NOT_OBSERVED} (no peers registered)"),
        ));
        return ReportSection {
            name: "Sync".into(),
            severity: Severity::NotAvailable,
            facts,
            note: Some("no sync_state rows — single-node deployment or T3+ not yet enabled".into()),
        };
    }

    facts.push((
        FACT_INVALID_ROWS.into(),
        watermarks.invalid.len().to_string(),
    ));
    for (label, reason) in &watermarks.invalid {
        facts.push((
            format!("{PEER_FACT_PREFIX}{label}::{PEER_FACT_INVALID}"),
            reason.clone(),
        ));
    }
    if !watermarks.invalid.is_empty() {
        severity = Severity::Warning;
        append_note(
            &mut note,
            &format!(
                "{} sync_state row(s) have cursors that cannot be read — they are not \
                 counted as healthy peers",
                watermarks.invalid.len()
            ),
        );
    }

    let mut stale_peers = 0usize;
    let mut unknown_peers = 0usize;
    let mut max_contact: Option<i64> = None;
    let mut max_advanced: Option<i64> = None;
    let mut max_data: Option<i64> = None;
    let mut max_lead_abs: Option<i64> = None;
    for peer in &watermarks.peers {
        let key = |suffix: &str| {
            format!(
                "{PEER_FACT_PREFIX}{}/{}::{suffix}",
                peer.agent_id, peer.peer_id
            )
        };
        let reach = peer_reachability(peer);
        facts.push((key(PEER_FACT_REACHABILITY), reach.label.clone()));
        facts.push((
            key(PEER_FACT_CONTACT_AGE),
            peer.contact_age_secs
                .map_or_else(|| NOT_OBSERVED.to_string(), |a| a.to_string()),
        ));
        facts.push((
            key(PEER_FACT_CATCHUP_INTERVAL),
            peer.catchup_interval_secs
                .map_or_else(|| NOT_OBSERVED.to_string(), |a| a.to_string()),
        ));
        facts.push((
            key(PEER_FACT_ADVANCED_AGE),
            peer.advanced_age_secs
                .map_or_else(|| PEER_NEVER_PULLED.to_string(), |a| a.to_string()),
        ));
        facts.push((
            key(PEER_FACT_DATA_AGE),
            peer.data_age_secs
                .map_or_else(|| PEER_NEVER_PULLED.to_string(), |a| a.to_string()),
        ));
        match reach.verdict {
            ReachVerdict::Reachable => {}
            ReachVerdict::Stale { window_secs } => {
                stale_peers = stale_peers.saturating_add(1);
                severity = Severity::Critical;
                append_note(
                    &mut note,
                    &format!(
                        "peer {} last answered a pull {}s ago, beyond the {window_secs}s \
                         reachability window (3 × its {}s catch-up cadence, the same rule the \
                         live daemon applies) — reachability unknown; the mesh is not \
                         converging through this node",
                        peer.peer_id,
                        peer.contact_age_secs.unwrap_or_default(),
                        peer.catchup_interval_secs.unwrap_or_default(),
                    ),
                );
            }
            ReachVerdict::Unknown => {
                unknown_peers = unknown_peers.saturating_add(1);
                if severity != Severity::Critical {
                    severity = Severity::Warning;
                }
                append_note(
                    &mut note,
                    &format!(
                        "peer {} has no recorded contact ({}) — it is neither healthy nor \
                         stale: the sync daemon has not answered a pull for it since this \
                         database gained contact tracking, or is not running",
                        peer.peer_id, reach.label
                    ),
                );
            }
        }
        if let Some(c) = peer.contact_age_secs {
            max_contact = Some(max_contact.map_or(c, |m| m.max(c)));
        }
        facts.push((
            key(PEER_FACT_PUSHED_AGE),
            peer.pushed_age_secs
                .map_or_else(|| PEER_NEVER_PUSHED.to_string(), |a| a.to_string()),
        ));
        facts.push((
            key(PEER_FACT_CLOCK_LEAD),
            peer.clock_lead_secs
                .map_or_else(|| PEER_NEVER_PULLED.to_string(), |a| a.to_string()),
        ));
        if let Some(adv) = peer.advanced_age_secs {
            max_advanced = Some(max_advanced.map_or(adv, |m| m.max(adv)));
        }
        if let Some(dat) = peer.data_age_secs {
            max_data = Some(max_data.map_or(dat, |m| m.max(dat)));
        }
        if let Some(lead) = peer.clock_lead_secs {
            let lead_abs = lead.saturating_abs();
            max_lead_abs = Some(max_lead_abs.map_or(lead_abs, |m| m.max(lead_abs)));
            if lead > PULL_CURSOR_FUTURE_SKEW_SECS {
                severity = Severity::Critical;
                append_note(
                    &mut note,
                    &format!(
                        "peer {} stamps data {lead}s ahead of this clock \
                         (>{PULL_CURSOR_FUTURE_SKEW_SECS}s pull-cursor bound) — clocks disagree \
                         and its cursors will be refused",
                        peer.peer_id
                    ),
                );
            }
        }
    }
    facts.push((FACT_STALE_PEERS.into(), stale_peers.to_string()));
    facts.push((FACT_UNKNOWN_PEERS.into(), unknown_peers.to_string()));
    // Summary ages are MEASURED maxima over valid rows; with no valid row
    // (or no recorded contact) there is nothing to summarise and the facts
    // say so.
    let render_max = |m: Option<i64>| m.map_or_else(|| NOT_OBSERVED.to_string(), |v| v.to_string());
    facts.push((FACT_MAX_CONTACT_AGE_SECS.into(), render_max(max_contact)));
    facts.push((FACT_MAX_ADVANCED_AGE_SECS.into(), render_max(max_advanced)));
    facts.push((FACT_MAX_DATA_AGE_SECS.into(), render_max(max_data)));
    // Kept for existing consumers: the largest |seen - pulled| over valid
    // rows. It no longer drives severity — see `clock_lead_secs`.
    facts.push((FACT_MAX_SKEW_SECS.into(), render_max(max_lead_abs)));

    ReportSection {
        name: "Sync".into(),
        severity,
        facts,
        note,
    }
}

pub(super) fn section_webhook(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;
    let mut push_note = |msg: String| {
        note = Some(match note.take() {
            Some(prev) => format!("{prev}; {msg}"),
            None => msg,
        });
    };

    match db::count_subscriptions(conn) {
        Ok(sub_count) => {
            facts.push(("subscription_count".into(), sub_count.to_string()));
        }
        Err(e) => {
            severity = Severity::Critical;
            facts.push(("subscription_count".into(), unavailable_fact(&e)));
            push_note(format!(
                "#4781: webhook subscription count query failed ({e})"
            ));
        }
    }

    match db::doctor_webhook_delivery_totals(conn) {
        Ok((dispatched, failed)) => {
            facts.push(("dispatched_total".into(), dispatched.to_string()));
            facts.push((FACT_FAILED_TOTAL.into(), failed.to_string()));

            if dispatched > 0 {
                let success_rate =
                    ((dispatched.saturating_sub(failed)) as f64 / dispatched as f64) * 100.0;
                facts.push(("success_rate_pct".into(), format!("{success_rate:.2}")));
                if success_rate < 95.0 {
                    severity = severity_max(severity, Severity::Warning);
                    push_note(format!(
                        "lifetime delivery success {success_rate:.2}% < 95% threshold"
                    ));
                }
            } else {
                facts.push(("success_rate_pct".into(), "no_deliveries_yet".into()));
            }
        }
        Err(e) => {
            severity = Severity::Critical;
            facts.push(("dispatched_total".into(), unavailable_fact(&e)));
            facts.push((FACT_FAILED_TOTAL.into(), unavailable_fact(&e)));
            push_note(format!(
                "#4781: webhook delivery totals query failed ({e}) — delivery health is unknown"
            ));
        }
    }

    let cutoff = (chrono::Utc::now() - chrono::Duration::seconds(db::WEBHOOK_AUDIT_SETTLE_SECS))
        .to_rfc3339();
    match db::doctor_webhook_audit_pending(conn, &cutoff) {
        Ok((pending, stale)) => {
            facts.push(("audit_rows_pending".into(), pending.to_string()));
            facts.push(("audit_rows_pending_stale".into(), stale.to_string()));
            if stale > 0 {
                severity = severity_max(severity, Severity::Warning);
                push_note(format!(
                    "{stale} delivery audit row(s) still `pending` after {} s: their \
                     ack/failed status update never landed, so dispatched/failed totals \
                     understate reality (#3659)",
                    db::WEBHOOK_AUDIT_SETTLE_SECS
                ));
            }
        }
        Err(e) => {
            severity = Severity::Critical;
            facts.push(("audit_rows_pending".into(), unavailable_fact(&e)));
            push_note(format!("#4781: webhook audit pending query failed ({e})"));
        }
    }

    ReportSection {
        name: "Webhook".into(),
        severity,
        facts,
        note,
    }
}

/// Probe for [`section_peer_allowlist_3582`].
pub(super) struct PeerAllowlistProbe<'a>(pub(super) &'a crate::federation::peer_posture::Report);

impl DiagnosticProbe for PeerAllowlistProbe<'_> {
    fn run(&self) -> ReportSection {
        section_peer_allowlist_3582(self.0)
    }
}

/// Probe for [`section_sync`].
pub(super) struct SyncProbe<'a>(pub(super) &'a rusqlite::Connection);

impl DiagnosticProbe for SyncProbe<'_> {
    fn run(&self) -> ReportSection {
        section_sync(self.0)
    }
}

/// Probe for [`section_webhook`].
pub(super) struct WebhookProbe<'a>(pub(super) &'a rusqlite::Connection);

impl DiagnosticProbe for WebhookProbe<'_> {
    fn run(&self) -> ReportSection {
        section_webhook(self.0)
    }
}

#[cfg(test)]
mod webhook_fault_tests_4781 {
    use super::*;

    #[test]
    fn webhook_section_reports_critical_on_storage_fault_4781() {
        let conn =
            crate::storage::open_unmigrated(std::path::Path::new(":memory:")).expect("bare sqlite");
        let section = section_webhook(&conn);
        assert_eq!(
            section.severity,
            Severity::Critical,
            "#4781: storage read faults must escalate Webhook section to Critical; got: {section:?}"
        );
        assert!(
            section.note.as_deref().is_some_and(|n| n.contains("#4781")),
            "expected actionable #4781 note; got: {:?}",
            section.note
        );
    }
}
