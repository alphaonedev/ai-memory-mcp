// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Sync and webhook diagnostic section unit tests for `ai-memory doctor`.

#![allow(clippy::empty_line_after_doc_comments)]
use super::*;

/// #9996 (review #10026 C-F3): a push-DLQ cap refusal is a doctor row
/// per peer and raises the section to Warning; no refusal adds no row.
#[test]
fn push_dlq_cap_refusals_are_rows_and_warn_9996() {
    use crate::federation::peer_posture::{Allowlist, Observation, evaluate};
    let mut report = evaluate(
        crate::security_profile::SecurityPosture::Standard,
        Observation::Absent,
        Observation::Absent,
        Observation::Absent,
        Observation::Absent,
        Allowlist::Configured,
    );
    let clear = section_peer_allowlist_3582(&report);
    assert_eq!(clear.severity, Severity::Info);
    assert!(
        !clear
            .facts
            .iter()
            .any(|(k, _)| k.starts_with("push_dlq_cap_refused."))
    );
    report.push_dlq_cap_refused = vec![crate::federation::push_dlq_cap::CapRefusals {
        peer_id: "peer-cap-9996".into(),
        count: 3,
    }];
    let refused = section_peer_allowlist_3582(&report);
    assert_eq!(refused.severity, Severity::Warning);
    assert!(
        refused
            .facts
            .iter()
            .any(|(k, v)| k == "push_dlq_cap_refused.peer-cap-9996" && v == "3"),
        "{:?}",
        refused.facts
    );
}

// -------------------------------------------------------------------
// Severity / Report helpers (pure, no DB)
// -------------------------------------------------------------------

#[test]
fn local_run_sync_section_n_a_when_no_peers() {
    let env = TestEnv::fresh();
    let report = run_local_collect(&env.db_path);
    let sync = find(&report, "Sync");
    // Empty sync_state => NotAvailable + note.
    assert_eq!(sync.severity, Severity::NotAvailable);
    assert_eq!(fact(sync, "peer_count"), "0");
    assert!(sync.note.is_some());
}

#[test]
fn local_run_webhook_section_empty_no_deliveries() {
    let env = TestEnv::fresh();
    let report = run_local_collect(&env.db_path);
    let wh = find(&report, "Webhook");
    assert_eq!(wh.severity, Severity::Info);
    assert_eq!(fact(wh, "subscription_count"), "0");
    assert_eq!(fact(wh, "dispatched_total"), "0");
    assert_eq!(fact(wh, "failed_total"), "0");
    assert_eq!(fact(wh, "success_rate_pct"), "no_deliveries_yet");
    // #3659 — an empty audit table is measured as zero pending, not
    // "unavailable".
    assert_eq!(fact(wh, "audit_rows_pending"), "0");
    assert_eq!(fact(wh, "audit_rows_pending_stale"), "0");
}

#[test]
fn local_run_webhook_section_warns_on_stale_pending_audit_rows_3659() {
    let env = TestEnv::fresh();
    {
        // `db::open` runs the migrations so `subscription_events` exists.
        let conn = crate::db::open(&env.db_path).expect("open + migrate");
        // A fresh pending row (inside the settle window) and a stale one.
        let now = chrono::Utc::now().to_rfc3339();
        let old = (chrono::Utc::now() - chrono::Duration::seconds(3_600)).to_rfc3339();
        for (cid, at) in [("cid-fresh", now.as_str()), ("cid-stale", old.as_str())] {
            conn.execute(
                "INSERT INTO subscription_events \
                 (subscription_id, correlation_id, event_type, payload, delivered_at, \
                  delivery_status) VALUES ('sub-3659', ?1, 'memory_store', '{}', ?2, 'pending')",
                rusqlite::params![cid, at],
            )
            .expect("seed");
        }
    }
    let report = run_local_collect(&env.db_path);
    let wh = find(&report, "Webhook");
    assert_eq!(fact(wh, "audit_rows_pending"), "2");
    assert_eq!(fact(wh, "audit_rows_pending_stale"), "1");
    assert_eq!(wh.severity, Severity::Warning);
    assert!(
        wh.note.as_deref().is_some_and(|n| n.contains("#3659")),
        "note must name the lost status update: {:?}",
        wh.note
    );
}

// -------------------------------------------------------------------
// Severity rule cases — DB-backed
// -------------------------------------------------------------------

#[test]
fn sync_section_critical_when_skew_exceeds_600s() {
    let env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        // last_seen_at = now, last_pulled_at = 1 hour ago → 3600s skew.
        let now = chrono::Utc::now();
        let now_s = now.to_rfc3339();
        let earlier = (now - chrono::Duration::seconds(crate::SECS_PER_HOUR)).to_rfc3339();
        conn.execute(
            "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
             VALUES ('me', 'peer-1', ?1, ?2)",
            params![now_s, earlier],
        )
        .unwrap();
    }
    let report = run_local_collect(&env.db_path);
    let sync = find(&report, "Sync");
    assert_eq!(sync.severity, Severity::Critical);
    assert!(sync.note.as_ref().unwrap().contains("600s"));
    assert_eq!(fact(sync, "peer_count"), "1");
    assert_eq!(report.overall, Severity::Critical);
}

/// #3655 review rework RE-PIN: fresh data cursors with NO recorded contact
/// are no longer `Info`. `last_pulled_at` is a data-watermark stamp, not a
/// contact time, so this row's reachability is UNKNOWN
/// (`unknown:no_pull_observation`) — a Warning, per the #3646/#3654
/// standard that a missing observation is never a healthy claim. The
/// numeric-skew rendering this test originally pinned still holds.
#[test]
fn sync_section_info_when_skew_under_threshold() {
    let env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        let now = chrono::Utc::now();
        let now_s = now.to_rfc3339();
        let close = (now - chrono::Duration::seconds(60)).to_rfc3339();
        conn.execute(
            "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
             VALUES ('me', 'peer-1', ?1, ?2)",
            params![now_s, close],
        )
        .unwrap();
    }
    let report = run_local_collect(&env.db_path);
    let sync = find(&report, "Sync");
    assert_eq!(sync.severity, Severity::Warning, "{sync:?}");
    assert_eq!(
        fact(sync, "peer::me/peer-1::reachability"),
        format!(
            "unknown:{}",
            crate::federation::freshness::UNKNOWN_NO_PULL_OBSERVATION
        )
    );
    // peer_count=1, skew column rendered as a numeric string.
    assert_eq!(fact(sync, "peer_count"), "1");
    let skew = fact(sync, "max_skew_secs");
    assert!(
        skew.parse::<i64>().is_ok(),
        "expected numeric skew, got {skew}"
    );
}

#[test]
fn webhook_section_warning_when_success_rate_below_95() {
    let env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        // 100 dispatches, 10 failures = 90% success → < 95% threshold.
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO subscriptions \
             (id, url, events, created_at, dispatch_count, failure_count) \
             VALUES ('s1', 'http://example/x', '*', ?1, 100, 10)",
            params![now],
        )
        .unwrap();
    }
    let report = run_local_collect(&env.db_path);
    let wh = find(&report, "Webhook");
    assert_eq!(wh.severity, Severity::Warning);
    assert!(wh.note.as_ref().unwrap().contains("95%"));
    assert_eq!(fact(wh, "subscription_count"), "1");
    assert_eq!(fact(wh, "dispatched_total"), "100");
    assert_eq!(fact(wh, "failed_total"), "10");
    assert_eq!(fact(wh, "success_rate_pct"), "90.00");
}

#[test]
fn webhook_section_info_when_success_rate_at_or_above_95() {
    let env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        // 100 dispatches, 3 failures = 97% success.
        conn.execute(
            "INSERT INTO subscriptions \
             (id, url, events, created_at, dispatch_count, failure_count) \
             VALUES ('s1', 'http://example/x', '*', ?1, 100, 3)",
            params![now],
        )
        .unwrap();
    }
    let report = run_local_collect(&env.db_path);
    let wh = find(&report, "Webhook");
    assert_eq!(wh.severity, Severity::Info);
    assert!(wh.note.is_none());
    assert_eq!(fact(wh, "success_rate_pct"), "97.00");
}

/// Helper: run `run_remote` from a multi-thread tokio test by spawning
/// the blocking reqwest call onto the spawn_blocking pool.

/// #3655 — a row whose cursor cannot be read is an INVALID row: counted,
/// named with the offending column, and a Warning. It was previously
/// skipped by the probe and the section stayed Info ("not_observed").
#[test]
fn sync_section_warns_on_malformed_cursor_3655() {
    let env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        conn.execute(
            "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
             VALUES ('me', 'peer-1', '2026-01-01T00:00:00Z', 'not-a-timestamp')",
            [],
        )
        .unwrap();
    }
    let report = run_local_collect(&env.db_path);
    let sync = find(&report, "Sync");
    assert_eq!(sync.severity, Severity::Warning, "{sync:?}");
    assert_eq!(fact(sync, FACT_PEER_COUNT), "1");
    assert_eq!(fact(sync, FACT_INVALID_ROWS), "1");
    assert!(fact(sync, "peer::me/peer-1::invalid").contains("last_pulled_at"));
    assert_eq!(fact(sync, FACT_STALE_PEERS), "0");
    assert_eq!(fact(sync, FACT_MAX_SKEW_SECS), "not_observed");
    assert!(
        sync.note
            .as_deref()
            .unwrap_or_default()
            .contains("cannot be read")
    );
}

/// #3655 — an unreadable `sync_state` is a FAILED probe: Critical, and
/// never reported as a single-node deployment. Pre-fix the COUNT error
/// became `peer_count = 0` → N/A with the single-node note.
#[test]
fn sync_section_critical_when_sync_state_unreadable_3655() {
    let env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        conn.execute_batch("DROP TABLE sync_state;").unwrap();
    }
    let report = run_local_collect(&env.db_path);
    let sync = find(&report, "Sync");
    assert_eq!(sync.severity, Severity::Critical, "{sync:?}");
    assert_eq!(fact(sync, "sync_state"), SYNC_STATE_UNREADABLE);
    assert!(fact(sync, "sync_query_error").contains("sync_state"));
    assert!(
        sync.facts.iter().all(|(k, _)| k != FACT_PEER_COUNT),
        "{sync:?}"
    );
    assert!(
        !sync
            .note
            .as_deref()
            .unwrap_or_default()
            .contains("single-node deployment or")
    );
    assert_eq!(report.overall, Severity::Critical);
}

/// #3655 — the audit's headline case: both cursors EQUAL but hours old.
/// The old `|seen - pulled|` skew was 0 → Info; aged against the probe
/// time the peer has not been observed for two hours → Critical.
#[test]
fn sync_section_critical_when_peer_cursors_equal_but_old_3655() {
    let env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        let old =
            (chrono::Utc::now() - chrono::Duration::seconds(2 * crate::SECS_PER_HOUR)).to_rfc3339();
        conn.execute(
            "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
             VALUES ('me', 'peer-1', ?1, ?1)",
            params![old],
        )
        .unwrap();
        // Review rework: the finding is about CONTACT, not the data
        // watermark — the last answered pull is also two hours old, far
        // beyond 3 × a 60 s cadence.
        conn.execute(
            "INSERT INTO sync_peer_contact (agent_id, peer_id, last_contact_at, \
             catchup_interval_secs) VALUES ('me', 'peer-1', ?1, 60)",
            params![old],
        )
        .unwrap();
    }
    let report = run_local_collect(&env.db_path);
    let sync = find(&report, "Sync");
    assert_eq!(sync.severity, Severity::Critical, "{sync:?}");
    assert_eq!(fact(sync, FACT_STALE_PEERS), "1");
    assert_eq!(fact(sync, FACT_UNKNOWN_PEERS), "0");
    assert_eq!(fact(sync, "peer::me/peer-1::clock_lead_secs"), "0");
    assert_eq!(
        fact(sync, "peer::me/peer-1::reachability"),
        format!(
            "unknown:{}",
            crate::federation::freshness::UNKNOWN_PULL_OBSERVATION_STALE
        )
    );
    assert!(
        fact(sync, "peer::me/peer-1::contact_age_secs")
            .parse::<i64>()
            .unwrap()
            >= 2 * crate::SECS_PER_HOUR
    );
    assert!(
        sync.note
            .as_deref()
            .unwrap_or_default()
            .contains("last answered a pull")
    );
}

/// #3655 (review rework) — the EMPTY-WINDOW case: both data cursors are
/// hours old because nothing new has replicated, but the peer answered a
/// pull seconds ago. That peer is reachable and healthy; the data
/// watermark is not a liveness signal. Pre-rework this rendered Critical
/// ("last observed 7200s ago") from `last_pulled_at` alone.
#[test]
fn sync_section_fresh_contact_with_old_cursors_is_reachable_3655() {
    let env = TestEnv::fresh();
    let now = chrono::Utc::now();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        let old = (now - chrono::Duration::seconds(2 * crate::SECS_PER_HOUR)).to_rfc3339();
        conn.execute(
            "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
             VALUES ('me', 'quiet', ?1, ?1)",
            params![old],
        )
        .unwrap();
        let contact = (now - chrono::Duration::seconds(5)).to_rfc3339();
        conn.execute(
            "INSERT INTO sync_peer_contact (agent_id, peer_id, last_contact_at, \
             catchup_interval_secs) VALUES ('me', 'quiet', ?1, 60)",
            params![contact],
        )
        .unwrap();
        let section = section_sync_at(&conn, now);
        assert_eq!(section.severity, Severity::Info, "{section:?}");
        assert_eq!(fact(&section, "peer::me/quiet::reachability"), REACHABLE);
        assert_eq!(fact(&section, "peer::me/quiet::contact_age_secs"), "5");
        assert_eq!(
            fact(&section, "peer::me/quiet::catchup_interval_secs"),
            "60"
        );
        assert_eq!(
            fact(&section, "peer::me/quiet::advanced_age_secs"),
            (2 * crate::SECS_PER_HOUR).to_string()
        );
        assert_eq!(fact(&section, FACT_STALE_PEERS), "0");
        assert_eq!(fact(&section, FACT_UNKNOWN_PEERS), "0");
        assert_eq!(fact(&section, FACT_MAX_CONTACT_AGE_SECS), "5");
        assert!(section.note.is_none(), "{section:?}");
    }
}

/// #3655 v3 review — a peer that has only ever answered EMPTY windows has
/// a contact row and NO `sync_state` row. It must be VISIBLE (enumerated
/// from the union), reachable, with its data cursors reported as
/// never-pulled — never as an age of 0 and never as invalid. A URL-shaped
/// peer id with embedded credentials is redacted in every fact.
#[test]
fn sync_section_contact_only_peer_is_visible_and_redacted_3655() {
    let env = TestEnv::fresh();
    let now = chrono::Utc::now();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        let contact = (now - chrono::Duration::seconds(4)).to_rfc3339();
        conn.execute(
            "INSERT INTO sync_peer_contact (agent_id, peer_id, last_contact_at, \
             catchup_interval_secs) VALUES ('me', 'https://alice:hunter2@peer.example/api', ?1, 30)",
            params![contact],
        )
        .unwrap();
        let section = section_sync_at(&conn, now);
        assert_eq!(section.severity, Severity::Info, "{section:?}");
        assert_eq!(fact(&section, FACT_PEER_COUNT), "1");
        assert_eq!(fact(&section, FACT_INVALID_ROWS), "0");
        // #3711 — the fact key is built by the ALLOWLIST renderer, not the
        // userinfo redactor. Pin BOTH halves on the same sink: the secret
        // is absent AND the host+path that identify the peer are present,
        // so this cannot pass by the key collapsing to an empty string.
        let redacted = crate::url_display::url_origin_and_path(
            "https://alice:hunter2@peer.example/api?token=s3cr3t",
        );
        assert!(
            !redacted.contains("hunter2"),
            "the output must not contain the forbidden text"
        );
        assert!(!redacted.contains("s3cr3t"), "query token must not survive");
        assert!(
            redacted.contains("peer.example"),
            "the peer must stay identifiable: {redacted}"
        );
        let key = |suffix: &str| format!("peer::me/{redacted}::{suffix}");
        assert_eq!(fact(&section, &key("reachability")), REACHABLE);
        assert_eq!(fact(&section, &key("contact_age_secs")), "4");
        assert_eq!(fact(&section, &key("advanced_age_secs")), PEER_NEVER_PULLED);
        assert_eq!(fact(&section, &key("data_age_secs")), PEER_NEVER_PULLED);
        assert_eq!(fact(&section, &key("clock_lead_secs")), PEER_NEVER_PULLED);
        assert_eq!(fact(&section, FACT_MAX_ADVANCED_AGE_SECS), NOT_OBSERVED);
        assert_eq!(fact(&section, FACT_MAX_CONTACT_AGE_SECS), "4");
        assert!(
            !format!("{section:?}").contains("hunter2"),
            "the credential must not appear anywhere in the section"
        );
    }
}

/// #3655 (review rework) — a row with NO recorded contact is UNKNOWN:
/// Warning, named with the #3654 reason, and counted apart from stale.
/// Absent is not zero, and it is not "stale" either.
#[test]
fn sync_section_no_recorded_contact_is_unknown_not_stale_3655() {
    let env = TestEnv::fresh();
    let now = chrono::Utc::now();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        conn.execute(
            "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
             VALUES ('me', 'peer-1', ?1, ?1)",
            params![now.to_rfc3339()],
        )
        .unwrap();
        let section = section_sync_at(&conn, now);
        assert_eq!(section.severity, Severity::Warning, "{section:?}");
        assert_eq!(
            fact(&section, "peer::me/peer-1::reachability"),
            format!(
                "unknown:{}",
                crate::federation::freshness::UNKNOWN_NO_PULL_OBSERVATION
            )
        );
        assert_eq!(
            fact(&section, "peer::me/peer-1::contact_age_secs"),
            NOT_OBSERVED
        );
        assert_eq!(fact(&section, FACT_STALE_PEERS), "0");
        assert_eq!(fact(&section, FACT_UNKNOWN_PEERS), "1");
        assert_eq!(fact(&section, FACT_MAX_CONTACT_AGE_SECS), NOT_OBSERVED);
        // A contact WITHOUT a cadence is also unknown (the window cannot be
        // computed), with the registry's other reason.
        conn.execute(
            "INSERT INTO sync_peer_contact (agent_id, peer_id, last_contact_at) \
             VALUES ('me', 'peer-1', ?1)",
            params![now.to_rfc3339()],
        )
        .unwrap();
        let section = section_sync_at(&conn, now);
        assert_eq!(section.severity, Severity::Warning, "{section:?}");
        assert_eq!(
            fact(&section, "peer::me/peer-1::reachability"),
            format!(
                "unknown:{}",
                crate::federation::freshness::UNKNOWN_NO_CATCHUP_LOOP
            )
        );
        assert_eq!(fact(&section, "peer::me/peer-1::contact_age_secs"), "0");
    }
}

/// #3655 — per-peer ages against a pinned probe time, the probe time
/// itself, a never-pushed peer, and a quiet peer (old data, recent
/// observation) that is NOT a finding. The old probe called the quiet
/// peer Critical (|seen - pulled| = 2 h) — a false alarm.
#[test]
fn sync_section_reports_per_peer_ages_against_probe_time_3655() {
    let env = TestEnv::fresh();
    let now = chrono::Utc::now();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        let t = |secs_ago: i64| (now - chrono::Duration::seconds(secs_ago)).to_rfc3339();
        conn.execute_batch(&format!(
            "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at, last_pushed_at) VALUES \
             ('me', 'quiet', '{}', '{}', NULL), \
             ('me', 'fresh', '{}', '{}', '{}'); \
             INSERT INTO sync_peer_contact (agent_id, peer_id, last_contact_at, catchup_interval_secs) VALUES \
             ('me', 'quiet', '{}', 2), \
             ('me', 'fresh', '{}', 2);",
            t(2 * crate::SECS_PER_HOUR),
            t(30),
            t(10),
            t(10),
            t(5),
            t(3),
            t(1),
        ))
        .unwrap();
        let section = section_sync_at(&conn, now);
        assert_eq!(section.severity, Severity::Info, "{section:?}");
        assert_eq!(fact(&section, FACT_PROBED_AT), now.to_rfc3339());
        assert_eq!(fact(&section, FACT_PEER_COUNT), "2");
        assert_eq!(fact(&section, FACT_INVALID_ROWS), "0");
        assert_eq!(fact(&section, FACT_STALE_PEERS), "0");
        assert_eq!(fact(&section, FACT_UNKNOWN_PEERS), "0");
        assert_eq!(fact(&section, "peer::me/quiet::reachability"), REACHABLE);
        assert_eq!(fact(&section, "peer::me/quiet::contact_age_secs"), "3");
        assert_eq!(fact(&section, "peer::me/fresh::contact_age_secs"), "1");
        assert_eq!(fact(&section, FACT_MAX_CONTACT_AGE_SECS), "3");
        assert_eq!(fact(&section, "peer::me/quiet::advanced_age_secs"), "30");
        assert_eq!(
            fact(&section, "peer::me/quiet::data_age_secs"),
            (2 * crate::SECS_PER_HOUR).to_string()
        );
        assert_eq!(
            fact(&section, "peer::me/quiet::pushed_age_secs"),
            PEER_NEVER_PUSHED
        );
        // Quiet peer: data older than the observation → NEGATIVE lead, no finding.
        assert_eq!(
            fact(&section, "peer::me/quiet::clock_lead_secs"),
            (30 - 2 * crate::SECS_PER_HOUR).to_string()
        );
        assert_eq!(fact(&section, "peer::me/fresh::pushed_age_secs"), "5");
        assert_eq!(fact(&section, FACT_MAX_ADVANCED_AGE_SECS), "30");
        assert_eq!(
            fact(&section, FACT_MAX_DATA_AGE_SECS),
            (2 * crate::SECS_PER_HOUR).to_string()
        );
        assert_eq!(
            fact(&section, FACT_MAX_SKEW_SECS),
            (2 * crate::SECS_PER_HOUR - 30).to_string()
        );
    }
}

/// #3655 — a peer whose data is stamped beyond the daemon's own
/// pull-cursor future bound is a clock disagreement: Critical, named.
#[test]
fn sync_section_critical_when_peer_clock_leads_beyond_bound_3655() {
    let env = TestEnv::fresh();
    let now = chrono::Utc::now();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        let ahead = (now + chrono::Duration::seconds(crate::SECS_PER_HOUR)).to_rfc3339();
        conn.execute(
            "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
             VALUES ('me', 'peer-1', ?1, ?2)",
            params![ahead, now.to_rfc3339()],
        )
        .unwrap();
        let section = section_sync_at(&conn, now);
        assert_eq!(section.severity, Severity::Critical, "{section:?}");
        assert_eq!(fact(&section, FACT_STALE_PEERS), "0");
        assert_eq!(
            fact(&section, "peer::me/peer-1::clock_lead_secs"),
            crate::SECS_PER_HOUR.to_string()
        );
        assert!(
            section
                .note
                .as_deref()
                .unwrap_or_default()
                .contains("clocks disagree")
        );
    }
}

// ---------------------------------------------------------------
// #1146 / #1598 reachability probes + #1598 GPU policy — coverage
// lift (GA push). Driven by wiremock + spawn_blocking (the
// reachability sections use reqwest::blocking) with the resolver
// env vars serialised on the crate-wide env lock: every env writer
// below takes its proof `&EnvLockGuard` (#10124 N1). Mirrors the
// remote-section test idiom above.
// ---------------------------------------------------------------
