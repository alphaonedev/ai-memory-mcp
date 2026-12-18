// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Reflection-health diagnostic section unit tests for `ai-memory doctor`.

use super::*;

fn seed_reflection(conn: &rusqlite::Connection, namespace: &str, depth: i32, title: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO memories \
         (id, tier, namespace, title, content, tags, priority, confidence, source, \
          access_count, created_at, updated_at, metadata, reflection_depth) \
         VALUES (?, 'mid', ?, ?, 'content', '[]', 5, 1.0, 'test', 0, ?, ?, '{}', ?)",
        rusqlite::params![
            uuid::Uuid::new_v4().to_string(),
            namespace,
            title,
            now,
            now,
            depth
        ],
    )
    .unwrap();
}

/// Helper: insert a `reflection.depth_exceeded` signed event.
fn seed_depth_exceeded_event(conn: &rusqlite::Connection, timestamp: &str) {
    // Route through `append_signed_event` so the cross-row chain
    // (v34, #698 V-4 closeout) is populated correctly. The
    // helper used a raw INSERT before v34 because there was no
    // chain to populate; v34's UNIQUE INDEX on `sequence`
    // tolerates the raw NULL-sequence shape but the seeded
    // events would not chain-verify, which complicates any
    // downstream doctor probe that walks the chain.
    let event = crate::signed_events::SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: "test-agent".to_string(),
        event_type: crate::signed_events::event_types::REFLECTION_DEPTH_EXCEEDED.to_string(),
        payload_hash: vec![0xaa],
        signature: None,
        attest_level: "unsigned".to_string(),
        timestamp: timestamp.to_string(),
        ..crate::signed_events::SignedEvent::default()
    };
    crate::signed_events::append_signed_event(conn, &event).unwrap();
}

#[test]
fn reflection_health_section_empty_db_is_info_no_reflections() {
    let env = TestEnv::fresh();
    let report = run_local_collect(&env.db_path);
    let rh = find(&report, "Reflection Health");
    assert_eq!(rh.severity, Severity::Info);
    assert_eq!(fact(rh, "reflections_observed"), "none");
    assert_eq!(fact(rh, "depth_limit_refusals_24h"), "0");
    assert_eq!(fact(rh, "depth_limit_refusals_all_time"), "0");
}

#[test]
fn reflection_health_section_depth_distribution_counts() {
    let env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        // ns-alpha: 3 depth-0, 2 depth-1, 1 depth-2
        seed_reflection(&conn, "ns-alpha", 0, "base-1");
        seed_reflection(&conn, "ns-alpha", 0, "base-2");
        seed_reflection(&conn, "ns-alpha", 0, "base-3");
        seed_reflection(&conn, "ns-alpha", 1, "refl-1");
        seed_reflection(&conn, "ns-alpha", 1, "refl-2");
        seed_reflection(&conn, "ns-alpha", 2, "refl-3");
        // ns-beta: 1 depth-1
        seed_reflection(&conn, "ns-beta", 1, "beta-refl-1");
    }
    let report = run_local_collect(&env.db_path);
    let rh = find(&report, "Reflection Health");
    // Both namespaces have reflected memories, so no "none" entry.
    assert!(
        rh.facts.iter().all(|(k, _)| k != "reflections_observed"),
        "reflections_observed key should be absent when reflections exist"
    );
    // ns-alpha dist fact should be present.
    let alpha_dist = rh
        .facts
        .iter()
        .find(|(k, _)| k == "ns::ns-alpha::dist")
        .map(|(_, v)| v.as_str());
    assert!(alpha_dist.is_some(), "ns::ns-alpha::dist fact missing");
    let alpha_str = alpha_dist.unwrap();
    assert!(
        alpha_str.contains("depth-0=3"),
        "expected depth-0=3 in '{alpha_str}'"
    );
    assert!(
        alpha_str.contains("depth-1=2"),
        "expected depth-1=2 in '{alpha_str}'"
    );
    assert!(
        alpha_str.contains("depth-2=1"),
        "expected depth-2=1 in '{alpha_str}'"
    );
    assert!(
        alpha_str.contains("depth-3+=0"),
        "expected depth-3+=0 in '{alpha_str}'"
    );
    // ns-beta dist fact.
    let beta_dist = rh
        .facts
        .iter()
        .find(|(k, _)| k == "ns::ns-beta::dist")
        .map(|(_, v)| v.as_str());
    assert!(beta_dist.is_some(), "ns::ns-beta::dist fact missing");
    let beta_str = beta_dist.unwrap();
    assert!(
        beta_str.contains("depth-1=1"),
        "expected depth-1=1 in '{beta_str}'"
    );
}

#[test]
fn reflection_health_warn_when_max_depth_approaches_cap() {
    // max_depth = 2 triggers WARN (cap=3, warn threshold >=2).
    let env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        seed_reflection(&conn, "deep-ns", 2, "depth2-refl");
    }
    let report = run_local_collect(&env.db_path);
    let rh = find(&report, "Reflection Health");
    assert_eq!(rh.severity, Severity::Warning);
    let note = rh
        .note
        .as_ref()
        .expect("expected a note when depth approaches cap");
    assert!(
        note.contains("deep-ns"),
        "note should name the namespace, got: {note}"
    );
    assert!(note.contains("cap"), "note should mention cap, got: {note}");
}

#[test]
fn reflection_health_warn_on_depth_limit_refusals_24h() {
    let env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        // One refusal 1h ago → within 24h window.
        let one_hour_ago = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
        seed_depth_exceeded_event(&conn, &one_hour_ago);
    }
    let report = run_local_collect(&env.db_path);
    let rh = find(&report, "Reflection Health");
    assert_eq!(rh.severity, Severity::Warning);
    assert_eq!(fact(rh, "depth_limit_refusals_24h"), "1");
    assert_eq!(fact(rh, "depth_limit_refusals_all_time"), "1");
    let note = rh.note.as_ref().expect("expected note on refusals");
    assert!(
        note.contains("refusal"),
        "note should mention refusal, got: {note}"
    );
}

#[test]
fn reflection_health_old_refusals_do_not_trigger_24h_warn() {
    let env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        // Refusal 48h ago — outside 24h window.
        let old = (chrono::Utc::now() - chrono::Duration::hours(48)).to_rfc3339();
        seed_depth_exceeded_event(&conn, &old);
    }
    let report = run_local_collect(&env.db_path);
    let rh = find(&report, "Reflection Health");
    // 24h count should be 0, no WARN.
    assert_eq!(fact(rh, "depth_limit_refusals_24h"), "0");
    // All-time counter still sees it.
    assert_eq!(fact(rh, "depth_limit_refusals_all_time"), "1");
    // No 24h refusal → severity stays Info (unless depth approaches cap).
    assert_eq!(rh.severity, Severity::Info);
}

#[test]
fn reflection_health_totals_per_namespace() {
    let env = TestEnv::fresh();
    let recent = (chrono::Utc::now() - chrono::Duration::minutes(30)).to_rfc3339();
    let old = (chrono::Utc::now() - chrono::Duration::days(10)).to_rfc3339();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        // ns-new: one reflection created 30 min ago (24h + 7d + all_time)
        conn.execute(
            "INSERT INTO memories \
             (id, tier, namespace, title, content, tags, priority, confidence, source, \
              access_count, created_at, updated_at, metadata, reflection_depth) \
             VALUES (?, 'mid', 'ns-new', 'new-refl', 'c', '[]', 5, 1.0, 'test', 0, ?, ?, '{}', 1)",
            rusqlite::params![uuid::Uuid::new_v4().to_string(), recent, recent],
        )
        .unwrap();
        // ns-old: one reflection created 10 days ago (all_time only)
        conn.execute(
            "INSERT INTO memories \
             (id, tier, namespace, title, content, tags, priority, confidence, source, \
              access_count, created_at, updated_at, metadata, reflection_depth) \
             VALUES (?, 'mid', 'ns-old', 'old-refl', 'c', '[]', 5, 1.0, 'test', 0, ?, ?, '{}', 1)",
            rusqlite::params![uuid::Uuid::new_v4().to_string(), old, old],
        )
        .unwrap();
    }
    let report = run_local_collect(&env.db_path);
    let rh = find(&report, "Reflection Health");
    // ns-new: 24h=1, 7d=1, all_time=1
    let new_totals = rh
        .facts
        .iter()
        .find(|(k, _)| k == "ns::ns-new::totals")
        .map(|(_, v)| v.as_str())
        .expect("ns::ns-new::totals fact missing");
    assert!(
        new_totals.contains("24h=1"),
        "expected 24h=1 in '{new_totals}'"
    );
    assert!(
        new_totals.contains("7d=1"),
        "expected 7d=1 in '{new_totals}'"
    );
    assert!(
        new_totals.contains("all_time=1"),
        "expected all_time=1 in '{new_totals}'"
    );
    // ns-old: 24h=0, 7d=0, all_time=1
    let old_totals = rh
        .facts
        .iter()
        .find(|(k, _)| k == "ns::ns-old::totals")
        .map(|(_, v)| v.as_str())
        .expect("ns::ns-old::totals fact missing");
    assert!(
        old_totals.contains("24h=0"),
        "expected 24h=0 in '{old_totals}'"
    );
    assert!(
        old_totals.contains("7d=0"),
        "expected 7d=0 in '{old_totals}'"
    );
    assert!(
        old_totals.contains("all_time=1"),
        "expected all_time=1 in '{old_totals}'"
    );
}

#[test]
fn reflection_health_json_output_parseable_and_has_section() {
    let mut env = TestEnv::fresh();
    // Seed one reflection so the section has content.
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        seed_reflection(&conn, "ns-json", 1, "json-refl");
    }
    let db_path = env.db_path.clone();
    let mut out = env.output();
    let exit = run(
        &db_path,
        &DoctorArgs {
            remote: None,
            json: true,
            fail_on_warn: false,
            ..DoctorArgs::default()
        },
        &mut out,
    )
    .unwrap();
    // A depth-1 reflection does not warn (threshold is >=2).
    assert_eq!(exit, 0);
    let v: serde_json::Value = serde_json::from_str(env.stdout_str()).expect("JSON must parse");
    let sections = v["sections"].as_array().expect("sections is array");
    let rh_section = sections
        .iter()
        .find(|s| s["name"] == "Reflection Health")
        .expect("Reflection Health section must be in JSON output");
    assert_eq!(rh_section["severity"], "info");
    assert!(rh_section["facts"].is_array(), "facts must be a JSON array");
}

// -------------------------------------------------------------------
// run() entry point — JSON / text / exit code branches
// -------------------------------------------------------------------
