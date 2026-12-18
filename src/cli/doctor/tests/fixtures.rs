// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared test helpers and governance/audit unit tests for `ai-memory doctor`.

use super::*;

pub(super) fn mk_section(name: &str, severity: Severity) -> ReportSection {
    ReportSection {
        name: name.into(),
        severity,
        facts: vec![("k".into(), "v".into())],
        note: None,
    }
}

pub(super) fn mk_report(sections: Vec<ReportSection>) -> Report {
    Report {
        mode: "local".into(),
        source: ":memory:".into(),
        generated_at: "now".into(),
        sections,
        overall: Severity::Info,
    }
}

/// #3264 review fix (B3) — every `run_local` in these tests goes
/// through here, under the SHARED store-url env lock and with the
/// store-url channels cleared.
///
/// `run_local` now calls `section_postgres_extensions_3264`, which
/// resolves the PROCESS-GLOBAL `AI_MEMORY_STORE_URL` /
/// `AI_MEMORY_STORE_URL_FILE`. `src/store_url.rs`'s own tests set that
/// variable to `postgres://u:hunter2@db.internal/mem` in-process under
/// `StoreUrlEnvGuard`. Without taking the SAME lock here, a
/// `cargo test` interleaving would have these tests attempt a real
/// outbound Postgres connection and grow a 17th section — the #2905
/// deterministic-env-leak class, not a flake. Taking the lock (and
/// clearing the vars while we hold it) makes the SQLite report
/// independent of test ordering.
pub(super) fn run_local_collect(db_path: &Path) -> Report {
    let outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    run_local_collect_under(&outer_env, db_path)
}

pub(super) fn find<'a>(report: &'a Report, name: &str) -> &'a ReportSection {
    report
        .sections
        .iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("section {name} not found"))
}

pub(super) fn fact<'a>(section: &'a ReportSection, key: &str) -> &'a str {
    section
        .facts
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("fact {key} not found in section {}", section.name))
}

pub(super) fn pipeline_status(
    state: crate::logging::LogPipelineState,
) -> crate::logging::LogPipelineStatus {
    crate::logging::LogPipelineStatus {
        state,
        sink: None,
        records_delivered: None,
        write_failures: None,
        queue_dropped: None,
        last_delivery_unix_ms: None,
        failure: None,
    }
}

#[test]
fn audit_section_severity_follows_the_trail_3975() {
    use crate::audit::{AuditTrailState, AuditTrailStatus};
    let off = AuditTrailStatus {
        state: AuditTrailState::NotActive,
        records_written: None,
        write_failures: None,
        last_write_unix_ms: None,
        fail_closed: false,
        latched: false,
    };
    assert_eq!(
        section_audit_trail_3975_with_fact(&off, false, fail_closed_fact).severity,
        Severity::Info
    );
    let refused = section_audit_trail_3975_with_fact(&off, true, fail_closed_fact);
    assert_eq!(
        refused.severity,
        Severity::Critical,
        "enabled but not recording"
    );
    assert_eq!(fact(&refused, "state"), "NOT RECORDING");
    let healthy = AuditTrailStatus {
        state: AuditTrailState::Active,
        records_written: Some(7),
        write_failures: Some(0),
        last_write_unix_ms: Some(1_757_000_000_000),
        fail_closed: false,
        latched: false,
    };
    let s = section_audit_trail_3975_with_fact(&healthy, true, fail_closed_fact);
    assert_eq!(s.severity, Severity::Info);
    assert_eq!(fact(&s, "records_written"), "7");
    let lossy = AuditTrailStatus {
        write_failures: Some(2),
        ..healthy
    };
    let s = section_audit_trail_3975_with_fact(&lossy, true, fail_closed_fact);
    assert_eq!(
        s.severity,
        Severity::Critical,
        "a lost event is a gap in the trail"
    );
    assert_eq!(fact(&s, "write_failures"), "2");
    assert!(s.note.as_deref().unwrap_or("").contains("LOST"));
    // #4400 — the latch is Critical on its own and says writes are refused.
    let latched = AuditTrailStatus {
        fail_closed: true,
        latched: true,
        ..healthy
    };
    let s = section_audit_trail_3975_with_fact(&latched, true, fail_closed_fact);
    assert_eq!(
        s.severity,
        Severity::Critical,
        "a latched trail refuses writes"
    );
    assert_fail_closed_latched_4400(fact(&s, "fail_closed"));
    assert!(s.note.as_deref().unwrap_or("").contains("REFUSES"));
    // #4454 — the knob without a trail is a Warning that names the knob.
    let knob_without_trail = AuditTrailStatus {
        fail_closed: true,
        ..off
    };
    let s = section_audit_trail_3975_with_fact(&knob_without_trail, false, fail_closed_fact);
    assert_eq!(s.severity, Severity::Warning, "the knob guards nothing");
    assert!(fact(&s, "fail_closed").contains(crate::audit::REQUIRE_AUDIT_TRAIL_ENV));
    assert!(s.note.as_deref().unwrap_or("").contains("[audit].enabled"));
    let armed = AuditTrailStatus {
        fail_closed: true,
        ..healthy
    };
    let s = section_audit_trail_3975_with_fact(&armed, true, fail_closed_fact);
    assert_eq!(s.severity, Severity::Info, "armed but healthy");
    assert!(fact(&s, "fail_closed").starts_with("on"));
}

pub(super) fn seed_governance_rule_3430(
    enable_first: bool,
) -> (TestEnv, rusqlite::Connection, String) {
    use base64::Engine as _;
    use ed25519_dalek::Signer;
    use rand_core::OsRng;
    let env = TestEnv::fresh();
    let conn = crate::db::open(&env.db_path).expect("open db");
    let mut csprng = OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let pk = signing.verifying_key();
    if enable_first {
        conn.execute(
            "UPDATE governance_rules SET enabled = 1 WHERE id = 'R001'",
            [],
        )
        .expect("enable");
    }
    let mut rule = crate::governance::rules_store::get(&conn, "R001")
        .expect("get R001")
        .expect("R001 seeded by migration");
    rule.attest_level = "operator_signed".into();
    let canonical =
        crate::governance::rules_store::canonical_bytes_for_signing(&rule).expect("canonical");
    crate::governance::rules_store::update_signature(
        &conn,
        "R001",
        &signing.sign(&canonical).to_bytes(),
        "operator_signed",
    )
    .expect("update_signature");
    if !enable_first {
        conn.execute(
            "UPDATE governance_rules SET enabled = 1 WHERE id = 'R001'",
            [],
        )
        .expect("raw enable");
    }
    let pk_b64 = base64::engine::general_purpose::STANDARD.encode(pk.to_bytes());
    (env, conn, pk_b64)
}

pub(super) fn assert_governance_inert_3430(section: &ReportSection) {
    assert_eq!(fact(section, "l1_6_attest_active"), "true");
    assert_eq!(fact(section, "rules_enabled"), "1");
    assert_eq!(
        fact(section, "rules_enforced"),
        "0",
        "#3430: an enabled-but-unverifiable rule enforces nothing"
    );
    assert_eq!(
        fact(section, "rules_enabled_but_inert"),
        "R001(skipped_signature_invalid)"
    );
    assert_eq!(section.severity, Severity::Warning);
    assert!(
        section
            .note
            .as_deref()
            .is_some_and(|n| n.contains("enforce nothing")),
        "note must tell the operator the rules are dead: {:?}",
        section.note
    );
}

pub(super) fn assert_governance_enforced_3430(section: &ReportSection) {
    assert_eq!(fact(section, "rules_enabled"), "1");
    assert_eq!(fact(section, "rules_enforced"), "1");
    assert_eq!(fact(section, "rules_enabled_but_inert"), "none");
    assert_eq!(section.severity, Severity::Info);
}

pub(super) fn assert_storage_missing_schema(conn: &rusqlite::Connection) {
    conn.pragma_update(
        None,
        crate::storage::connection::PRAGMA_SYNCHRONOUS,
        crate::storage::resolved_synchronous().level.as_str(),
    )
    .expect("mirror the funnel's synchronous level");
    let section = section_storage(conn, Path::new("/nonexistent/doctor.db"));
    assert_eq!(section.severity, Severity::Warning, "{:?}", section.facts);
    assert!(
        section.facts.iter().any(|(k, _)| k == "stats_error"),
        "facts: {:?}",
        section.facts
    );
    assert!(
        section
            .facts
            .iter()
            .any(|(k, v)| k == "dim_violations" && v.contains("not_observed")),
        "facts: {:?}",
        section.facts
    );
}

pub(super) fn assert_storage_sync_drift_3553(conn: &rusqlite::Connection) {
    use crate::storage::SynchronousLevel;
    let resolved = crate::storage::resolved_synchronous().level;
    let planted = if resolved == SynchronousLevel::Full {
        SynchronousLevel::Normal
    } else {
        SynchronousLevel::Full
    };
    conn.pragma_update(
        None,
        crate::storage::connection::PRAGMA_SYNCHRONOUS,
        planted.as_str(),
    )
    .expect("plant a level that disagrees with the resolved one");
    let section = section_storage(conn, Path::new("/nonexistent/doctor.db"));
    assert_eq!(
        section.severity,
        Severity::Critical,
        "funnel drift must be Critical: {:?}",
        section.facts
    );
    assert!(
        section
            .facts
            .iter()
            .any(|(k, v)| k == FACT_SYNCHRONOUS && v == planted.as_str()),
        "the live fact must name the planted level: {:?}",
        section.facts
    );
    assert!(
        section
            .note
            .as_ref()
            .is_some_and(|n| n.contains("DISAGREES")),
        "note: {:?}",
        section.note
    );
}

pub(super) fn assert_index_hnsw_cap(conn: &rusqlite::Connection) {
    conn.execute_batch(
        "CREATE TABLE memories(embedding BLOB);
         INSERT INTO memories(embedding)
         WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 95000)
         SELECT x FROM c;",
    )
    .expect("seed 95k embedded rows");
    let section = section_index(conn);
    assert_eq!(section.severity, Severity::Warning);
    let note = section.note.as_deref().expect("note must explain the cap");
    assert!(note.contains("within 5%"), "note: {note}");
    assert!(
        section
            .facts
            .iter()
            .any(|(k, v)| k == "hnsw_size_estimate" && v == "95000"),
        "facts: {:?}",
        section.facts
    );
}

pub(super) fn stamp_schema_behind_3434(conn: &rusqlite::Connection) -> i64 {
    let behind = crate::storage::migrations::current_schema_version() - 1;
    conn.execute("DELETE FROM schema_version", [])
        .expect("clear stamp");
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        rusqlite::params![behind],
    )
    .expect("plant CURRENT-1");
    behind
}

pub(super) fn assert_schema_behind_output_3434(code: i32, stdout_bytes: &[u8]) {
    assert_eq!(code, 2, "a behind schema is Critical");
    let stdout = std::str::from_utf8(stdout_bytes).unwrap();
    assert!(
        stdout.contains("Storage") && stdout.contains("CRIT"),
        "expected Critical Storage: {stdout}"
    );
    assert!(
        stdout.contains(crate::storage::schema_guard::SCHEMA_BEHIND_READ_ONLY_REFUSAL)
            || stdout.contains("behind this binary"),
        "expected the typed behind refusal: {stdout}"
    );
    assert!(
        stdout.contains(&crate::storage::schema_guard::schema_behind_repair_clause(
            crate::storage::schema_guard::BACKEND_SQLITE
        )),
        "expected the repair verb: {stdout}"
    );
}
