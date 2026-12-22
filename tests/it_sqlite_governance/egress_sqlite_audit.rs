// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::egress` (#10749 Phase 3c security test-ref reduction):
//! PR #9175 r2 D-M1 tests proving the audited inference-egress refusal opens
//! through the funnel and writes nothing when refused. Uses thread-local
//! `EffectivePolicy` overrides so parallel tests never race process env.

use ai_memory::config::AppConfig;
use ai_memory::effective_policy::{EffectivePolicy, EnvSnapshot, with_effective_policy};
use ai_memory::egress::EgressClass;
use ai_memory::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD;
use rusqlite::Connection;

/// The probe target every #9175 audit-open test refuses.
const AUDIT_OPEN_TARGET: &str = "https://llm.example.invalid/v1";
/// The posture reason every #9175 audit-open test records.
const AUDIT_OPEN_REASON: &str = "posture refused (#9175 fixture)";

fn with_schema_ahead_hatch<R>(value: Option<&str>, f: impl FnOnce() -> R) -> R {
    let snap = match value {
        Some(v) => EnvSnapshot::from_pairs([(ENV_ALLOW_SCHEMA_AHEAD, v)]),
        None => EnvSnapshot::default(),
    };
    let policy = EffectivePolicy::resolve(&AppConfig::default(), &snap).expect("resolve policy");
    with_effective_policy(policy, f)
}

/// A fresh directory under `.local-runs` (no-/tmp HARD RULE) that holds
/// only the database the test names.
fn audit_open_scratch(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs")
        .join(format!(
            "egress-audit-open-9175-{tag}-{}",
            uuid::Uuid::new_v4()
        ));
    std::fs::create_dir_all(&dir).expect("mkdir scratch");
    let db = dir.join("audit.db");
    (dir, db)
}

/// A migrated database at the current schema, closed.
fn audit_open_current_db(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let (dir, db) = audit_open_scratch(tag);
    drop(ai_memory::db::open(&db).expect("create current db"));
    (dir, db)
}

/// Re-stamp `db` to `version` through a raw test-only connection.
fn audit_open_plant_stamp(db: &std::path::Path, version: i64) {
    let conn = Connection::open(db).expect("raw reopen to plant stamp");
    conn.execute("DELETE FROM schema_version", [])
        .expect("clear stamp");
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        rusqlite::params![version],
    )
    .expect("plant stamp");
}

/// `egress.inference_refused` rows in `db`, read without the funnel.
fn audit_open_refusal_rows(db: &std::path::Path) -> i64 {
    let conn = Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
        .expect("raw reopen without create");
    conn.query_row(
        "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
        [ai_memory::signed_events::event_types::EGRESS_INFERENCE_REFUSED],
        |r| r.get(0),
    )
    .expect("count refusal rows")
}

/// The sorted file names in `dir` (sidecars included).
fn audit_open_listing(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read scratch dir")
        .map(|e| {
            e.expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// The exact NOT-recorded line a refused audit open returns (#9175 D-L2).
fn audit_open_unrecorded_line(err: &str) -> String {
    format!(
        "inference-egress signed refusal NOT recorded (db open failed) for {} target={}: {err}",
        EgressClass::InferenceLlm.as_str(),
        ai_memory::url_display::url_origin(AUDIT_OPEN_TARGET)
    )
}

/// The exact schema-ahead refusal text the funnel renders for `db`.
fn audit_open_ahead_text(db: &std::path::Path, observed: i64) -> String {
    with_schema_ahead_hatch(None, || {
        ai_memory::storage::schema_guard::evaluate(
            observed,
            ai_memory::storage::migrations::current_schema_version(),
            ai_memory::storage::schema_guard::BACKEND_SQLITE,
            &db.display().to_string(),
        )
        .expect_err("ahead schema without hatch must refuse")
        .to_string()
    })
}

/// Run the audited refusal on a database the funnel must refuse, and
/// prove it wrote nothing: zero rows, identical bytes, identical files,
/// and the exact NOT-recorded line naming `expected_err`.
fn assert_audit_open_writes_nothing(
    dir: &std::path::Path,
    db: &std::path::Path,
    case: &str,
    expected_err: &str,
) {
    let bytes_before = std::fs::read(db).expect("read db bytes");
    let files_before = audit_open_listing(dir);
    let rows_before = audit_open_refusal_rows(db);
    let unrecorded = ai_memory::storage::egress_audit::refuse_inference_egress_audited_existing(
        db,
        EgressClass::InferenceLlm,
        AUDIT_OPEN_TARGET,
        AUDIT_OPEN_REASON,
    );
    assert_eq!(
        unrecorded.as_deref(),
        Some(audit_open_unrecorded_line(expected_err).as_str()),
        "#9175 D-L2 {case}: the exact NOT-recorded line is returned"
    );
    assert_eq!(
        audit_open_refusal_rows(db),
        rows_before,
        "#9175 D-M1 {case}: the refused audit open appends ZERO rows"
    );
    assert_eq!(
        std::fs::read(db).expect("re-read db bytes"),
        bytes_before,
        "#9175 D-M1 {case}: the database file bytes are unchanged"
    );
    assert_eq!(
        audit_open_listing(dir),
        files_before,
        "#9175 D-M1 {case}: no file or -wal/-shm sidecar is created"
    );
}

#[test]
fn audit_open_refuses_schema_ahead_with_zero_rows_9175() {
    with_schema_ahead_hatch(None, || {
        let (dir, db) = audit_open_current_db("ahead");
        let ahead = ai_memory::storage::migrations::current_schema_version() + 1;
        audit_open_plant_stamp(&db, ahead);
        let expected = audit_open_ahead_text(&db, ahead);
        assert_audit_open_writes_nothing(&dir, &db, "schema ahead", &expected);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn audit_open_refuses_hatched_schema_ahead_with_zero_rows_9175() {
    let ahead = ai_memory::storage::migrations::current_schema_version() + 1;
    let hatch = ahead.to_string();
    with_schema_ahead_hatch(Some(&hatch), || {
        let (dir, db) = audit_open_current_db("hatched");
        audit_open_plant_stamp(&db, ahead);
        let expected = audit_open_ahead_text(&db, ahead);
        assert_audit_open_writes_nothing(&dir, &db, "schema ahead under the hatch", &expected);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn audit_open_refuses_schema_behind_with_zero_rows_9175() {
    with_schema_ahead_hatch(None, || {
        let (dir, db) = audit_open_current_db("behind");
        let behind = ai_memory::storage::migrations::current_schema_version() - 1;
        audit_open_plant_stamp(&db, behind);
        let expected = ai_memory::storage::schema_guard::SchemaBehindReadOnly::new(
            behind,
            ai_memory::storage::schema_guard::BACKEND_SQLITE,
            &db.display().to_string(),
        )
        .detail;
        assert_audit_open_writes_nothing(&dir, &db, "schema behind", &expected);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn audit_open_missing_database_creates_no_file_9175() {
    with_schema_ahead_hatch(None, || {
        let (dir, db) = audit_open_scratch("missing");
        assert!(audit_open_listing(&dir).is_empty(), "scratch starts empty");
        let unrecorded = ai_memory::storage::egress_audit::refuse_inference_egress_audited_existing(
            &db,
            EgressClass::InferenceLlm,
            AUDIT_OPEN_TARGET,
            AUDIT_OPEN_REASON,
        );
        let expected = format!(
            "{}: {}",
            ai_memory::storage::MISSING_DATABASE_REFUSAL,
            db.display()
        );
        assert_eq!(
            unrecorded.as_deref(),
            Some(audit_open_unrecorded_line(&expected).as_str()),
            "#9175 D-L2 missing: the exact NOT-recorded line is returned"
        );
        assert!(
            audit_open_listing(&dir).is_empty(),
            "#9175 D-M1 missing: no database file and no -wal/-shm sidecar is created: {:?}",
            audit_open_listing(&dir)
        );
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn audit_open_current_database_appends_one_signed_row_9175() {
    with_schema_ahead_hatch(None, || {
        let (dir, db) = audit_open_current_db("current");
        assert_eq!(audit_open_refusal_rows(&db), 0, "fresh db has no row");
        let unrecorded = ai_memory::storage::egress_audit::refuse_inference_egress_audited_existing(
            &db,
            EgressClass::InferenceLlm,
            AUDIT_OPEN_TARGET,
            AUDIT_OPEN_REASON,
        );
        assert_eq!(unrecorded, None, "#9175 D-L2 current: the row was recorded");
        assert_eq!(
            audit_open_refusal_rows(&db),
            1,
            "#9175 D-M1 current: exactly one signed refusal row"
        );
        let _ = std::fs::remove_dir_all(&dir);
    });
}
