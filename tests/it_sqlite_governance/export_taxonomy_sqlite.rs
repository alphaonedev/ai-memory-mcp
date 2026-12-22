// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::export_taxonomy::tests` (#10749 Phase 3c):
//! SQLite-backed export screening audit tests.

use serde_json::json;

use ai_memory::export_taxonomy::{ForbiddenExportClass, screen_export_value_audited};

#[test]
fn screen_audited_emits_refusal_and_returns_class() {
    let conn = ai_memory::storage::open(std::path::Path::new(":memory:")).expect("open");
    let v = json!({"content": "-----BEGIN RSA PRIVATE KEY-----\nx\n-----END"});
    let class = screen_export_value_audited(&conn, "memories/x.json", "daemon", &v);
    assert_eq!(class, Some(ForbiddenExportClass::PrivateKeyMaterial));

    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            rusqlite::params![
                ai_memory::signed_events::event_types::EXPORT_FORBIDDEN_CLASS_REFUSED
            ],
            |r| r.get(0),
        )
        .expect("count refusal rows");
    assert_eq!(count, 1, "exactly one signed refusal row emitted");
}

#[test]
fn screen_audited_clean_record_emits_nothing() {
    let conn = ai_memory::storage::open(std::path::Path::new(":memory:")).expect("open");
    let v = json!({"content": "ordinary memory"});
    assert_eq!(
        screen_export_value_audited(&conn, "memories/y.json", "daemon", &v),
        None
    );
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            rusqlite::params![
                ai_memory::signed_events::event_types::EXPORT_FORBIDDEN_CLASS_REFUSED
            ],
            |r| r.get(0),
        )
        .expect("count refusal rows");
    assert_eq!(count, 0, "clean record emits no refusal row");
}
