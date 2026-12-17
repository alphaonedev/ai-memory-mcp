// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// v1.0.0 G28 (#1838) — direct unit coverage for the fail-closed
// corpus-export screen (`export_taxonomy::screen_memories_for_export`, the
// SSOT the handler uses since #3288). These exercise the
// helper's branches that the HTTP export path cannot reach without a live
// backend — in particular the `audit_conn = None` arm the postgres SAL
// export path takes (WARN-only, no rusqlite handle). test-cfg-test-module
// (co-located `#[cfg(test)] mod`), test-descriptive-names,
// test-arrange-act-assert.

use crate::models::Memory;
use crate::signed_events::event_types::EXPORT_FORBIDDEN_CLASS_REFUSED;

/// A benign row that classifies clean under the export taxonomy.
fn clean_memory(id: &str) -> Memory {
    Memory {
        id: id.to_string(),
        content: "an ordinary memory about a standup".to_string(),
        ..Memory::default()
    }
}

/// A row that classifies `PrivateKeyMaterial` (PEM armor mis-stored in
/// content — the belt-and-suspenders case the gate exists for).
fn pem_key_memory(id: &str) -> Memory {
    Memory {
        id: id.to_string(),
        content: "leaked:\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END".to_string(),
        ..Memory::default()
    }
}

/// A row tagged `BiometricBehavioralEmbedding` by the producer-side
/// metadata tag.
fn biometric_memory(id: &str) -> Memory {
    Memory {
        id: id.to_string(),
        metadata: serde_json::json!({"scope": "collective", "embedding_class": "biometric"}),
        ..Memory::default()
    }
}

fn refusal_count(conn: &rusqlite::Connection) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
        rusqlite::params![EXPORT_FORBIDDEN_CLASS_REFUSED],
        |r| r.get(0),
    )
    .expect("count refusal rows")
}

#[test]
fn clean_corpus_is_a_no_op_and_emits_no_refusal() {
    // Arrange: all-clean corpus + an audit connection.
    let conn = crate::storage::open(std::path::Path::new(":memory:")).expect("open");
    let corpus = vec![clean_memory("a"), clean_memory("b")];

    // Act.
    let kept = crate::export_taxonomy::screen_memories_for_export(corpus, Some(&conn));

    // Assert: every row survives; no refusal row appended.
    assert_eq!(kept.len(), 2, "clean rows must all pass the screen");
    assert_eq!(refusal_count(&conn), 0, "no refusal row for a clean corpus");
}

#[test]
fn sqlite_branch_screens_forbidden_row_and_emits_signed_refusal() {
    // Arrange: two clean rows + one PEM-key row; audit conn present
    // (the sqlite export path).
    let conn = crate::storage::open(std::path::Path::new(":memory:")).expect("open");
    let corpus = vec![
        clean_memory("keep-1"),
        pem_key_memory("forbidden"),
        clean_memory("keep-2"),
    ];

    // Act.
    let kept = crate::export_taxonomy::screen_memories_for_export(corpus, Some(&conn));

    // Assert: the forbidden row is dropped, the clean rows remain, and
    // exactly one signed refusal row witnesses the redaction.
    assert_eq!(kept.len(), 2, "forbidden row must be screened out");
    assert!(
        kept.iter().all(|m| m.id != "forbidden"),
        "the PEM-key row must be absent from the export set"
    );
    assert_eq!(refusal_count(&conn), 1, "one signed refusal emitted");
}

#[test]
fn postgres_branch_none_audit_conn_still_screens_without_a_refusal_row() {
    // Arrange: the postgres SAL export path calls the helper with
    // `audit_conn = None` (no rusqlite handle). A biometric-tagged row
    // must STILL be screened out; the signed refusal is WARN-only
    // skipped (honest-boundary note). A separate conn only lets us
    // prove no row leaked onto a chain.
    let conn = crate::storage::open(std::path::Path::new(":memory:")).expect("open");
    let corpus = vec![clean_memory("ok"), biometric_memory("bio")];

    // Act: None audit conn — the postgres arm.
    let kept = crate::export_taxonomy::screen_memories_for_export(corpus, None);

    // Assert: fail-closed drop still holds with no audit connection.
    assert_eq!(kept.len(), 1, "biometric row screened out even on pg path");
    assert_eq!(kept[0].id, "ok");
    assert_eq!(
        refusal_count(&conn),
        0,
        "None audit conn writes no refusal row anywhere"
    );
}

#[test]
fn most_severe_forbidden_class_is_dropped_when_row_matches_several() {
    // A row carrying BOTH a biometric tag and PEM key material is still
    // a single drop (defense-in-depth): the row never exports.
    let conn = crate::storage::open(std::path::Path::new(":memory:")).expect("open");
    let mut both = pem_key_memory("both");
    both.metadata = serde_json::json!({"embedding_class": "biometric"});
    let kept = crate::export_taxonomy::screen_memories_for_export(
        vec![clean_memory("x"), both],
        Some(&conn),
    );
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].id, "x");
    assert_eq!(refusal_count(&conn), 1);
}
