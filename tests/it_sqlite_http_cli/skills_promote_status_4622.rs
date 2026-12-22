// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for promote error-status mapping (`#4622`, extracted from
//! `ai_memory::handlers::skills` for `#10749` Phase 3B).

use ai_memory::errors::{MemoryError, ReflectionNotFound};
use ai_memory::handlers::skills::test_api::{promote_error_message, promote_error_status};
use ai_memory::models::{Memory, MemoryKind, Tier};
use axum::http::StatusCode;
use serde_json::json;

const CALLER: &str = "ai:alice4622";

fn seed(conn: &rusqlite::Connection, title: &str, kind: MemoryKind) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let memory = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        title: title.to_string(),
        content: "body".to_string(),
        namespace: "ns4622".to_string(),
        tier: Tier::Long,
        metadata: json!({"agent_id": CALLER, "scope": "collective"}),
        memory_kind: kind,
        reflection_depth: i32::from(kind == MemoryKind::Reflection),
        created_at: now.clone(),
        updated_at: now,
        ..Memory::default()
    };
    ai_memory::db::insert(conn, &memory).expect("seed memory");
    memory.id
}

fn promote(conn: &rusqlite::Connection, id: &str, name: &str) -> anyhow::Result<serde_json::Value> {
    ai_memory::mcp::handle_skill_promote_for_caller_for_test(
        conn,
        &json!({"reflection_id": id, "skill_name": name, "skill_description": "d"}),
        None,
        CALLER,
        Some(CALLER),
        &ai_memory::identity::object_owner::MutationPrincipal::Granted,
    )
}

fn db() -> (rusqlite::Connection, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let conn = ai_memory::db::open(&dir.path().join("m.db")).expect("open db");
    (conn, dir)
}

/// Pin 1: the MCP wire code and text for a missing reflection.
#[test]
fn issue_4622_mcp_code_and_text_are_unchanged() {
    let (conn, _dir) = db();
    let err = promote(&conn, "absent-id", "good-name").expect_err("missing reflection");
    assert_eq!(err.to_string(), "reflection not found: absent-id");
    assert_eq!(format!("{err:#}"), "reflection not found: absent-id");
    // The pre-fix construction, kept here as the byte-for-byte reference.
    let legacy = || ai_memory::errors::refusal("reflection not found: absent-id");
    let legacy_code = MemoryError::from(legacy()).code();
    let legacy_wire = ai_memory::mcp::error_text::mcp_foreign_err("legacy", legacy());
    let wire = ai_memory::mcp::error_text::mcp_foreign_err("now", err);
    assert_eq!(wire, legacy_wire, "MCP wire text is byte-identical");
    let again = promote(&conn, "absent-id", "good-name").expect_err("again");
    let mapped = MemoryError::from(again);
    assert_eq!(mapped.code(), "REFUSED");
    assert_eq!(mapped.code(), legacy_code);
    assert_eq!(mapped.message(), "reflection not found: absent-id");
}

/// Pin 2: a different error whose text contains the words is not a 404.
#[test]
fn issue_4622_other_error_containing_not_found_is_not_404() {
    let (conn, _dir) = db();
    let id = seed(&conn, "r", MemoryKind::Reflection);
    let err = promote(&conn, &id, "not found").expect_err("bad skill name");
    assert!(err.to_string().contains("not found"), "{err}");
    assert_eq!(promote_error_status(&err), StatusCode::BAD_REQUEST);
}

/// #6115: a foreign (store or driver) root never reaches the caller body.
#[test]
fn issue_6115_foreign_error_text_is_withheld_from_the_body() {
    let err = anyhow::anyhow!("no such table: skills (SQLITE_ERROR) at /var/db/x.sqlite");
    assert_eq!(
        promote_error_message(err),
        ai_memory::mcp::error_text::DB_ERROR_TEXT
    );
    let rnf = anyhow::Error::new(ReflectionNotFound::new("abc"));
    assert_eq!(promote_error_message(rnf), "reflection not found: abc");
}

/// #6126: table-driven body pins beyond the plain-string case - our own
/// typed refusals survive verbatim, wrapped db / io errors carrying a
/// path or DSN are replaced by their class constant.
#[test]
fn issue_6126_typed_refusal_survives_and_wrapped_foreign_error_is_withheld() {
    use ai_memory::mcp::error_text::DB_ERROR_TEXT;
    let cases: Vec<(&str, anyhow::Error, String)> = vec![
        (
            "typed invalid-input refusal",
            ai_memory::errors::invalid_input("skill 'description' must be <= 1024 characters"),
            "skill 'description' must be <= 1024 characters".to_owned(),
        ),
        (
            "typed own-text refusal",
            ai_memory::errors::refusal("reflection depth 0 is below the promote minimum 1"),
            "reflection depth 0 is below the promote minimum 1".to_owned(),
        ),
        (
            "wrapped database error with DSN and path",
            anyhow::Error::new(rusqlite::Error::InvalidPath("/var/db/x.sqlite".into()))
                .context("connect svc:hunter2@db.internal:5432 failed"),
            DB_ERROR_TEXT.to_owned(),
        ),
        (
            "wrapped io error with path",
            anyhow::Error::new(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "/srv/tenant/skills: EACCES",
            ))
            .context("write skill bundle"),
            // The `anyhow` classifier has no io arm: a wrapped io root is the
            // storage constant, identical to the MCP wire text.
            DB_ERROR_TEXT.to_owned(),
        ),
    ];
    for (label, err, expected) in cases {
        let body = promote_error_message(err);
        assert_eq!(body, expected, "{label}");
        for (case_idx, leak) in ["hunter2", "postgres://", "/var/db", "/srv/tenant", "EACCES"]
            .iter()
            .enumerate()
        {
            assert!(
                !body.contains(leak),
                "{label}: fixture #{case_idx} leaked into the body"
            );
        }
    }
}

/// #6125 / #6131 F3: for every refusal shape the HTTP body text equals the
/// text the REAL MCP handler (`handle_skill_promote_from_reflection`) puts
/// on the wire for the same input, and the first-party refusals are present
/// in it. The last case is a foreign root (the namespace governance table is
/// gone): both transports must answer the storage constant and nothing from
/// the chain, so a `format!("{e:#}")` body goes red here.
#[test]
fn issue_6125_http_body_text_matches_mcp_wire_text() {
    let _agent_id_guard = ai_memory::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, _dir) = db();
    let id = seed(&conn, "r", MemoryKind::Reflection);
    let (broken, _broken_dir) = db();
    let broken_id = seed(&broken, "r", MemoryKind::Reflection);
    broken
        .execute_batch("DROP TABLE namespace_meta;")
        .expect("break the namespace governance table");
    let long = "x".repeat(1025);
    let db_text = ai_memory::mcp::error_text::DB_ERROR_TEXT;
    for (c, rid, name, desc, needle) in [
        (&conn, id.as_str(), "BadName", "d", "spec \u{a7}3.1"),
        (&conn, id.as_str(), "good-name", long.as_str(), "1024"),
        (
            &conn,
            "absent-id",
            "good-name",
            "d",
            "reflection not found: absent-id",
        ),
        (&broken, broken_id.as_str(), "good-name", "d", db_text),
    ] {
        let params = json!({
            "reflection_id": rid, "skill_name": name, "skill_description": desc,
            "agent_id": CALLER
        });
        let wire = ai_memory::mcp::handle_skill_promote_from_reflection(c, &params, None)
            .expect_err("MCP refused");
        let http_err = ai_memory::mcp::handle_skill_promote_for_caller_for_test(
            c,
            &params,
            None,
            CALLER,
            Some(CALLER),
            &ai_memory::identity::object_owner::MutationPrincipal::Granted,
        )
        .expect_err("HTTP refused");
        let body = promote_error_message(http_err);
        assert_eq!(body, wire, "HTTP and MCP text diverge for {name}");
        assert!(body.contains(needle), "{needle} missing from {body}");
    }
}

/// Pin 3: the 404 follows the type, not the Display text.
#[test]
fn issue_4622_reworded_display_keeps_404() {
    let err =
        anyhow::Error::new(ReflectionNotFound::new("x")).context("a wholly different wording");
    assert!(
        !err.to_string().contains("not found"),
        "the output must not contain the forbidden text"
    );
    assert_eq!(promote_error_status(&err), StatusCode::NOT_FOUND);
}

/// Pin 5: a missing or hidden source member still answers 404.
#[test]
fn issue_4622_missing_source_member_is_404() {
    let (conn, _dir) = db();
    let id = seed(&conn, "r", MemoryKind::Reflection);
    conn.pragma_update(None, "foreign_keys", false)
        .expect("foreign keys off");
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
         VALUES (?1, ?2, 'reflects_on', ?3)",
        rusqlite::params![
            id,
            uuid::Uuid::new_v4().to_string(),
            chrono::Utc::now().to_rfc3339()
        ],
    )
    .expect("dangling source edge");
    let err = promote(&conn, &id, "good-name").expect_err("missing source");
    assert_eq!(err.to_string(), format!("reflection not found: {id}"));
    assert_eq!(promote_error_status(&err), StatusCode::NOT_FOUND);
}

/// Pin 6: the typed root maps to `Refused`, never `NotFound`.
#[test]
fn issue_4622_mapping_to_refused_is_pinned() {
    let mapped = MemoryError::from(anyhow::Error::new(ReflectionNotFound::new("z")));
    assert!(matches!(&mapped, MemoryError::Refused(m) if m == "reflection not found: z"));
    assert_eq!(mapped.code(), "REFUSED");
}

/// #10142 / #10178 / #10182 — `SealedExportRefused` (bare or wrapped in
/// anyhow context) maps to `409 Conflict` by typed root, never `400`, and
/// preserves the exact `SEALED_EXPORT_REFUSED` wire text with zero leak.
#[test]
fn issue_10142_sealed_export_refused_maps_to_409_conflict_and_exact_text() {
    let sealed = ai_memory::export_sealed::SealedExportRefused {
        table: ai_memory::export_sealed::tables::MEMORIES,
        count: 1,
        first_id: "mem-sealed-10142".to_string(),
    };
    let expected_text = sealed.to_string();
    let bare = anyhow::Error::new(sealed.clone());
    assert_eq!(promote_error_status(&bare), StatusCode::CONFLICT);
    assert_eq!(promote_error_message(bare), expected_text);

    let wrapped = anyhow::Error::new(sealed).context("outer promote context");
    assert_eq!(promote_error_status(&wrapped), StatusCode::CONFLICT);
    assert_eq!(promote_error_message(wrapped), expected_text);
}
