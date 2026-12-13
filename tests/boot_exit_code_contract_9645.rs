// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9645 — `ai-memory boot` exit-code contract vs `docs/CLI_REFERENCE.md`:
//! - A DB query/fetch error after opening the DB maps cleanly to the
//!   `WarnDbUnavailable` header and exits `0` (or silent exit `0` under
//!   `--quiet`), never wedging an agent's first turn.
//! - An invalid CLI argument (`--format bogus`) exits `1`.

#![allow(clippy::missing_panics_doc)]

use assert_cmd::Command;
use serde_json::Value;
use std::path::Path;
use tempfile::TempDir;

fn scratch_dir() -> TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs")
        .join("boot-exit-code-9645");
    std::fs::create_dir_all(&root).expect("create scratch root");
    tempfile::tempdir_in(&root).expect("tempdir in scratch root")
}

#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn ai_memory(db: &Path) -> Command {
    let mut cmd = Command::cargo_bin("ai-memory").expect("cargo bin ai-memory");
    cmd.env(
        ai_memory::identity::test_key_dir::TEST_WITNESS_GUARD_ENV,
        "1",
    )
    .env("AI_MEMORY_NO_CONFIG", "1")
    .env("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "0")
    .args(["--db", db.to_str().expect("utf8 db path")]);
    cmd
}

/// Create a valid schema-stamped DB with a memory whose `tags` column is
/// corrupted to a BLOB (`X'00'`), so `open_existing_read_only`,
/// `read_schema_version`, and `count_live_memories` succeed while
/// `fetch_boot_memories` fails inside `row_to_memory` with a SQLite type error.
fn seed_db_with_broken_memories_table(db_path: &Path) {
    let conn = ai_memory::db::open(db_path).expect("open fresh db");
    let now = chrono::Utc::now().to_rfc3339();
    let mem = ai_memory::models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: ai_memory::models::Tier::Long,
        namespace: "ns-9645".to_string(),
        title: "corrupt-row-9645".to_string(),
        content: "content".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 0,
        memory_kind: ai_memory::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ai_memory::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: ai_memory::models::LifecycleState::Open,
    };
    let id = ai_memory::db::insert(&conn, &mem).expect("insert memory");
    let changed = conn
        .execute(
            "UPDATE memories SET tags = X'00' WHERE id = ?1",
            rusqlite::params![&id],
        )
        .expect("corrupt tags to trigger fetch error");
    assert_eq!(changed, 1);
}

/// #9645 RED-FIRST: when `fetch_boot_memories` errors after DB open, `boot`
/// must exit `0` and emit the `warn-db-unavailable` header (never exit `1`).
#[test]
fn boot_fetch_error_exits_zero_with_warn_db_unavailable_header_9645() {
    let tmp = scratch_dir();
    let db = tmp.path().join("broken-fetch.db");
    seed_db_with_broken_memories_table(&db);

    let out = ai_memory(&db)
        .args(["boot", "--namespace", "ns-9645", "--format", "json"])
        .output()
        .expect("run ai-memory boot");

    assert_eq!(
        out.status.code(),
        Some(0),
        "boot must exit 0 on fetch error; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("expected JSON warn header, got {stdout:?} ({e})"));
    assert_eq!(
        parsed["status"].as_str(),
        Some("warn"),
        "expected warn status header, got {parsed}"
    );
    assert!(
        parsed["note"]
            .as_str()
            .is_some_and(|n| n.contains("db unavailable at")),
        "expected WarnDbUnavailable note, got {parsed}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("ai-memory boot:"),
        "expected diagnostic on stderr, got {stderr:?}"
    );
}

/// #9645 RED-FIRST: under `--quiet`, a fetch error exits `0` with empty stdout.
#[test]
fn boot_fetch_error_quiet_exits_zero_with_empty_stdout_9645() {
    let tmp = scratch_dir();
    let db = tmp.path().join("broken-fetch-quiet.db");
    seed_db_with_broken_memories_table(&db);

    let out = ai_memory(&db)
        .args(["boot", "--namespace", "ns-9645", "--quiet"])
        .output()
        .expect("run ai-memory boot --quiet");

    assert_eq!(
        out.status.code(),
        Some(0),
        "boot --quiet must exit 0 on fetch error; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stdout.is_empty(),
        "boot --quiet must emit empty stdout on fetch error, got {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// #9645: invalid `--format` is a bad CLI argument and exits `1` (documented
/// explicitly in `docs/CLI_REFERENCE.md`).
#[test]
fn boot_invalid_format_exits_one_9645() {
    let tmp = scratch_dir();
    let db = tmp.path().join("valid.db");
    let _conn = ai_memory::db::open(&db).expect("open valid db");

    let out = ai_memory(&db)
        .args(["boot", "--format", "not-a-real-format"])
        .output()
        .expect("run ai-memory boot --format not-a-real-format");

    assert_eq!(
        out.status.code(),
        Some(1),
        "invalid --format must exit 1; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown --format value"),
        "expected exact format error on stderr, got {stderr:?}"
    );
}
