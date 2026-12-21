// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for [`super`] (`#10749` Phase 3B split of `src/recover/mod.rs`).

use super::*;
use std::io::Write;

const USER_LINE_1: &str = r#"{"timestamp":"2026-05-28T12:00:00Z","type":"user","message":{"content":[{"type":"text","text":"operator directive one"}]}}"#;
const USER_LINE_2: &str = r#"{"timestamp":"2026-05-28T12:01:00Z","type":"user","message":{"content":[{"type":"text","text":"operator directive two"}]}}"#;
const USER_LINE_3: &str = r#"{"timestamp":"2026-05-28T12:02:00Z","type":"user","message":{"content":[{"type":"text","text":"operator directive three"}]}}"#;

/// In-tree scratch root honoring the project no-`/tmp` HARD RULE.
/// Tempdirs land under the repo's gitignored `.local-runs/`, never
/// on a tmpfs path.
fn fresh_dir() -> tempfile::TempDir {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".local-runs")
        .join("issue-1389-recover-unit-test");
    std::fs::create_dir_all(&root).ok();
    tempfile::tempdir_in(&root).expect("tempdir under .local-runs")
}

fn write_transcript(dir: &Path, lines: &[&str]) -> PathBuf {
    let p = dir.join("session.jsonl");
    let mut f = std::fs::File::create(&p).unwrap();
    for l in lines {
        writeln!(f, "{l}").unwrap();
    }
    f.flush().unwrap();
    p
}

fn base_opts(transcript: PathBuf, agent_id: &str) -> RecoverOpts {
    RecoverOpts {
        host: HostKind::ClaudeCode,
        transcript_override: Some(transcript),
        since_iso: None,
        namespace: Some("test-recover".to_string()),
        limit: DEFAULT_RECOVER_LIMIT,
        dry_run: false,
        quiet: false,
        agent_id: agent_id.to_string(),
        bypass_fast_path: false,
    }
}

#[test]
fn gap_path_writes_one_memory_per_turn() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let transcript = write_transcript(dir.path(), &[USER_LINE_1, USER_LINE_2]);
    let report = recover_from_transcript(&db, &base_opts(transcript, "ai:test:gap")).unwrap();
    assert!(!report.fast_path_hit);
    assert_eq!(report.lines_total, 2);
    assert_eq!(report.lines_atomised, 2);
    assert_eq!(report.memories_created.len(), 2);
    assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
}

#[test]
fn rerun_dedups_already_recovered_turns() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let transcript = write_transcript(dir.path(), &[USER_LINE_1, USER_LINE_2]);
    let opts = base_opts(transcript, "ai:test:dedup");
    let first = recover_from_transcript(&db, &opts).unwrap();
    assert_eq!(first.lines_atomised, 2);
    let second = recover_from_transcript(&db, &opts).unwrap();
    // Same transcript content -> every line dedup-skipped, nothing new.
    assert_eq!(second.lines_atomised, 0);
    assert_eq!(second.lines_skipped_dedup, 2);
    assert!(second.memories_created.is_empty());
}

/// #1693 — the SAL store path (`recover_from_transcript_store`) recovers
/// turns through `MemoryStore::recover_turn_idempotent` and is idempotent
/// on re-run, identically to the sqlite `recover_from_transcript` path.
/// Covers the async store entry on the `SqliteStore` adapter (which
/// delegates to the same SSOT the postgres adapter mirrors).
#[cfg(feature = "sal")]
#[tokio::test]
async fn store_path_recovers_and_dedups_sqlite() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let transcript = write_transcript(dir.path(), &[USER_LINE_1, USER_LINE_2]);
    let store = crate::store::sqlite::SqliteStore::open(&db).expect("open store");
    let opts = base_opts(transcript, "ai:test:store");

    let first = recover_from_transcript_store(&store, &opts).await.unwrap();
    assert_eq!(first.lines_atomised, 2, "errors: {:?}", first.errors);
    assert_eq!(first.memories_created.len(), 2);

    // Re-run → every line dedup-skipped (idempotent), nothing new.
    let second = recover_from_transcript_store(&store, &opts).await.unwrap();
    assert_eq!(second.lines_atomised, 0);
    assert_eq!(second.lines_skipped_dedup, 2);
    assert!(second.memories_created.is_empty());
}

/// #2130 — the SAL/pg twin `recover_from_transcript_store` must honor
/// `RecoverOpts.bypass_fast_path` identically to the sqlite twin
/// `recover_from_transcript` (the #2126 fix). Without the guard the
/// store twin silently fast-path-skips a limit-tail when the L3 poll
/// watcher sets `bypass_fast_path = true`, re-opening the #2126
/// tail-loss on the postgres path. Exercised via `SqliteStore`: the
/// guard lives in the backend-blind `recover_from_transcript_store`,
/// so this covers the exact code path the postgres adapter also runs;
/// the live-`PostgresStore` path is covered by the CI postgres feature
/// gate (`AI_MEMORY_TEST_POSTGRES_URL`). Cross-backend parity fix.
#[cfg(feature = "sal")]
#[tokio::test]
async fn store_path_honors_bypass_fast_path_2130() {
    use crate::models::{Memory, MemoryKind, Tier};
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let transcript = write_transcript(dir.path(), &[USER_LINE_1]);
    let store = crate::store::sqlite::SqliteStore::open(&db).expect("open store");

    // Seed a memory for this agent with a far-future created_at so the
    // watermark exceeds the transcript mtime (the fast-path trigger).
    {
        let conn = crate::storage::open(&db).unwrap();
        let mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "test-recover".to_string(),
            title: "watermark seed".to_string(),
            content: "seed".to_string(),
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            metadata: serde_json::json!({"agent_id": "ai:test:2130"}),
            created_at: "2999-01-01T00:00:00Z".to_string(),
            updated_at: "2999-01-01T00:00:00Z".to_string(),
            memory_kind: MemoryKind::Observation,
            ..Memory::default()
        };
        crate::storage::insert(&conn, &mem).unwrap();
    }

    // Control: default opts (bypass_fast_path = false) → the watermark
    // short-circuit fires and the tail is skipped (proves the seed is
    // an effective fast-path trigger).
    let mut opts = base_opts(transcript, "ai:test:2130");
    let control = recover_from_transcript_store(&store, &opts).await.unwrap();
    assert!(
        control.fast_path_hit,
        "control: expected fast-path short-circuit"
    );
    assert_eq!(control.lines_atomised, 0);

    // Fix: bypass_fast_path = true → the watermark is IGNORED and the
    // limit-tail is processed (no #2126-class tail-loss on the SAL/pg
    // twin; parity with the sqlite twin's #2126 fix).
    opts.bypass_fast_path = true;
    let bypassed = recover_from_transcript_store(&store, &opts).await.unwrap();
    assert!(
        !bypassed.fast_path_hit,
        "bypass_fast_path must skip the watermark short-circuit (#2130)"
    );
    assert_eq!(
        bypassed.lines_atomised, 1,
        "bypassed tail must be captured, not dropped: {:?}",
        bypassed.errors
    );
    assert_eq!(bypassed.memories_created.len(), 1);
}

#[test]
fn limit_caps_atomised_lines() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let transcript = write_transcript(dir.path(), &[USER_LINE_1, USER_LINE_2, USER_LINE_3]);
    let mut opts = base_opts(transcript, "ai:test:limit");
    opts.limit = 2;
    let report = recover_from_transcript(&db, &opts).unwrap();
    assert_eq!(report.lines_atomised, 2);
    assert_eq!(report.lines_skipped_limit, 1);
}

#[test]
fn dry_run_persists_nothing() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let transcript = write_transcript(dir.path(), &[USER_LINE_1, USER_LINE_2]);
    let mut opts = base_opts(transcript, "ai:test:dry");
    opts.dry_run = true;
    let report = recover_from_transcript(&db, &opts).unwrap();
    assert_eq!(report.lines_atomised, 2, "would-be writes are counted");
    assert!(report.memories_created.is_empty());
    let conn = crate::storage::open(&db).unwrap();
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM transcript_line_dedup", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(n, 0, "dry-run must not write dedup rows");
}

#[test]
fn fast_path_short_circuits_when_watermark_newer_than_mtime() {
    use crate::models::{Memory, MemoryKind, Tier};
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let transcript = write_transcript(dir.path(), &[USER_LINE_1]);
    // Seed a memory for this agent with a far-future created_at so
    // the watermark exceeds the transcript mtime.
    {
        let conn = crate::storage::open(&db).unwrap();
        let mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "test-recover".to_string(),
            title: "watermark seed".to_string(),
            content: "seed".to_string(),
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            metadata: serde_json::json!({"agent_id": "ai:test:fast"}),
            created_at: "2999-01-01T00:00:00Z".to_string(),
            updated_at: "2999-01-01T00:00:00Z".to_string(),
            memory_kind: MemoryKind::Observation,
            ..Memory::default()
        };
        crate::storage::insert(&conn, &mem).unwrap();
    }
    let report = recover_from_transcript(&db, &base_opts(transcript, "ai:test:fast")).unwrap();
    assert!(report.fast_path_hit, "expected fast-path short-circuit");
    assert_eq!(report.lines_atomised, 0);
}

/// #1573 — the same turn re-serialized by the host with different
/// whitespace and JSON key order MUST dedup. Pre-fix the dedup key
/// was the raw-line sha256, so any byte-level re-serialization
/// re-atomised the turn into a duplicate memory.
#[test]
fn reserialized_turn_different_whitespace_key_order_dedups_1573() {
    // Semantically identical to USER_LINE_1 (same sessionId-less
    // shape, same timestamp/role/content) but with reordered keys
    // and extra whitespace — different raw bytes, same turn.
    const USER_LINE_1_RESERIALIZED: &str = r#"{ "type": "user",  "message": {"content": [ {"text": "operator directive one", "type": "text"} ]}, "timestamp": "2026-05-28T12:00:00Z" }"#;

    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let t1 = write_transcript(dir.path(), &[USER_LINE_1]);
    let first = recover_from_transcript(&db, &base_opts(t1, "ai:test:reser")).unwrap();
    assert_eq!(first.lines_atomised, 1);

    // Same turn, re-serialized. Must be a dedup skip, not a new memory.
    let p2 = dir.path().join("session-reserialized.jsonl");
    std::fs::write(&p2, format!("{USER_LINE_1_RESERIALIZED}\n")).unwrap();
    let second = recover_from_transcript(&db, &base_opts(p2, "ai:test:reser")).unwrap();
    assert_eq!(
        second.lines_atomised, 0,
        "re-serialized turn must not re-atomise: {second:?}"
    );
    assert_eq!(second.lines_skipped_dedup, 1);
    assert!(second.memories_created.is_empty());
}

/// #1573 — `(host_session_id, host_turn_index)` is the canonical
/// dedup key when the host provides both (parity with the L4
/// `memory_capture_turn` idempotency contract), and rows written
/// by pre-#1573 recoveries (raw-line sha256) still dedup.
#[test]
fn session_turn_composite_key_and_raw_sha_backcompat_dedup_1573() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let conn = crate::storage::open(&db).unwrap();

    let turn = parsers::ParsedTurn {
        timestamp_iso: "2026-05-28T12:00:00Z".to_string(),
        role: parsers::TurnRole::User,
        content_text: "operator directive one".to_string(),
        tool_calls: vec![],
        line_sha256_hex: "aa".repeat(32),
        host_session_id: Some("sess-1573".to_string()),
        host_turn_index: Some(3),
    };
    let raw_sha = hex::decode(&turn.line_sha256_hex).unwrap();
    let norm_sha = hex::decode(turn.normalized_sha256_hex()).unwrap();

    // Nothing recorded yet — no hit on any key.
    assert!(find_existing_dedup(&conn, &turn, &raw_sha, &norm_sha).is_none());

    // An L4-style row for the same (session, turn) under a DIFFERENT
    // sha (the L4 payload hash) — the composite key must hit.
    conn.execute(
        "INSERT INTO transcript_line_dedup \
         (sha256, memory_id, host_kind, transcript_path, \
          host_session_id, host_turn_index, recovered_at) \
         VALUES (?1, 'mem-l4', 'claude-code', NULL, 'sess-1573', 3, 0)",
        rusqlite::params![vec![0x01_u8; 32]],
    )
    .unwrap();
    assert_eq!(
        find_existing_dedup(&conn, &turn, &raw_sha, &norm_sha).as_deref(),
        Some("mem-l4"),
        "composite (host_session_id, host_turn_index) key must dedup"
    );

    // A different turn index of the same session must NOT hit.
    let other = parsers::ParsedTurn {
        host_turn_index: Some(4),
        content_text: "operator directive two".to_string(),
        ..turn.clone()
    };
    let other_norm = hex::decode(other.normalized_sha256_hex()).unwrap();
    assert!(find_existing_dedup(&conn, &other, &raw_sha, &other_norm).is_none());

    // Back-compat: a pre-#1573 row keyed on the RAW line sha (NULL
    // session columns) must still dedup the same turn.
    let legacy = parsers::ParsedTurn {
        host_session_id: None,
        host_turn_index: None,
        ..turn.clone()
    };
    conn.execute(
        "INSERT INTO transcript_line_dedup \
         (sha256, memory_id, host_kind, transcript_path, \
          host_session_id, host_turn_index, recovered_at) \
         VALUES (?1, 'mem-legacy', 'claude-code', NULL, NULL, NULL, 0)",
        rusqlite::params![&raw_sha],
    )
    .unwrap();
    let legacy_norm = hex::decode(legacy.normalized_sha256_hex()).unwrap();
    assert_eq!(
        find_existing_dedup(&conn, &legacy, &raw_sha, &legacy_norm).as_deref(),
        Some("mem-legacy"),
        "pre-#1573 raw-line sha rows must keep deduping"
    );
}

#[test]
fn missing_transcript_is_graceful() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let missing = dir.path().join("does-not-exist.jsonl");
    let report = recover_from_transcript(&db, &base_opts(missing, "ai:test:missing")).unwrap();
    // Parse fails gracefully -> error recorded, no panic, no writes.
    assert_eq!(report.lines_atomised, 0);
    assert!(!report.errors.is_empty());
}

// Coverage uplift (2026-06-12): timer Default, opts constructor,
// error Display arms, db-open failure, cwd-resolve (no override),
// and tool-call-only content in write_recovered_turn.

#[test]
fn recover_timer_default_and_phase_lap() {
    let mut t = RecoverTimer::default();
    let _ = t.phase_lap();
    let _ = t.overall_ms();
}

#[test]
fn recover_report_new_initializes_host_and_schema() {
    let r = RecoverReport::new(HostKind::Codex, 57);
    assert_eq!(r.host_kind, HostKind::Codex);
    assert_eq!(r.schema_version_at_run, 57);
    assert!(!r.fast_path_hit);
}

#[test]
fn for_session_start_hook_defaults() {
    let opts = RecoverOpts::for_session_start_hook(HostKind::ClaudeCode, "ai:hook".to_string());
    assert_eq!(opts.host, HostKind::ClaudeCode);
    assert_eq!(opts.agent_id, "ai:hook");
    assert_eq!(opts.limit, DEFAULT_RECOVER_LIMIT);
    assert!(opts.quiet);
    assert!(!opts.dry_run);
    assert!(opts.transcript_override.is_none());
    assert!(opts.since_iso.is_none());
    assert!(opts.namespace.is_none());
}

#[test]
fn recover_error_display_arms() {
    assert_eq!(
        RecoverError::DbOpen("boom".to_string()).to_string(),
        "recover: db open failed: boom"
    );
    assert_eq!(
        RecoverError::InvalidOpts("bad".to_string()).to_string(),
        "recover: invalid opts: bad"
    );
    let e = RecoverError::DbOpen("x".to_string());
    let _: &dyn std::error::Error = &e;
    assert!(format!("{e:?}").contains("DbOpen"));
}

#[test]
fn db_open_failure_returns_db_open_error() {
    let dir = fresh_dir();
    let file_as_parent = dir.path().join("not-a-dir");
    std::fs::write(&file_as_parent, b"x").unwrap();
    let bad_db = file_as_parent.join("child.db");
    let transcript = write_transcript(dir.path(), &[USER_LINE_1]);
    let err =
        recover_from_transcript(&bad_db, &base_opts(transcript, "ai:test:dberr")).unwrap_err();
    assert!(matches!(err, RecoverError::DbOpen(_)), "got {err:?}");
}

#[test]
fn no_transcript_override_resolves_via_cwd_and_returns_none_gracefully() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let opts = RecoverOpts {
        host: HostKind::ClaudeCode,
        transcript_override: None,
        since_iso: None,
        namespace: Some("test-recover".to_string()),
        limit: DEFAULT_RECOVER_LIMIT,
        dry_run: false,
        quiet: false,
        agent_id: "ai:test:cwd".to_string(),
        bypass_fast_path: false,
    };
    let report = recover_from_transcript(&db, &opts).unwrap();
    assert!(report.errors.is_empty() || report.transcript_path.is_some());
}

#[test]
fn tool_call_only_turn_produces_tool_calls_content() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let tool_only = r#"{"timestamp":"2026-05-28T13:00:00Z","type":"assistant","message":{"content":[{"type":"tool_use","name":"Bash","input":{"command":"ls"}}]}}"#;
    let transcript = write_transcript(dir.path(), &[tool_only]);
    let report = recover_from_transcript(&db, &base_opts(transcript, "ai:test:toolonly")).unwrap();
    assert_eq!(report.lines_atomised, 1, "errors: {:?}", report.errors);
    let conn = crate::storage::open(&db).unwrap();
    let content: String = conn
        .query_row(
            "SELECT content FROM memories WHERE id = ?1",
            rusqlite::params![&report.memories_created[0]],
            |r| r.get(0),
        )
        .unwrap();
    assert!(content.starts_with("[tool calls]"), "got: {content}");
    assert!(content.contains("Bash"));
}

#[test]
fn quiet_mode_truncates_memory_id_preview() {
    let dir = fresh_dir();
    let db = dir.path().join("mem.db");
    let lines: Vec<String> = (0..(QUIET_MEMORY_ID_PREVIEW_CAP + 5))
        .map(|i| {
            format!(
                r#"{{"timestamp":"2026-05-28T12:{:02}:00Z","type":"user","message":{{"content":[{{"type":"text","text":"directive {i}"}}]}}}}"#,
                i % 60
            )
        })
        .collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let transcript = write_transcript(dir.path(), &refs);
    let mut opts = base_opts(transcript, "ai:test:quiet");
    opts.quiet = true;
    let report = recover_from_transcript(&db, &opts).unwrap();
    assert!(usize::try_from(report.lines_atomised).unwrap() > QUIET_MEMORY_ID_PREVIEW_CAP);
    assert_eq!(
        report.memories_created.len(),
        QUIET_MEMORY_ID_PREVIEW_CAP,
        "quiet mode must cap the echoed id list"
    );
}
