// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated from `ai_memory::storage::migrations::migrations_tests::recent_ladder_tests`
//! (#10749 Phase 3C A13).

use rusqlite::{Connection, params};

fn current_version(conn: &Connection) -> i64 {
    conn.query_row("SELECT version FROM schema_version LIMIT 1", [], |r| {
        r.get(0)
    })
    .unwrap()
}

fn fresh_db_via_migrate() -> Connection {
    ai_memory::db::open(std::path::Path::new(":memory:")).expect("open migrated db")
}

#[test]
fn v98_aliases_live_and_archived_legacy_messages_3401() {
    // #3517 — this test asserts an EXPLICIT-caller path, but the handler
    // resolves the caller from `AI_MEMORY_AGENT_ID` FIRST. Pin the unset
    // posture on the current thread via `AgentIdOverride::unset()` so sibling
    // tests in `it_sqlite_mcp` neither interfere nor race on process-global
    // `environ`.
    let _agent_id_guard = ai_memory::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_db_via_migrate();
    for (id, namespace) in [
        ("legacy-live", "_messages/ai:bob"),
        ("ordinary-live", "project/notes"),
        ("legacy-archive", "_messages/ai:carol"),
    ] {
        conn.execute(
            "INSERT INTO memories
             (id, tier, namespace, title, content, tags, priority, confidence,
              source, access_count, created_at, updated_at, metadata)
             VALUES (?1, 'short', ?2, ?1, 'payload', '[]', 5, 1.0,
                     'test', 0, '2026-09-02T00:00:00Z',
                     '2026-09-02T00:00:00Z', '{}')",
            params![id, namespace],
        )
        .unwrap();
    }
    ai_memory::storage::archive_memory(&conn, "legacy-archive", Some("test")).unwrap();

    let snapshot = |table: &str| {
        let mut statement = conn
            .prepare(&format!("SELECT * FROM {table} ORDER BY id"))
            .unwrap();
        let columns = statement.column_count();
        statement
            .query_map([], |row| {
                (0..columns)
                    .map(|column| row.get::<_, rusqlite::types::Value>(column))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    let live_before = snapshot("memories");
    let archived_before = snapshot("archived_memories");
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute("INSERT INTO schema_version (version) VALUES (97)", [])
        .unwrap();
    ai_memory::storage::migrations::migrate_v98_for_test(&conn).unwrap();

    ai_memory::storage::migrations::migrate_v98_for_test(&conn).unwrap();
    assert_eq!(snapshot("memories"), live_before);
    assert_eq!(snapshot("archived_memories"), archived_before);
    let aliases: i64 = conn
        .query_row("SELECT COUNT(*) FROM inbox_namespace_aliases", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(aliases, 1);
    let inbox = ai_memory::mcp::handle_inbox(
        &conn,
        &serde_json::json!({"agent_id": "ai:bob"}),
        None,
        Some("ai:bob"),
    )
    .unwrap();
    assert_eq!(inbox["messages"][0]["id"], "legacy-live");
    assert_eq!(inbox["messages"][0]["namespace"], "_inbox/ai:bob");
    let archives =
        ai_memory::storage::list_archived(&conn, Some("_inbox/ai:carol"), 10, 0).unwrap();
    assert_eq!(archives[0]["id"], "legacy-archive");
    // v99 (#3655) moved the tip: this test exercises the v98 rung, whose
    // stamp is the literal 98 (the ladder continues to the tip on open).
    assert_eq!(current_version(&conn), 98);
}
