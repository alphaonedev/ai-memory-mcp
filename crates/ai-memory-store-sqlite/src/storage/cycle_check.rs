// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite adapter for `ai_memory_core::kg::cycle_check` (`#10830` `ARCH-07`).
//!
//! Keeps `rusqlite` out of L0 `ai-memory-core` while preserving the exact
//! `would_create_reflection_cycle(conn, ...)` helper for SQLite callers.

use ai_memory_core::kg::cycle_check::{CycleCheckResult, would_create_reflection_cycle_with};
use rusqlite::{Connection, params};

/// Walk `reflects_on` edges forward from `target_id`, bounded by `max_depth`
/// hops, against a SQLite [`Connection`].
///
/// # Errors
///
/// Propagates SQLite query errors (fail-closed per `#1090`).
pub fn would_create_reflection_cycle(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
    max_depth: u32,
) -> rusqlite::Result<CycleCheckResult> {
    would_create_reflection_cycle_with(source_id, target_id, max_depth, &mut |node| {
        forward_neighbors(conn, node)
    })
}

fn forward_neighbors(conn: &Connection, node: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare_cached(
        "SELECT target_id FROM memory_links \
         WHERE source_id = ?1 AND relation = 'reflects_on'",
    )?;
    let rows = stmt.query_map(params![node], |row| row.get(0))?;
    rows.collect()
}

#[cfg(test)]
mod visibility_sql_predicate_tests {
    use ai_memory_core::visibility::{
        SQL_AND_NOT_SUBSTRATE, SQL_IS_SUBSTRATE, is_substrate_namespace,
    };

    const CORPUS: &[&str] = &[
        "_curator/reports",
        "_curator/reports/daily",
        "_curator/rollback",
        "_messages/ai:carol",
        "_inbox/ai:carol",
        "_subscriptions/ai:carol",
        "_standard:proj",
        "_agents",
        "_agent_sessions",
        "_standards",
        "Xcurator/reports",
        "acurator/reports",
        "_curator",
        "_agentsx",
        "_shared/alice->bob",
        "proj/notes",
        "team/_messages",
        "global",
    ];

    #[test]
    fn the_sql_predicate_matches_the_rust_predicate_row_for_row() {
        let conn = rusqlite::Connection::open_in_memory().expect("in-memory db");
        conn.execute("CREATE TABLE memories (namespace TEXT NOT NULL)", [])
            .expect("create");
        for ns in CORPUS {
            conn.execute("INSERT INTO memories (namespace) VALUES (?1)", [ns])
                .expect("insert");
        }

        let mut stmt = conn
            .prepare(&format!(
                "SELECT namespace FROM memories WHERE {} ORDER BY namespace",
                *SQL_IS_SUBSTRATE
            ))
            .expect("prepare match");
        let sql_matched: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .expect("query")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("collect");

        let mut rust_matched: Vec<String> = CORPUS
            .iter()
            .filter(|ns| is_substrate_namespace(ns))
            .map(|ns| (*ns).to_string())
            .collect();
        rust_matched.sort();

        assert_eq!(
            sql_matched, rust_matched,
            "#3345: the SQL and Rust forms of the substrate posture must not drift"
        );
        assert!(
            !sql_matched.iter().any(|ns| ns == "Xcurator/reports"),
            "#3345: `_` must not behave as a LIKE wildcard"
        );
    }

    #[test]
    fn the_exclusion_fragment_is_the_exact_complement() {
        let conn = rusqlite::Connection::open_in_memory().expect("in-memory db");
        conn.execute("CREATE TABLE memories (namespace TEXT NOT NULL)", [])
            .expect("create");
        for ns in CORPUS {
            conn.execute("INSERT INTO memories (namespace) VALUES (?1)", [ns])
                .expect("insert");
        }
        let kept: i64 = conn
            .query_row(
                &format!(
                    "SELECT COUNT(*) FROM memories WHERE 1 = 1{}",
                    *SQL_AND_NOT_SUBSTRATE
                ),
                [],
                |r| r.get(0),
            )
            .expect("count");
        let expected = i64::try_from(
            CORPUS
                .iter()
                .filter(|ns| !is_substrate_namespace(ns))
                .count(),
        )
        .expect("fits i64");
        assert_eq!(
            kept, expected,
            "#3345: the exclusion fragment must keep exactly the non-substrate rows"
        );
    }
}
