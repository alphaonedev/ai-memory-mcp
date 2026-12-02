// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #10382 — a self-test for every check of the SQLite corpus seed
//! ([`crate::restore_seed::seed_node_local`]): each refusal is provoked on an
//! in-memory database and asserted by its exact panic text, and the intact
//! seed is checked row by row against values written out here.
//!
//! Included with `#[path]` by the SQLite binary only (the seed is SQLite only).

use std::fmt::Write as _;

use rusqlite::Connection;

use crate::restore_harness_selftest::panic_message;
use crate::restore_seed::{NODE_LOCAL_TABLES, SEED_ROWS, generated_value, seed_node_local};

/// The two live memory ids the seed points its `memories` foreign keys at.
const LIVE: [&str; 2] = ["mem-0", "mem-1"];

/// The fixture schema: every node-local table with one TEXT column, except
/// the three that exercise the foreign-key and override branches.
fn fixture() -> Connection {
    let conn = Connection::open_in_memory().expect("open an in-memory database");
    let mut sql = String::from("CREATE TABLE memories (id TEXT PRIMARY KEY);");
    for id in LIVE {
        write!(sql, "INSERT INTO memories (id) VALUES ('{id}');").expect("write to a String");
    }
    for table in NODE_LOCAL_TABLES {
        let columns = match *table {
            "a2a_tasks" => "v TEXT PRIMARY KEY, n INTEGER, parent TEXT REFERENCES a2a_tasks(v)",
            "a2a_task_memories" => {
                "task TEXT REFERENCES a2a_tasks(v), memory_id TEXT REFERENCES memories(id)"
            }
            "embed_skip" => "reason TEXT",
            _ => "v TEXT",
        };
        write!(sql, "CREATE TABLE \"{table}\" ({columns});").expect("write to a String");
    }
    conn.execute_batch(&sql).expect("create the fixture schema");
    conn
}

fn live() -> Vec<String> {
    LIVE.iter().map(ToString::to_string).collect()
}

/// Every row of `table` as rendered text, in rowid order.
fn rows(conn: &Connection, table: &str) -> Vec<Vec<String>> {
    let mut stmt = conn
        .prepare(&format!("SELECT * FROM \"{table}\" ORDER BY rowid"))
        .expect("prepare the row read");
    let width = stmt.column_count();
    stmt.query_map([], |r| {
        (0..width)
            .map(|i| {
                Ok(match r.get_ref(i)? {
                    rusqlite::types::ValueRef::Null => "NULL".to_string(),
                    rusqlite::types::ValueRef::Integer(n) => format!("INTEGER {n}"),
                    rusqlite::types::ValueRef::Text(t) => {
                        format!("TEXT {}", String::from_utf8_lossy(t))
                    }
                    other => format!("{other:?}"),
                })
            })
            .collect()
    })
    .expect("query the rows")
    .collect::<Result<_, _>>()
    .expect("read the rows")
}

#[test]
fn the_seed_writes_its_written_out_rows_10382() {
    let conn = fixture();
    seed_node_local(&conn, &live());
    for table in NODE_LOCAL_TABLES {
        assert_eq!(rows(&conn, table).len(), SEED_ROWS, "{table}: rows seeded");
    }
    assert_eq!(
        rows(&conn, "a2a_tasks"),
        [
            ["TEXT a2a_tasks.v#0", "INTEGER 0", "NULL"],
            ["TEXT a2a_tasks.v#1", "INTEGER 1", "TEXT a2a_tasks.v#0"],
        ],
        "a self reference is NULL on row 0 and names row 0 after"
    );
    assert_eq!(
        rows(&conn, "a2a_task_memories"),
        [
            ["TEXT a2a_tasks.v#0", "TEXT mem-0"],
            ["TEXT a2a_tasks.v#1", "TEXT mem-1"],
        ],
        "a parent key holds the parent's value; a memories key the live id"
    );
    assert_eq!(
        rows(&conn, "embed_skip"),
        [["TEXT undecryptable"], ["TEXT oversize"]],
        "an override replaces the generated value"
    );
}

#[test]
fn the_seed_refuses_fewer_live_memories_than_rows_10382() {
    let conn = fixture();
    let one = vec![LIVE[0].to_string()];
    assert_eq!(
        panic_message(|| seed_node_local(&conn, &one)).as_deref(),
        Some("need 2 live memories")
    );
    assert_eq!(
        rows(&conn, NODE_LOCAL_TABLES[0]).len(),
        0,
        "nothing is written"
    );
}

#[test]
fn the_seed_refuses_a_table_missing_from_the_live_schema_10382() {
    let conn = Connection::open_in_memory().expect("open an in-memory database");
    assert_eq!(
        panic_message(|| seed_node_local(&conn, &live())).as_deref(),
        Some("a2a_tasks: no columns in the live schema")
    );
}

#[test]
fn the_seed_refuses_a_row_the_schema_rejects_10382() {
    let conn = Connection::open_in_memory().expect("open an in-memory database");
    conn.execute_batch("CREATE TABLE a2a_tasks (n INTEGER CHECK (n < 0));")
        .expect("create the rejecting table");
    assert_eq!(
        panic_message(|| seed_node_local(&conn, &live())).as_deref(),
        Some("seed a2a_tasks row 0: CHECK constraint failed: n < 0")
    );
}

#[test]
fn generated_value_formats_double_digit_timestamps_as_rfc3339_10382() {
    let rusqlite::types::Value::Text(ts) = generated_value("t", "created_at", "TEXT", 9) else {
        panic!("created_at must generate TEXT");
    };
    assert_eq!(ts, "2031-05-10T09:00:00.000000+00:00");
    chrono::DateTime::parse_from_rfc3339(&ts)
        .unwrap_or_else(|e| panic!("generated timestamp {ts:?} is not RFC 3339: {e}"));
}
