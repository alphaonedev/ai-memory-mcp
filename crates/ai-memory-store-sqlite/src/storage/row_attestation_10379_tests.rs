// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10379 - [`super::set_row_attestation`] writes the seal onto exactly one
//! row: zero rows and two rows each refuse with the exact count reason, a SQL
//! failure propagates, and one row is sealed with both keys.

use super::*;
use serde_json::Value;

const ROW_ID_10379: &str = "row-attestation-10379";
const MISSING_ID_10379: &str = "row-attestation-missing-10379";
const LEVEL_10379: &str = "agent_attested";
const SIGNATURE_10379: &str = "c2lnbmF0dXJlLTEwMzc5";
const ZERO_ROWS_10379: &str = "#10011: attested update touched 0 rows, expected 1";
const TWO_ROWS_10379: &str = "#10011: attested update touched 2 rows, expected 1";
const NO_TABLE_10379: &str = "no such table: memories";

/// A bare `memories(id, metadata)` table holding `copies` rows with id
/// [`ROW_ID_10379`] (no primary key, so a duplicate id is representable).
fn table_with_copies(copies: usize) -> Connection {
    let conn = Connection::open_in_memory().expect("in-memory db");
    conn.execute_batch("CREATE TABLE memories (id TEXT NOT NULL, metadata TEXT NOT NULL)")
        .expect("create table");
    for _ in 0..copies {
        conn.execute(
            "INSERT INTO memories (id, metadata) VALUES (?1, '{}')",
            params![ROW_ID_10379],
        )
        .expect("insert row");
    }
    conn
}

fn metadata_rows(conn: &Connection) -> Vec<Value> {
    let mut stmt = conn
        .prepare("SELECT metadata FROM memories ORDER BY rowid")
        .expect("prepare");
    stmt.query_map([], |r| r.get::<_, String>(0))
        .expect("query")
        .map(|m| serde_json::from_str(&m.expect("row")).expect("json"))
        .collect()
}

/// Every row count other than one refuses with its exact reason and leaves
/// every row unsealed.
#[test]
fn set_row_attestation_refuses_every_count_but_one_10379() {
    let rows: [(usize, &str, &str); 3] = [
        (0, ROW_ID_10379, ZERO_ROWS_10379),
        (1, MISSING_ID_10379, ZERO_ROWS_10379),
        (2, ROW_ID_10379, TWO_ROWS_10379),
    ];
    for (copies, id, expected) in rows {
        let conn = table_with_copies(copies);
        let tx = conn.unchecked_transaction().expect("tx");
        let got =
            set_row_attestation(&tx, id, LEVEL_10379, SIGNATURE_10379).map_err(|e| e.to_string());
        assert_eq!(got, Err(expected.to_string()), "{copies} rows, id {id}");
        // The caller's transaction rolls back on the refusal.
        drop(tx);
        for meta in metadata_rows(&conn) {
            assert_eq!(meta, serde_json::json!({}), "{copies} rows: unsealed");
        }
    }
}

/// A SQL failure is the error, never a count refusal or a success.
#[test]
fn set_row_attestation_propagates_sql_error_10379() {
    let conn = Connection::open_in_memory().expect("in-memory db");
    let got = set_row_attestation(&conn, ROW_ID_10379, LEVEL_10379, SIGNATURE_10379)
        .map_err(|e| e.to_string());
    assert_eq!(got, Err(NO_TABLE_10379.to_string()));
}

/// Exactly one row: both keys are written and the rest of the metadata kept.
#[test]
fn set_row_attestation_seals_exactly_one_row_10379() {
    let conn = table_with_copies(1);
    conn.execute(
        "UPDATE memories SET metadata = '{\"agent_id\":\"keep-10379\"}'",
        [],
    )
    .expect("seed metadata");
    set_row_attestation(&conn, ROW_ID_10379, LEVEL_10379, SIGNATURE_10379).expect("sealed");
    assert_eq!(
        metadata_rows(&conn),
        vec![serde_json::json!({
            "agent_id": "keep-10379",
            "attest_level": LEVEL_10379,
            "write_signature": SIGNATURE_10379,
        })]
    );
}
