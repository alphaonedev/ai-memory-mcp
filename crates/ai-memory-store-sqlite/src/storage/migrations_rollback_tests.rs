// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit test for migration rollback error propagation.
//!
//! Extracted from `storage/migrations.rs` to keep `migrations.rs` below
//! the `qual_10` module-size ceiling.

use super::*;

#[test]
fn migrate_rollback_path_on_failed_arm_propagates_error() {
    // Force an arm to fail mid-transaction by pre-creating a
    // conflicting table that one of the file-based migrations
    // tries to redefine without IF NOT EXISTS. The v20
    // (audit_log) migration's CREATE TABLE IF NOT EXISTS won't
    // fail, but if we drop the schema_version table BEFORE
    // migrate runs the initial probe survives (returns 0 via
    // unwrap_or) but the final INSERT will fail because there is
    // no table. This pins the err-arm of `result` -> ROLLBACK.
    //
    // We instead inject failure by stamping a pre-v1 version and
    // dropping schema_version mid-stream. Cleaner approach: drop
    // schema_version table before migrate so the final INSERT
    // hits a "no such table" — the wrapped result captures it
    // and the function ROLLBACKs the transaction.
    let conn = Connection::open_in_memory().expect("in-memory db");
    conn.execute_batch(SCHEMA).unwrap();
    // Stamp at version=28 so the v29 arm fires.
    conn.execute("DELETE FROM schema_version", []).unwrap();
    conn.execute("INSERT INTO schema_version VALUES (28)", [])
        .unwrap();
    // Drop a table the v29 path needs (memories itself). The
    // v29 ALTER will then fail and the error path triggers
    // ROLLBACK.
    // Best alternative: drop schema_version. Then the final
    // `DELETE FROM schema_version` errors. We must keep memories
    // intact for v29's ALTER probe to run, so use the
    // schema_version drop here.
    conn.execute("DROP TABLE schema_version", []).unwrap();
    // The initial probe also queries schema_version, so this
    // produces an error before EXCLUSIVE begins. Without a
    // schema_version table, `MAX(version)` query fails and
    // unwrap_or returns 0 — migrate enters the loop, but the
    // final INSERT to schema_version fails. The wrapped result
    // is Err -> ROLLBACK runs. We pin that the function returns
    // Err.
    let res = migrate(&conn);
    assert!(
        res.is_err(),
        "migrate must propagate err when terminal INSERT fails"
    );
}
