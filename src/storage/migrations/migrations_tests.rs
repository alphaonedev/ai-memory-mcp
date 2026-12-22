// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the SQLite migration ladder.

use super::migrations_rebuild_tests::{assert_memory_links_tip_shape, triggers_on};
use super::*;
use rusqlite::Connection;

#[allow(unused_imports)]
pub(super) use self::core_ladder_tests::{current_version, fresh_db_via_migrate};
#[allow(unused_imports)]
use self::mid_ladder_tests::LEGACY_V1_SCHEMA;
#[allow(unused_imports)]
pub(super) use self::mid_ladder_tests::replay_from_v1;
use crate::storage::migrations::backup_and_backfill::{
    PRE_MIGRATION_BACKUP_INFIX, database_main_file_path,
};
use crate::storage::migrations::sql_consts::MIGRATION_V92_SQLITE;

#[path = "migrations_tests/core_ladder_tests.rs"]
mod core_ladder_tests;
#[path = "migrations_tests/mid_ladder_tests.rs"]
mod mid_ladder_tests;
#[path = "migrations_tests/recent_ladder_tests.rs"]
mod recent_ladder_tests;

fn column_exists(conn: &Connection, table: &str, column: &str) -> bool {
    let sql = format!("SELECT {column} FROM {table} LIMIT 0");
    conn.prepare(&sql).is_ok()
}

fn table_exists(conn: &Connection, table: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
        params![table],
        |row| row.get::<_, i64>(0),
    )
    .is_ok()
}

fn index_exists(conn: &Connection, index: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='index' AND name=?1",
        params![index],
        |row| row.get::<_, i64>(0),
    )
    .is_ok()
}

fn open_in_memory_db() -> rusqlite::Result<Connection> {
    Connection::open_in_memory()
}
