// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite URL helpers and catalog enumeration helpers for `schema-init`.

use anyhow::{Context, Result};

pub(super) fn is_sqlite_url(url: &str) -> bool {
    url.starts_with(crate::migrate::SQLITE_URL_SCHEME)
}

/// Walk `sqlite_master` for objects of `kind` (`"table"` / `"view"`).
/// Excludes `sqlite_*` system rows so the report only surfaces
/// schema we actually own.
pub(super) fn list_sqlite_objects(conn: &rusqlite::Connection, kind: &str) -> Result<Vec<String>> {
    crate::storage::cli_queries::list_sqlite_objects(conn, kind)
}

/// Walk `sqlite_master` for indices, excluding `sqlite_*` system
/// rows AND `sqlite_autoindex_*` (auto-created for `UNIQUE` /
/// `PRIMARY KEY` columns) so the list reads cleanly.
pub(super) fn list_sqlite_indices(conn: &rusqlite::Connection) -> Result<Vec<String>> {
    crate::storage::cli_queries::list_sqlite_indices(conn)
}

pub(super) fn read_schema_version_sqlite(conn: &rusqlite::Connection) -> Result<i64> {
    crate::storage::cli_queries::read_schema_version(conn)
        .context(crate::errors::msg::READ_SCHEMA_VERSION)
}
