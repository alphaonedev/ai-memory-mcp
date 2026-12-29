// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 (`#10835`, `#10837`, `#10838`) — SQLite schema migration v110
//! (Day-1 Continuity Core):
//! - `memories.authority_origin TEXT NOT NULL DEFAULT 'agent_inference'`
//! - `memories.falsifiers TEXT NOT NULL DEFAULT '[]'`
//! - `archived_memories.authority_origin TEXT NOT NULL DEFAULT 'agent_inference'`
//! - `archived_memories.falsifiers TEXT NOT NULL DEFAULT '[]'`
//! - `governance_rules.pinned INTEGER NOT NULL DEFAULT 0` + index
//!   `idx_governance_rules_pinned`.

use anyhow::Result;
use rusqlite::Connection;

use crate::models::field_names;

fn table_columns(conn: &Connection, table: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    let mut cols = Vec::new();
    while let Some(row) = rows.next()? {
        cols.push(row.get::<_, String>(1)?);
    }
    Ok(cols)
}

/// Apply SQLite schema migration v110 idempotently.
///
/// Canonical DDL: `migrations/sqlite/0093_v110_continuity_core.sql`.
/// Postgres twin: `migrations/postgres/0066_v110_continuity_core.sql`.
///
/// # Errors
/// Propagates any SQLite pragma, `ALTER TABLE`, or `CREATE INDEX` error.
pub(super) fn migrate_v110(conn: &Connection) -> Result<()> {
    let mem_cols = table_columns(conn, "memories")?;
    if !mem_cols.is_empty() {
        if !mem_cols.iter().any(|c| c == field_names::AUTHORITY_ORIGIN) {
            conn.execute(
                "ALTER TABLE memories ADD COLUMN authority_origin TEXT NOT NULL DEFAULT 'agent_inference'",
                [],
            )?;
        }
        if !mem_cols.iter().any(|c| c == field_names::FALSIFIERS) {
            conn.execute(
                "ALTER TABLE memories ADD COLUMN falsifiers TEXT NOT NULL DEFAULT '[]'",
                [],
            )?;
        }
    }

    let arch_cols = table_columns(conn, super::TABLE_ARCHIVED_MEMORIES)?;
    if !arch_cols.is_empty() {
        if !arch_cols.iter().any(|c| c == field_names::AUTHORITY_ORIGIN) {
            conn.execute(
                "ALTER TABLE archived_memories ADD COLUMN authority_origin TEXT NOT NULL DEFAULT 'agent_inference'",
                [],
            )?;
        }
        if !arch_cols.iter().any(|c| c == field_names::FALSIFIERS) {
            conn.execute(
                "ALTER TABLE archived_memories ADD COLUMN falsifiers TEXT NOT NULL DEFAULT '[]'",
                [],
            )?;
        }
    }

    let rule_cols = table_columns(conn, super::schema_integrity::TABLE_GOVERNANCE_RULES)?;
    if !rule_cols.is_empty() {
        if !rule_cols.iter().any(|c| c == field_names::PINNED) {
            conn.execute(
                "ALTER TABLE governance_rules ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_governance_rules_pinned \
             ON governance_rules(pinned, enabled, namespace, id)",
            [],
        )?;
    }

    Ok(())
}
