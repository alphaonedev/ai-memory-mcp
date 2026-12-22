// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite UDF registration, open-error path scrubbing, and CHECK-constraint triggers.

use anyhow::{Context, Result};
use rusqlite::Connection;
use std::path::Path;

use super::WriteTxn;

/// #2266 — exact, parse-tolerant RFC3339 instant projection for SQLite KG
/// predicates. Returning NULL for malformed text makes comparisons fail
/// closed without modifying the H2-signed source bytes.
pub use crate::models::sentinels::SQL_FN_RFC3339_EPOCH_MICROS;

pub(super) fn register_valid_time_functions(conn: &Connection) -> rusqlite::Result<()> {
    use rusqlite::functions::FunctionFlags;

    conn.create_scalar_function(
        SQL_FN_RFC3339_EPOCH_MICROS,
        1,
        FunctionFlags::SQLITE_DETERMINISTIC | FunctionFlags::SQLITE_INNOCUOUS,
        |ctx| {
            let raw = ctx.get::<Option<String>>(0)?;
            // #10403: the ONE ordering key every newer-wins comparison
            // uses, shared with the Rust side.
            Ok(raw.and_then(|value| crate::models::write_clock::clock_key(&value)))
        },
    )
}

/// v0.7.0 fix campaign R1-M2 (#690) — defense-in-depth CHECK
/// constraints applied as `CREATE TRIGGER IF NOT EXISTS` statements
/// after the schema-version migration ladder runs. Sourced from
/// `migrations/sqlite/0023_v07_check_constraints.sql`.
///
/// We deliberately apply this OUTSIDE the version-bumped migration
/// ladder in [`super::migrations::migrate`] because that file is owned
/// by a parallel L0.7-2 stream during the v0.7.0 fix campaign. Running
/// the triggers from here keeps the substrate guard in place without
/// requiring a coordinated `CURRENT_SCHEMA_VERSION` bump. Both the
/// triggers and the surrounding bootstrap are idempotent — re-running
/// `open` (which happens on every fresh `db::open` call) is a no-op
/// after the first apply.
pub(super) const CHECK_CONSTRAINT_TRIGGERS_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0023_v07_check_constraints.sql"
));

/// #6106 — rusqlite appends the raw path to a `CannotOpen` failure message
/// (`unable to open database file: <path>`), carries it in `InvalidPath`,
/// and keeps the path bytes of a NUL-bearing path in `NulError`, so a `db =`
/// value that holds a credential would reach every `{e:#}` / `{e:?}` sink
/// through the error chain. When the db-path funnel redacts the path, EVERY
/// variant is scrubbed (security LOW-4, ERRORS-09): a `SqliteFailure`
/// message has the raw text swapped for the funnel's rendering (a message
/// that does not carry it verbatim is dropped, fail closed); `InvalidPath`
/// and `NulError` become `InvalidPath(<rendering>)`; any other variant whose
/// `Display` or `Debug` names the raw path becomes `InvalidPath(<rendering>)`
/// too, so a variant this match does not list cannot carry the path out.
pub(super) fn scrub_open_error(err: rusqlite::Error, path: &Path) -> rusqlite::Error {
    let raw = path.to_string_lossy();
    let shown = crate::url_display::db_path_display(path);
    if shown == raw {
        return err;
    }
    match err {
        rusqlite::Error::SqliteFailure(code, Some(msg)) => {
            let scrubbed =
                (!raw.is_empty() && msg.contains(&*raw)).then(|| msg.replace(&*raw, &shown));
            rusqlite::Error::SqliteFailure(code, scrubbed)
        }
        rusqlite::Error::SqliteFailure(code, None) => rusqlite::Error::SqliteFailure(code, None),
        rusqlite::Error::InvalidPath(_) | rusqlite::Error::NulError(_) => {
            rusqlite::Error::InvalidPath(shown.into())
        }
        other if names_raw_path(&other, &raw) => rusqlite::Error::InvalidPath(shown.into()),
        other => other,
    }
}

/// Does the `Display` or `Debug` form of `err` contain `raw`? An empty
/// `raw` names nothing.
fn names_raw_path(err: &rusqlite::Error, raw: &str) -> bool {
    !raw.is_empty() && (err.to_string().contains(raw) || format!("{err:?}").contains(raw))
}

/// Apply the defense-in-depth CHECK triggers from migration 0023.
///
/// `CREATE TRIGGER IF NOT EXISTS` is idempotent — re-running is a
/// no-op. We detect whether the triggers are already installed via a
/// single read against `sqlite_master` and skip the install entirely
/// when they exist; this keeps `db::open` lock-free on every-call-
/// after-the-first and avoids contending with concurrent writers on
/// startup (a 5-second-bounded boot path can't afford to wait on a
/// `BEGIN EXCLUSIVE` against a held writer transaction).
///
/// On the first install, we DO wrap the batch in `BEGIN IMMEDIATE`
/// (not `EXCLUSIVE`) so two parallel `open()` calls race deterministically
/// rather than dead-locking. Pre-existing rows that violate any of
/// the constraints are NOT migrated away (silent data loss is worse
/// than a known-violating row); we instead emit a `tracing::warn!`
/// count of violators so operators can surface them in their next
/// cleanup pass.
pub(super) fn apply_check_constraint_triggers(conn: &Connection) -> Result<()> {
    // Cheap idempotency probe — if our sentinel trigger is present,
    // the migration already ran on this database. Pure read against
    // `sqlite_master`, no lock acquired.
    let already_installed: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
             WHERE type = 'trigger' AND name = 'memories_ck_tier_ins')",
            [],
            |r| r.get::<_, i64>(0).map(|n| n != 0),
        )
        .unwrap_or(false);
    if already_installed {
        return Ok(());
    }

    // Pre-flight: count any rows that violate the upcoming constraints.
    // Surfaces a loud warning rather than silently dropping bad data.
    // Each query is best-effort — a missing column (very old schema)
    // returns zero rather than failing the open() path.
    let count_violations =
        |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap_or(0) };
    let bad_tier = count_violations(
        "SELECT COUNT(*) FROM memories WHERE tier NOT IN ('short', 'mid', 'long')",
    );
    let bad_priority =
        count_violations("SELECT COUNT(*) FROM memories WHERE priority < 1 OR priority > 10");
    let bad_confidence = count_violations(
        "SELECT COUNT(*) FROM memories WHERE confidence < 0.0 OR confidence > 1.0",
    );
    let bad_relation = count_violations(
        "SELECT COUNT(*) FROM memory_links \
         WHERE relation NOT IN ('related_to', 'supersedes', 'contradicts', 'derived_from', 'reflects_on', 'derives_from', 'decomposes_into', 'depends_on', 'advances')",
    );
    let bad_attest = count_violations(
        "SELECT COUNT(*) FROM memory_links \
         WHERE attest_level IS NOT NULL \
           AND attest_level NOT IN ('unsigned', 'self_signed', 'peer_attested')",
    );
    let total_bad = bad_tier + bad_priority + bad_confidence + bad_relation + bad_attest;
    if total_bad > 0 {
        tracing::warn!(
            target: "ai_memory::storage::checks",
            "R1-M2 CHECK trigger install: \
             pre-existing constraint violations detected — \
             memories.tier={bad_tier}, memories.priority={bad_priority}, \
             memories.confidence={bad_confidence}, \
             memory_links.relation={bad_relation}, \
             memory_links.attest_level={bad_attest}. \
             Triggers will still install; future writes that touch these \
             rows will fail loudly until the values are repaired."
        );
    }

    let write_txn = WriteTxn::begin(conn)?;
    let result = (|| -> Result<()> {
        conn.execute_batch(CHECK_CONSTRAINT_TRIGGERS_SQLITE)
            .context("apply CHECK-constraint triggers")?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            write_txn.commit()?;
            Ok(())
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}
