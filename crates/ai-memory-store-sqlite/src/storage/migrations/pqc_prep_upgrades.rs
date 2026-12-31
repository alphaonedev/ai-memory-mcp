// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` (`PQC-P1-1` + `PQC-P1-3`) — idempotent post-ladder SQLite schema
//! upgrades applied on `db::open`:
//! 1. Rebuild `agent_pubkey_history` & `agent_pubkey_challenges` (when missing
//!    `suite_id`) to add `suite_id INTEGER NOT NULL DEFAULT 0 CHECK (suite_id >= 0)`
//!    and replace the fixed `length(pubkey_b64) = 43` `CHECK` with suite-aware
//!    canonical base64url length checks (Ed25519 = 43, ML-DSA-65 = 2603,
//!    Hybrid Ed25519+ML-DSA-65 = 2646, future `suite_id > 2` in `43..=8192`).
//! 2. Add `signed_events.suite_id INTEGER NOT NULL DEFAULT 0`.
//! 3. Add `agent_lineage.suite_id INTEGER NOT NULL DEFAULT 0`.

use anyhow::{Context, Result};
use rusqlite::Connection;

use crate::storage::connection::WriteTxn;
use crate::storage::schema_integrity::{SQL_TABLE_PRESENT, TABLE_SIGNED_EVENTS};

const TABLE_PUBKEY_HISTORY: &str = "agent_pubkey_history";
const TABLE_PUBKEY_CHALLENGES: &str = "agent_pubkey_challenges";
const TABLE_LINEAGE: &str = "agent_lineage";
const COL_SUITE_ID: &str = "suite_id";
const COL_REVOKED_AT: &str = "revoked_at";
const COL_COMPROMISED_FROM: &str = "compromised_from";

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    conn.query_row(SQL_TABLE_PRESENT, [table], |r| {
        r.get::<_, i64>(0).map(|n| n != 0)
    })
    .with_context(|| format!("probe {table} table existence"))
}

fn table_columns(conn: &Connection, table: &str) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .with_context(|| format!("prepare pragma table_info({table})"))?;
    let mut rows = stmt
        .query([])
        .with_context(|| format!("query pragma table_info({table})"))?;
    let mut cols = Vec::new();
    while let Some(row) = rows.next()? {
        cols.push(row.get::<_, String>(1)?);
    }
    Ok(cols)
}

/// Apply `#10521` (`PQC-P1-1` + `PQC-P1-3`) idempotent post-ladder SQLite
/// schema upgrades. Cheap `PRAGMA table_info` probes take no write lock once
/// already applied.
///
/// # Errors
/// Propagates SQLite DDL / transaction errors.
pub(crate) fn ensure_pqc_prep_schema_upgrades(conn: &Connection) -> Result<()> {
    let pkh_cols = if table_exists(conn, TABLE_PUBKEY_HISTORY)? {
        Some(table_columns(conn, TABLE_PUBKEY_HISTORY)?)
    } else {
        None
    };
    let need_pkh = pkh_cols
        .as_ref()
        .is_some_and(|cols| !cols.iter().any(|c| c == COL_SUITE_ID));

    let pkc_exists = table_exists(conn, TABLE_PUBKEY_CHALLENGES)?;
    let need_pkc = pkc_exists
        && !table_columns(conn, TABLE_PUBKEY_CHALLENGES)?
            .iter()
            .any(|c| c == COL_SUITE_ID);

    let se_exists = table_exists(conn, TABLE_SIGNED_EVENTS)?;
    let need_se = se_exists && !crate::signed_events::signed_events_has_suite_id(conn);

    let lin_exists = table_exists(conn, TABLE_LINEAGE)?;
    let need_lin = lin_exists
        && !table_columns(conn, TABLE_LINEAGE)?
            .iter()
            .any(|c| c == COL_SUITE_ID);

    if !need_pkh && !need_pkc && !need_se && !need_lin {
        return Ok(());
    }

    let write_txn = WriteTxn::begin(conn)?;
    // SQLite validates triggers on `memories` that reference `agent_pubkey_history`
    // during `ALTER TABLE ... RENAME TO` unless `legacy_alter_table = ON` is held
    // around the shadow-table swap (official SQLite ALTER TABLE §7 procedure).
    conn.execute_batch("PRAGMA legacy_alter_table = ON;")
        .context("enable legacy_alter_table for shadow rebuild")?;
    let result = (|| -> Result<()> {
        if need_pkh {
            let cols = table_columns(conn, TABLE_PUBKEY_HISTORY)?;
            if !cols.iter().any(|c| c == COL_SUITE_ID) {
                let has_rev = cols.iter().any(|c| c == COL_REVOKED_AT);
                let has_comp = cols.iter().any(|c| c == COL_COMPROMISED_FROM);
                let rev_expr = if has_rev { COL_REVOKED_AT } else { "NULL" };
                let comp_expr = if has_comp {
                    COL_COMPROMISED_FROM
                } else {
                    "NULL"
                };
                let sql = format!(
                    "CREATE TABLE agent_pubkey_history_pqc_shadow (
                         agent_id         TEXT    NOT NULL,
                         version          INTEGER NOT NULL,
                         suite_id         INTEGER NOT NULL DEFAULT 0 CHECK (suite_id >= 0),
                         pubkey_b64       TEXT    NOT NULL,
                         bind_authority   TEXT    NOT NULL,
                         proof_nonce      TEXT,
                         bound_at         TEXT    NOT NULL,
                         superseded_at    TEXT,
                         revoked_at       TEXT,
                         compromised_from TEXT,
                         PRIMARY KEY (agent_id, version),
                         CHECK (
                             pubkey_b64 NOT GLOB '*[^A-Za-z0-9_-]*'
                             AND (
                                 (suite_id = 0 AND length(pubkey_b64) = 43 AND substr(pubkey_b64, 43, 1) IN
                                     ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8'))
                                 OR (suite_id = 1 AND length(pubkey_b64) = 2603 AND substr(pubkey_b64, 2603, 1) IN
                                     ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8'))
                                 OR (suite_id = 2 AND length(pubkey_b64) = 2646 AND substr(pubkey_b64, 2646, 1) IN
                                     ('A', 'Q', 'g', 'w'))
                                 OR (suite_id > 2 AND length(pubkey_b64) BETWEEN 43 AND 8192)
                             )
                         )
                     );
                     INSERT INTO agent_pubkey_history_pqc_shadow
                         (agent_id, version, suite_id, pubkey_b64, bind_authority, proof_nonce,
                          bound_at, superseded_at, revoked_at, compromised_from)
                     SELECT agent_id, version, 0, pubkey_b64, bind_authority, proof_nonce,
                            bound_at, superseded_at, {rev_expr}, {comp_expr}
                     FROM agent_pubkey_history;
                     DROP TABLE agent_pubkey_history;
                     ALTER TABLE agent_pubkey_history_pqc_shadow RENAME TO agent_pubkey_history;
                     CREATE INDEX IF NOT EXISTS idx_agent_pubkey_history_agent_bound
                         ON agent_pubkey_history(agent_id, bound_at);
                     CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_pubkey_history_one_open
                         ON agent_pubkey_history(agent_id) WHERE superseded_at IS NULL;
                     CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_pubkey_history_key_once
                         ON agent_pubkey_history(agent_id, pubkey_b64);"
                );
                conn.execute_batch(&sql)
                    .context("upgrade agent_pubkey_history for suite_id + suite-aware CHECK")?;
            }
        }
        if need_pkc
            && !table_columns(conn, TABLE_PUBKEY_CHALLENGES)?
                .iter()
                .any(|c| c == COL_SUITE_ID)
        {
            conn.execute_batch(
                "CREATE TABLE agent_pubkey_challenges_pqc_shadow (
                     challenge_id     TEXT    NOT NULL PRIMARY KEY,
                     agent_id         TEXT    NOT NULL,
                     suite_id         INTEGER NOT NULL DEFAULT 0 CHECK (suite_id >= 0),
                     pubkey_b64       TEXT    NOT NULL,
                     nonce            TEXT    NOT NULL UNIQUE,
                     issued_at        TEXT    NOT NULL,
                     expires_at       TEXT    NOT NULL,
                     consumed_at      TEXT,
                     issuer_daemon_id TEXT    NOT NULL,
                     CHECK (
                         pubkey_b64 NOT GLOB '*[^A-Za-z0-9_-]*'
                         AND (
                             (suite_id = 0 AND length(pubkey_b64) = 43 AND substr(pubkey_b64, 43, 1) IN
                                 ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8'))
                             OR (suite_id = 1 AND length(pubkey_b64) = 2603 AND substr(pubkey_b64, 2603, 1) IN
                                 ('A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8'))
                             OR (suite_id = 2 AND length(pubkey_b64) = 2646 AND substr(pubkey_b64, 2646, 1) IN
                                 ('A', 'Q', 'g', 'w'))
                             OR (suite_id > 2 AND length(pubkey_b64) BETWEEN 43 AND 8192)
                         )
                     )
                 );
                 INSERT INTO agent_pubkey_challenges_pqc_shadow
                     (challenge_id, agent_id, suite_id, pubkey_b64, nonce,
                      issued_at, expires_at, consumed_at, issuer_daemon_id)
                 SELECT challenge_id, agent_id, 0, pubkey_b64, nonce,
                        issued_at, expires_at, consumed_at, issuer_daemon_id
                 FROM agent_pubkey_challenges;
                 DROP TABLE agent_pubkey_challenges;
                 ALTER TABLE agent_pubkey_challenges_pqc_shadow RENAME TO agent_pubkey_challenges;
                 CREATE INDEX IF NOT EXISTS idx_agent_pubkey_challenges_expires
                     ON agent_pubkey_challenges(expires_at);",
            )
            .context("upgrade agent_pubkey_challenges for suite_id + suite-aware CHECK")?;
        }
        if need_se && !crate::signed_events::signed_events_has_suite_id(conn) {
            conn.execute(
                "ALTER TABLE signed_events ADD COLUMN suite_id INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .context("add signed_events.suite_id column")?;
        }
        if need_lin
            && !table_columns(conn, TABLE_LINEAGE)?
                .iter()
                .any(|c| c == COL_SUITE_ID)
        {
            conn.execute(
                "ALTER TABLE agent_lineage ADD COLUMN suite_id INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .context("add agent_lineage.suite_id column")?;
        }
        Ok(())
    })();
    let restore_pragma = conn.execute_batch("PRAGMA legacy_alter_table = OFF;");
    match (result, restore_pragma) {
        (Ok(()), Ok(())) => {
            write_txn.commit()?;
            Ok(())
        }
        (Err(e), _) => {
            write_txn.rollback();
            Err(e)
        }
        (Ok(()), Err(pe)) => {
            write_txn.rollback();
            Err(pe).context("restore legacy_alter_table = OFF")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pqc_prep_upgrades_rebuilds_legacy_tables_and_is_idempotent_cov() {
        let conn =
            crate::storage::connection::open_unarmed_for_test(std::path::Path::new(":memory:"));
        // 1. Empty DB -> no-op
        ensure_pqc_prep_schema_upgrades(&conn).expect("empty db noop");

        // 2. Legacy pre-PQC schema lacking suite_id on all 4 tables.
        conn.execute_batch(
            "CREATE TABLE agent_pubkey_history (
                 agent_id      TEXT    NOT NULL,
                 version       INTEGER NOT NULL,
                 pubkey_b64    TEXT    NOT NULL,
                 bind_authority TEXT   NOT NULL,
                 proof_nonce   TEXT,
                 bound_at      TEXT    NOT NULL,
                 superseded_at TEXT,
                 PRIMARY KEY (agent_id, version)
             );
             CREATE TABLE agent_pubkey_challenges (
                 challenge_id     TEXT NOT NULL PRIMARY KEY,
                 agent_id         TEXT NOT NULL,
                 pubkey_b64       TEXT NOT NULL,
                 nonce            TEXT NOT NULL UNIQUE,
                 issued_at        TEXT NOT NULL,
                 expires_at       TEXT NOT NULL,
                 consumed_at      TEXT,
                 issuer_daemon_id TEXT NOT NULL
             );
             CREATE TABLE signed_events (
                 id TEXT PRIMARY KEY,
                 sequence INTEGER NOT NULL
             );
             CREATE TABLE agent_lineage (
                 id TEXT PRIMARY KEY,
                 parent_agent_id TEXT NOT NULL
             );",
        )
        .expect("create legacy tables");

        // Insert a valid 43-char Ed25519 pubkey_b64 row to verify data preservation.
        let valid_ed_pk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ";
        conn.execute(
            "INSERT INTO agent_pubkey_history \
             (agent_id, version, pubkey_b64, bind_authority, bound_at) \
             VALUES ('ai:legacy', 1, ?1, 'self', '2026-01-01T00:00:00Z')",
            [valid_ed_pk],
        )
        .expect("seed legacy pkh");
        conn.execute(
            "INSERT INTO agent_pubkey_challenges \
             (challenge_id, agent_id, pubkey_b64, nonce, issued_at, expires_at, issuer_daemon_id) \
             VALUES ('c1', 'ai:legacy', ?1, 'n1', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 'd1')",
            [valid_ed_pk],
        )
        .expect("seed legacy pkc");

        ensure_pqc_prep_schema_upgrades(&conn).expect("upgrade legacy tables");
        for tbl in [
            TABLE_PUBKEY_HISTORY,
            TABLE_PUBKEY_CHALLENGES,
            TABLE_SIGNED_EVENTS,
            TABLE_LINEAGE,
        ] {
            let cols = table_columns(&conn, tbl).expect("cols");
            assert!(
                cols.iter().any(|c| c == COL_SUITE_ID),
                "missing suite_id on {tbl}"
            );
        }
        // Second call is an idempotent no-op.
        ensure_pqc_prep_schema_upgrades(&conn).expect("idempotent second pass");
    }
}
