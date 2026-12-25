// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pre-migration safety snapshots, valid-time/expiry normalizers, and legacy backfills.

use std::path::PathBuf;

use anyhow::{Context, Result};
use rusqlite::{Connection, params};

/// Filename infix tagging a pre-migration safety snapshot. The snapshot
/// lands as a SIBLING of the live database file (never a temp dir) so a
/// failed or partially-applied schema upgrade is recoverable from the
/// very directory the operator already trusts for their data. This is the
/// single source of truth for the infix; the `vFROM-to-vTO` version
/// markers and a monotonic uniqueness token are appended at snapshot
/// time. See `snapshot_before_migration`.
pub const PRE_MIGRATION_BACKUP_INFIX: &str = "pre-migration";

/// File extension applied to a pre-migration snapshot. A plain SQLite
/// database (same on-disk format / SQLCipher keying as the source), just
/// named so an operator can tell it apart from the live DB at a glance.
const PRE_MIGRATION_BACKUP_EXT: &str = "bak";

/// Test-facing accessor for [`PRE_MIGRATION_BACKUP_INFIX`] so coverage
/// tests can locate / name-assert the snapshot file WITHOUT restamping the
/// literal — keeps the infix a single source of truth across crate and
/// test boundaries (integration tests only see `pub` items).
#[must_use]
pub fn pre_migration_backup_infix_for_tests() -> &'static str {
    PRE_MIGRATION_BACKUP_INFIX
}

/// Resolve the on-disk path of the connection's `main` database, or
/// `None` for an in-memory / transient DB (empty file string). Read from
/// `pragma_database_list` so the snapshot path is derived from the
/// connection itself — the migration stays self-contained and does not
/// need its caller to thread the path through.
pub fn database_main_file_path(conn: &Connection) -> Option<PathBuf> {
    conn.query_row(
        "SELECT file FROM pragma_database_list WHERE name = 'main'",
        [],
        |r| r.get::<_, String>(0),
    )
    .ok()
    .filter(|file| !file.is_empty())
    .map(PathBuf::from)
}

/// Row-existence half of the pre-migration snapshot gate, named per tier so
/// SQLite's prepare-time relation resolution cannot turn a missing
/// `archived_memories` (pre-v4) into a failed probe of `memories`.
const SQL_MEMORIES_HOLDS_ROWS: &str = "SELECT EXISTS(SELECT 1 FROM memories LIMIT 1)";
const SQL_ARCHIVED_MEMORIES_HOLDS_ROWS: &str =
    "SELECT EXISTS(SELECT 1 FROM archived_memories LIMIT 1)";

/// v1.0.0 #2564 — does this database hold any durable rows worth snapshotting?
///
/// Used ONLY to widen the pre-migration snapshot gate, never to refuse an
/// open. BOTH tiers are probed, each in its OWN statement. `archived_memories`
/// is durable text too — a corpus that has been fully archived (or restored
/// from a bundle into cold storage) holds no `memories` rows at all, and the
/// v86/v87 ladder arms rewrite `archived_memories` renderings — so a
/// `memories`-only probe would skip the snapshot on exactly that database.
/// Two statements rather than one `OR` because SQLite resolves relations at
/// PREPARE time: a single statement naming both would fail outright on a
/// pre-v4 database that has `memories` but not yet `archived_memories`.
///
/// Table-presence is the legitimate "no rows to snapshot" case (a genuinely
/// fresh open, or a partial-schema fixture). Distinguish it STRUCTURALLY:
/// ask `sqlite_master` first, then run the row test with `?`. A catalogue
/// or row probe that cannot answer is damage — propagate it rather than
/// `.unwrap_or(false)`, which would skip the snapshot on a populated
/// database whose pages we failed to read (ERRORS-19).
///
/// # Errors
///
/// Propagates a genuine `sqlite_master` or row-probe failure.
pub(super) fn database_holds_durable_rows(conn: &Connection) -> Result<bool> {
    for (table, has_rows_sql) in [
        (crate::storage::TABLE_MEMORIES, SQL_MEMORIES_HOLDS_ROWS),
        (
            crate::storage::TABLE_ARCHIVED_MEMORIES,
            SQL_ARCHIVED_MEMORIES_HOLDS_ROWS,
        ),
    ] {
        if !crate::storage::connection::sqlite_table_present(conn, table)? {
            continue;
        }
        let has_rows: bool = conn
            .query_row(has_rows_sql, [], |r| r.get::<_, i64>(0).map(|n| n != 0))
            .with_context(|| format!("probe whether {table} holds durable rows"))?;
        if has_rows {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Snapshot the live DB file immediately BEFORE a schema-mutating upgrade
/// runs, so an interrupted or partial migration is recoverable. Returns
/// the snapshot path on success, or `None` when no snapshot applies (an
/// in-memory DB has no file to copy).
///
/// `VACUUM INTO` is used rather than a raw file copy: it produces a
/// transactionally-consistent image that folds in any pending WAL frames
/// and inherits the source connection's SQLCipher keying, so the snapshot
/// is itself a valid, openable database — not a half-written page image.
/// It runs OUTSIDE the migration's `BEGIN EXCLUSIVE` (VACUUM cannot run
/// inside a transaction); the caller invokes it before opening that
/// transaction.
///
/// The snapshot path encodes the from→to version span plus a monotonic
/// nanosecond token, so repeated upgrades of the same DB never collide.
pub fn snapshot_before_migration(
    conn: &Connection,
    from_version: i64,
    to_version: i64,
) -> Result<Option<PathBuf>> {
    let Some(db_path) = database_main_file_path(conn) else {
        return Ok(None);
    };

    let file_name = db_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let parent = db_path.parent().map(PathBuf::from).unwrap_or_default();
    let token = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default();
    let snapshot_name = format!(
        "{file_name}.{PRE_MIGRATION_BACKUP_INFIX}-v{from_version}-to-v{to_version}-{token}.{PRE_MIGRATION_BACKUP_EXT}"
    );
    let snapshot_path = parent.join(snapshot_name);

    // #8679 / #8950 / #10214: staged privately, published by a no-replace
    // link; not written leaves nothing, not durable keeps the snapshot.
    crate::storage::snapshot_file::vacuum_into_private(conn, &snapshot_path, &db_path)
        .with_context(|| {
            format!(
                "pre-migration snapshot (v{from_version}→v{to_version}) is not a confirmed \
             recoverable backup; refusing to mutate schema"
            )
        })?;

    Ok(Some(snapshot_path))
}

/// v0.9.0 G8 (#1825) — backfill the additive `cid` / `cid_genesis`
/// columns for legacy GENESIS rows during the v74 migration. Runs INSIDE
/// the migrate transaction (the v54 in-code-backfill precedent), so the
/// unconditional `schema_version` stamp at the tail of [`migrate`] runs
/// only AFTER the sweep and a crash mid-backfill rolls the whole v74 step
/// back and re-runs cleanly.
///
/// Scope is DELIBERATELY narrow (do not overclaim breadth):
///   * `cid IS NULL` — never re-stamp an already-addressed row.
///   * `version <= 1` — a row re-stored / edited to `version >= 2` no
///     longer holds its genesis content, so its live plaintext cannot
///     recover the genesis cid; those stay NULL intentionally.
///   * no `in_place_edit` archive snapshot — same reason (the live
///     content diverged from genesis).
///
/// Each candidate is re-read through [`crate::storage::row_to_memory`] for the
/// PLAINTEXT content (decrypting a sealed row); a row that fails to
/// decrypt is SKIPPED (left NULL), never aborting the sweep. Returns the
/// number of rows stamped.
///
/// # Errors
///
/// Propagates a SELECT / UPDATE error (a genuine SQL failure — NOT a
/// per-row decrypt failure, which is swallowed as a skip).
///
/// `pub` so the v74 migration test can drive the sweep on a DB whose
/// legacy rows were NULLed after the ladder already ran. Safe to call
/// outside a transaction (each per-row UPDATE autocommits); inside the
/// migrate tx it participates in that tx.
/// v86 (#1834 pre-ship 3x7) — one-table VALID-time rendering normalizer
/// behind the v86 migration arm. `select_sql` yields
/// `(rowid, valid_from, valid_until)` for rows carrying at least one bound;
/// `update_sql` writes `(valid_from, valid_until, rowid)`. A value that
/// parses as RFC3339 is re-rendered canonically
/// (`validate::canonicalize_valid_time`); an unparseable value keeps its
/// exact bytes (fail-safe — the migration NEVER destroys a value, it only
/// re-renders instants). Rows already canonical are skipped (idempotent —
/// a re-run updates nothing). Column presence is probed via the SELECT
/// prepare so a partial-schema fixture that stamped a version without the
/// v79/v85 columns is a clean no-op (the v84/v85 probe precedent).
/// v87 (#2332 FBL-02) — single-column sibling of
/// [`normalize_valid_time_rows`] for the expiry columns: re-render every
/// parseable RFC3339 value to the canonical fixed-UTC form
/// (`validate::canonicalize_valid_time` shape). Instant-preserving,
/// idempotent (canonical values are skipped), fail-safe (unparseable
/// values keep their exact bytes — never destroy), and probe-tolerant
/// (a missing column/table makes the SELECT prepare fail → no-op).
pub(super) fn normalize_expiry_rows(
    conn: &Connection,
    select_sql: &str,
    update_sql: &str,
) -> Result<()> {
    let Ok(mut stmt) = conn.prepare(select_sql) else {
        return Ok(());
    };
    let rows: Vec<(i64, Option<String>)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);
    for (rowid, exp) in rows {
        let exp_canon = crate::validate::canonical_valid_time_opt(exp.as_deref());
        if exp_canon != exp {
            conn.execute(update_sql, params![exp_canon, rowid])?;
        }
    }
    Ok(())
}

pub(super) fn normalize_valid_time_rows(
    conn: &Connection,
    select_sql: &str,
    update_sql: &str,
) -> Result<()> {
    let Ok(mut stmt) = conn.prepare(select_sql) else {
        return Ok(());
    };
    let rows: Vec<(i64, Option<String>, Option<String>)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);
    for (rowid, vf, vu) in rows {
        let vf_canon = crate::validate::canonical_valid_time_opt(vf.as_deref());
        let vu_canon = crate::validate::canonical_valid_time_opt(vu.as_deref());
        if vf_canon != vf || vu_canon != vu {
            conn.execute(update_sql, params![vf_canon, vu_canon, rowid])?;
        }
    }
    Ok(())
}

pub fn backfill_memory_cids(conn: &Connection) -> Result<usize> {
    // The `in_place_edit` snapshot exclusion needs `archived_memories`; some
    // fixture DBs (partial-schema migration-ladder tests) don't create it, so
    // probe first and drop the sub-query when it's absent — a bare
    // `version <= 1` scan is a strict SUPERSET-safe scope there.
    let has_archive: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
             WHERE type = 'table' AND name = 'archived_memories')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    let select_sql = if has_archive {
        "SELECT m.id FROM memories m \
         WHERE m.cid IS NULL AND m.version <= 1 \
           AND NOT EXISTS ( \
               SELECT 1 FROM archived_memories a \
               WHERE a.id = m.id AND a.archive_reason = 'in_place_edit')"
    } else {
        "SELECT m.id FROM memories m WHERE m.cid IS NULL AND m.version <= 1"
    };
    let ids: Vec<String> = {
        let mut stmt = conn.prepare(select_sql)?;
        stmt.query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };

    let mut stamped = 0usize;
    for id in ids {
        // Re-read the full row and decrypt via `row_to_memory`; SKIP
        // (leave NULL) on ANY decrypt failure — a lost/rotated key must
        // never abort the migration (T5).
        let mem = {
            let mut stmt = conn.prepare_cached(crate::storage::SQL_SELECT_MEMORY_ROW_BY_ID)?;
            match stmt.query_row(params![id], crate::storage::row_to_memory) {
                Ok(m) => m,
                Err(_) => continue,
            }
        };
        let stamp = crate::identity::cid::stamp_memory_cid(&mem);
        conn.execute(
            "UPDATE memories SET cid = ?1, cid_genesis = ?2 \
             WHERE id = ?3 AND cid IS NULL",
            params![stamp.cid, stamp.genesis, id],
        )?;
        stamped += 1;
    }
    Ok(stamped)
}

/// v34 (V-4 closeout, #698) — backfill `prev_hash` + `sequence` on
/// pre-existing `signed_events` rows.
///
/// Walks every row in `(rowid ASC)` order, assigns
/// `sequence = 1, 2, 3, ...`, and computes `prev_hash` as the
/// SHA-256 over the canonical-bytes encoding of the PRIOR row (or
/// 32 zero bytes for the first row). Idempotent — rows that already
/// have `sequence` set are skipped, so a re-run after a partial
/// failure picks up where the previous run left off.
///
/// Called from `migrate` inside the v34 step's transaction. The
/// UNIQUE INDEX on `sequence` (created in `MIGRATION_V34_SQLITE`)
/// is added AFTER this function completes so the backfill itself
/// doesn't trip the constraint while sequence is still being filled
/// in. A future call to `migrate` on an already-backfilled DB hits
/// the `if version < 34` arm only on a downgrade-then-replay path;
/// in steady state the `version >= CURRENT_SCHEMA_VERSION` fast-path
/// at the top of `migrate` skips the whole ladder.
///
/// # Errors
///
/// Returns the underlying `rusqlite` error if the SELECT or any
/// UPDATE fails.
pub fn migrate_v34_backfill_chain(conn: &Connection) -> Result<()> {
    use crate::signed_events::{
        SignedEvent, ZERO_HASH, canonical_chain_bytes, canonical_chain_bytes_v2,
        chain_hash_v2_enabled,
    };
    use sha2::{Digest, Sha256};

    // Pull rows that still have NULL sequence, ordered by rowid so
    // the backfill is deterministic across replays.
    let mut stmt = conn.prepare(
        "SELECT rowid, id, agent_id, event_type, payload_hash, signature, attest_level, \
                timestamp \
         FROM signed_events \
         WHERE sequence IS NULL \
         ORDER BY rowid ASC",
    )?;
    let pending: Vec<(i64, SignedEvent)> = stmt
        .query_map([], |row| {
            let rowid: i64 = row.get(0)?;
            Ok((
                rowid,
                SignedEvent {
                    id: row.get(1)?,
                    agent_id: row.get(2)?,
                    event_type: row.get(3)?,
                    payload_hash: row.get(4)?,
                    signature: row.get(5)?,
                    attest_level: row.get(6)?,
                    timestamp: row.get(7)?,
                    prev_hash: Vec::new(),
                    sequence: 0,
                    // v73: pre-existing rows being backfilled predate the
                    // cause_hash column — no cause to fold.
                    cause_hash: None,
                    key_id: None,
                    suite_id: 0,
                },
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);

    if pending.is_empty() {
        return Ok(());
    }

    // Discover the starting sequence — we may be appending to a row
    // set whose first half was backfilled in a prior run, or to a
    // table where new writes from a pre-v34 binary already landed
    // without sequence. SELECT the MAX(sequence) so far; default 0
    // (so the first backfilled row gets sequence = 1).
    let mut next_seq: i64 = conn.query_row(
        "SELECT COALESCE(MAX(sequence), 0) FROM signed_events",
        [],
        |r| r.get(0),
    )?;
    // Recompute prev canonical hash from the row at MAX(sequence)
    // (if any). For a totally-fresh backfill (next_seq == 0) the
    // first prev_hash is ZERO_HASH.
    let use_v2 = chain_hash_v2_enabled();
    let mut prev_hash: [u8; 32] = ZERO_HASH;
    if next_seq > 0 {
        let head: Option<SignedEvent> = conn
            .query_row(
                "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                        timestamp, COALESCE(sequence, 0), prev_hash \
                 FROM signed_events \
                 WHERE sequence = ?1",
                params![next_seq],
                |row| {
                    Ok(SignedEvent {
                        id: row.get(0)?,
                        agent_id: row.get(1)?,
                        event_type: row.get(2)?,
                        payload_hash: row.get(3)?,
                        signature: row.get(4)?,
                        attest_level: row.get(5)?,
                        timestamp: row.get(6)?,
                        sequence: row.get(7)?,
                        prev_hash: row.get::<_, Option<Vec<u8>>>(8)?.unwrap_or_default(),
                        // v73: v34 backfill predates cause_hash.
                        cause_hash: None,
                        key_id: None,
                        suite_id: 0,
                    })
                },
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })?;
        if let Some(h) = head {
            let canon = if use_v2 {
                canonical_chain_bytes_v2(&h)
            } else {
                canonical_chain_bytes(&h)
            };
            let mut hasher = Sha256::new();
            hasher.update(&canon);
            prev_hash.copy_from_slice(&hasher.finalize());
        }
    }

    // Stamp each pending row in order.
    for (rowid, mut event) in pending {
        next_seq += 1;
        event.sequence = next_seq;
        event.prev_hash = prev_hash.to_vec();
        conn.execute(
            "UPDATE signed_events SET prev_hash = ?1, sequence = ?2 WHERE rowid = ?3",
            params![prev_hash.to_vec(), next_seq, rowid],
        )?;
        // Recompute prev_hash for the NEXT row.
        let canon = if use_v2 {
            canonical_chain_bytes_v2(&event)
        } else {
            canonical_chain_bytes(&event)
        };
        let mut hasher = Sha256::new();
        hasher.update(&canon);
        prev_hash.copy_from_slice(&hasher.finalize());
    }
    Ok(())
}

// -----------------------------------------------------------------
// L0.7-2 Tier A — migrations.rs §3.5 headline rigor
//
// Tests cover:
//   * Migration idempotency: running `migrate` twice from any baseline
//     produces the same schema and is a no-op the second time.
//   * Fresh-from-empty: a DB with NO tables (not even schema_version)
//     reaches CURRENT_SCHEMA_VERSION cleanly.
//   * Per-version replay: insert a row at every historical version
//     (v1..=v28) so each `if version < N` arm fires its ALTER TABLE
//     / CREATE branch.
//   * Column additions seed correct defaults on pre-existing rows
//     (v2 confidence/source, v7 metadata, v29 reflection_depth).
//   * Final schema_version row equals CURRENT_SCHEMA_VERSION.
//   * CURRENT_SCHEMA_VERSION constant matches the value advertised in
//     the module docstring (29 as of v0.7.0).
// -----------------------------------------------------------------
