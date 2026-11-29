//! The `memory_atom_columns[]` restore sidecar on SQLite (issues #10029,
//! #10031, #10034).
//!
//! `Memory` does not carry the four restore-only atomisation columns
//! (`atomised_into`, `atom_of`, `mentioned_entity_id`, `kind_provenance`), so
//! every export then import path dropped them. Each exporter now reads them
//! for the rows it carries ([`read`]) and each importer checks the entries
//! against the bundle ([`check_bundle`]) and writes them after the live rows,
//! inside the import's own transaction ([`apply`]).
//!
//! decision: apply an entry only to a row THIS import wrote over overwriting
//! a row that was already present, because an import never overwrites a
//! durable row's text either (idempotent, covenant and refused rows keep the
//! destination's state); an entry for such a row is skipped, not refused.

use std::collections::HashSet;

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};

use super::dto::AtomColumnsDto;

/// Top-level key of the sidecar in every export format.
pub const SIDECAR_KEY: &str = "memory_atom_columns";

/// An import refused because of the sidecar. Every refusal rolls the whole
/// import back; `reason` is the exact operator-facing text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomColumnsRefused {
    /// Exact reason, naming the offending id.
    pub reason: String,
}

impl std::fmt::Display for AtomColumnsRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "import REJECTED: {}; NO rows were applied", self.reason)
    }
}

impl std::error::Error for AtomColumnsRefused {}

/// Reason text: a sidecar entry names an id the bundle's `memories[]` lacks.
#[must_use]
pub fn reason_id_not_in_bundle(id: &str) -> String {
    format!("{SIDECAR_KEY} entry {id} names no row in this bundle's memories[]")
}

/// Reason text: a sidecar entry is repeated.
#[must_use]
pub fn reason_duplicate_id(id: &str) -> String {
    format!("{SIDECAR_KEY} carries more than one entry for {id}")
}

/// Reason text: an entry's `atom_of` parent is absent at the destination.
#[must_use]
pub fn reason_atom_of_absent(id: &str, target: &str) -> String {
    format!(
        "{SIDECAR_KEY} entry {id} has atom_of {target}, which is not present at the destination"
    )
}

/// Reason text: the row an entry belongs to vanished before the apply.
#[must_use]
pub fn reason_row_absent(id: &str) -> String {
    format!("{SIDECAR_KEY} entry {id} names a row that is not present at the destination")
}

/// Reason text: an `atomised_into` value that postgres `INTEGER` cannot hold.
#[must_use]
pub fn reason_atomised_into_range(id: &str, value: i64) -> String {
    format!(
        "{SIDECAR_KEY} entry {id} has atomised_into {value}, outside the destination's INTEGER range"
    )
}

/// Reason text for the one postgres admin-import case that cannot be
/// all-or-nothing (#10034 ruling point 3): rows the sidecar needs were
/// refused by the per-row rules after other rows were already written.
#[must_use]
pub fn reason_rows_refused(refused: &[String], written: usize) -> String {
    format!(
        "{SIDECAR_KEY} not applied: the row(s) {} it needs were refused by this import; \
         {written} row(s) were written without atomisation columns; remove the cause and \
         run the import again",
        refused.join(", ")
    )
}

/// Reason text: the postgres admin import wrote its rows, then the one
/// sidecar transaction refused (`detail` is the refusal) and rolled back.
#[must_use]
pub fn reason_apply_refused(detail: &str, written: usize) -> String {
    format!(
        "{SIDECAR_KEY} not applied: {detail}; {written} row(s) were written without \
         atomisation columns; remove the cause and run the import again"
    )
}

/// The ids the sidecar needs written by this import (each entry's own row
/// and each `atom_of` parent the bundle carries) that `written` lacks, sorted
/// and without repeats. Empty means the sidecar can be applied.
#[must_use]
pub fn unwritten_needed(
    entries: &[AtomColumnsDto],
    bundle_ids: &HashSet<&str>,
    written: &HashSet<&str>,
) -> Vec<String> {
    let mut out: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for e in entries {
        if !written.contains(e.id.as_str()) {
            out.insert(e.id.as_str());
        }
        if let Some(target) = e.atom_of.as_deref()
            && bundle_ids.contains(target)
            && !written.contains(target)
        {
            out.insert(target);
        }
    }
    out.into_iter().map(str::to_string).collect()
}

/// Read the four columns of `ids`, in `ids` order, skipping absent rows and
/// rows whose four columns are all NULL (vote A-2: such rows get no entry).
///
/// # Errors
///
/// The underlying `SQLite` error.
pub fn read(conn: &Connection, ids: &[String]) -> Result<Vec<AtomColumnsDto>> {
    let mut stmt = conn.prepare_cached(
        "SELECT atomised_into, atom_of, mentioned_entity_id, kind_provenance \
         FROM memories WHERE id = ?1",
    )?;
    let mut out = Vec::new();
    for id in ids {
        let row = stmt
            .query_row(params![id], |r| {
                Ok(AtomColumnsDto {
                    id: id.clone(),
                    atomised_into: r.get(0)?,
                    atom_of: r.get(1)?,
                    mentioned_entity_id: r.get(2)?,
                    kind_provenance: r.get(3)?,
                })
            })
            .optional()?;
        if let Some(entry) = row
            && !entry.is_all_null()
        {
            out.push(entry);
        }
    }
    Ok(out)
}

/// Check every entry against the bundle before any write: its id must be a
/// row of the bundle's `memories[]` and appear once.
///
/// # Errors
///
/// [`AtomColumnsRefused`] naming the first offending id.
pub fn check_bundle(
    entries: &[AtomColumnsDto],
    bundle_ids: &HashSet<&str>,
) -> std::result::Result<(), AtomColumnsRefused> {
    let mut seen: HashSet<&str> = HashSet::with_capacity(entries.len());
    for e in entries {
        if !bundle_ids.contains(e.id.as_str()) {
            return Err(AtomColumnsRefused {
                reason: reason_id_not_in_bundle(&e.id),
            });
        }
        if !seen.insert(e.id.as_str()) {
            return Err(AtomColumnsRefused {
                reason: reason_duplicate_id(&e.id),
            });
        }
    }
    Ok(())
}

/// The ids of `entries` that are ALREADY present at the destination. Read
/// before the live inserts so [`apply`] can tell the rows this import wrote.
///
/// # Errors
///
/// The underlying `SQLite` error.
pub fn present_ids(conn: &Connection, entries: &[AtomColumnsDto]) -> Result<HashSet<String>> {
    let mut stmt = conn.prepare_cached("SELECT 1 FROM memories WHERE id = ?1")?;
    let mut out = HashSet::new();
    for e in entries {
        if stmt.exists(params![e.id])? {
            out.insert(e.id.clone());
        }
    }
    Ok(out)
}

/// Write the entries whose row `written` names, on `conn` (the caller's
/// open transaction: this opens none of its own). Returns how many rows were
/// updated. Entries for rows this import did not write are skipped.
///
/// # Errors
///
/// [`AtomColumnsRefused`] (as `anyhow`) when an entry's `atom_of` parent or
/// its own row is absent; the caller's transaction must then roll back.
/// Otherwise the underlying `SQLite` error.
pub fn apply(
    conn: &Connection,
    entries: &[AtomColumnsDto],
    written: &dyn Fn(&str) -> bool,
) -> Result<usize> {
    let mut exists = conn.prepare_cached("SELECT 1 FROM memories WHERE id = ?1")?;
    let mut update = conn.prepare_cached(
        "UPDATE memories SET atomised_into = ?2, atom_of = ?3, \
         mentioned_entity_id = ?4, kind_provenance = ?5 WHERE id = ?1",
    )?;
    let mut applied = 0usize;
    for e in entries.iter().filter(|e| written(&e.id)) {
        if let Some(target) = e.atom_of.as_deref()
            && !exists.exists(params![target])?
        {
            return Err(AtomColumnsRefused {
                reason: reason_atom_of_absent(&e.id, target),
            }
            .into());
        }
        let changed = update.execute(params![
            e.id,
            e.atomised_into,
            e.atom_of,
            e.mentioned_entity_id,
            e.kind_provenance
        ])?;
        if changed == 0 {
            return Err(AtomColumnsRefused {
                reason: reason_row_absent(&e.id),
            }
            .into());
        }
        applied += 1;
    }
    Ok(applied)
}

/// Run one row's writes under a `SAVEPOINT` inside the caller's open
/// transaction, so a row the store refuses part-way leaves none of its
/// statements behind while the import goes on to the next row.
///
/// decision: a raw `SAVEPOINT` per row over joining the import transaction
/// bare, because `in_write_txn` joins an outer transaction without one, and a
/// row refused after its first statement would otherwise commit half-written
/// with the rest of the import (#10029, vote A-3).
///
/// A `SAVEPOINT` issued in autocommit opens a DEFERRED transaction (#5084),
/// so this refuses unless the caller already holds one (every caller opens
/// it with `WriteTxn::begin`, BEGIN IMMEDIATE).
///
/// # Errors
///
/// A refusal when no transaction is open, `unit`'s own error after the
/// savepoint is rolled back, or the `SAVEPOINT` / `RELEASE` / `ROLLBACK TO`
/// failure itself.
pub fn in_row_savepoint<T>(conn: &Connection, unit: impl FnOnce() -> Result<T>) -> Result<T> {
    if conn.is_autocommit() {
        anyhow::bail!("row savepoint refused: no BEGIN IMMEDIATE transaction is open (#5084)");
    }
    conn.execute_batch("SAVEPOINT import_row")?;
    match unit() {
        Ok(out) => {
            conn.execute_batch("RELEASE import_row")?;
            Ok(out)
        }
        Err(e) => match conn.execute_batch("ROLLBACK TO import_row; RELEASE import_row") {
            Ok(()) => Err(e),
            Err(rb) => Err(e.context(format!("row savepoint rollback failed: {rb}"))),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str) -> AtomColumnsDto {
        AtomColumnsDto {
            id: id.into(),
            atomised_into: Some(1),
            atom_of: None,
            mentioned_entity_id: None,
            kind_provenance: None,
        }
    }

    #[test]
    fn check_bundle_refuses_an_absent_id_and_a_repeat_10031() {
        let ids: HashSet<&str> = ["a"].into_iter().collect();
        assert_eq!(
            check_bundle(&[entry("b")], &ids).unwrap_err().reason,
            "memory_atom_columns entry b names no row in this bundle's memories[]"
        );
        assert_eq!(
            check_bundle(&[entry("a"), entry("a")], &ids)
                .unwrap_err()
                .reason,
            "memory_atom_columns carries more than one entry for a"
        );
        assert!(check_bundle(&[entry("a")], &ids).is_ok());
    }

    /// #5084: a row savepoint never opens a DEFERRED transaction of its own,
    /// and inside BEGIN IMMEDIATE a refused row leaves none of its writes.
    #[test]
    fn row_savepoint_refuses_autocommit_and_rolls_back_a_refused_row_10029() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE t (v INTEGER)").unwrap();
        let mut ran = false;
        let refused = in_row_savepoint(&conn, || {
            ran = true;
            Ok(())
        });
        assert!(
            refused
                .unwrap_err()
                .to_string()
                .contains("no BEGIN IMMEDIATE")
        );
        assert!(!ran, "the unit ran without an open transaction");
        assert!(
            conn.is_autocommit(),
            "a refused savepoint opened a transaction"
        );

        let txn = crate::storage::connection::WriteTxn::begin(&conn).unwrap();
        let row = in_row_savepoint(&conn, || -> Result<()> {
            conn.execute("INSERT INTO t (v) VALUES (1)", [])?;
            anyhow::bail!("refused part-way")
        });
        assert!(row.is_err());
        in_row_savepoint(&conn, || -> Result<()> {
            conn.execute("INSERT INTO t (v) VALUES (2)", [])?;
            Ok(())
        })
        .unwrap();
        txn.commit().unwrap();
        let kept: Vec<i64> = conn
            .prepare("SELECT v FROM t")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(kept, vec![2]);
    }
}
