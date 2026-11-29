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

/// Reason text: the row an entry (or an entry's `atom_of` parent) belongs to
/// was merged by this import into an existing row with another id, so the
/// columns cannot follow it (#10411 F2).
#[must_use]
pub fn reason_row_merged(id: &str, stored: &str) -> String {
    format!(
        "{SIDECAR_KEY} entry {id} names a row this import merged into the existing row \
         {stored}; its atomisation columns cannot follow it"
    )
}

/// Refuse the sidecar when an entry's row, or an entry's `atom_of` parent,
/// was merged by this import into an existing row with another id. `merged`
/// maps the bundle id to the id the store returned.
///
/// decision: refuse over following the merge, because following would write
/// the columns onto a row that was already present, which the module rule
/// forbids, and skipping would let the import report success with the
/// columns dropped (#10411 F2).
///
/// # Errors
///
/// [`AtomColumnsRefused`] naming the first entry, in sidecar order.
pub fn check_merged(
    entries: &[AtomColumnsDto],
    merged: &std::collections::HashMap<String, String>,
) -> std::result::Result<(), AtomColumnsRefused> {
    if merged.is_empty() {
        return Ok(());
    }
    for e in entries {
        if let Some(stored) = merged.get(&e.id) {
            return Err(AtomColumnsRefused {
                reason: reason_row_merged(&e.id, stored),
            });
        }
        if let Some(target) = e.atom_of.as_deref()
            && let Some(stored) = merged.get(target)
        {
            return Err(AtomColumnsRefused {
                reason: reason_row_merged(target, stored),
            });
        }
    }
    Ok(())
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

/// #10411 F3a — the one rule every import path applies to an entry whose row
/// was already present under its own id before this import: the entry is
/// applied only when that row is recall-visible, is the same memory as the
/// bundle's row (`same_memory`: title and content equal) and all four of its
/// columns are NULL, so filling them overwrites no stored value. Otherwise
/// the present row keeps its own columns and the entry is skipped.
///
/// decision: fill an identical all-NULL row over skipping every present row,
/// because the postgres admin import commits per row (#10400) and its retry
/// after a 409 must converge on the exact columns (#10034 rulings 3-4), and a
/// NULL is no stored value to lose.
#[must_use]
pub const fn present_row_takes_entry(visible: bool, same_memory: bool, all_null: bool) -> bool {
    visible && same_memory && all_null
}

/// #10411 F3a — the write-aware form of [`present_row_takes_entry`] for the
/// two admin imports and `migrate`, whose upsert lets the newer of a present row and the
/// bundle's row win: a present row that was the same memory before the write
/// takes the entry only when its columns were all NULL; a present row that
/// diverged takes it only when the write replaced it with the bundle's copy
/// (`after_same`), because the row then holds the bundle's memory and its
/// columns follow it; a diverged row the write left keeps its own columns.
///
/// decision: decide a diverged row on the row after the write over the row
/// before it, because a newer bundle row replaces the present text and a
/// replaced row left with the destination's columns would restore the
/// exported text with columns it was never exported with.
#[must_use]
pub const fn written_row_takes_entry(
    before_same: bool,
    before_all_null: bool,
    after_same: bool,
) -> bool {
    if before_same {
        present_row_takes_entry(true, true, before_all_null)
    } else {
        after_same
    }
}

/// The ids of `entries` whose row is ALREADY present at the destination and
/// keeps its own columns under [`present_row_takes_entry`]. Read before the
/// live inserts so [`apply`] skips them. `bundle_rows` maps each bundle id to
/// its `(title, content)`.
///
/// # Errors
///
/// The underlying `SQLite` error.
pub fn keeps_own_ids(
    conn: &Connection,
    entries: &[AtomColumnsDto],
    bundle_rows: &std::collections::HashMap<&str, (&str, &str)>,
) -> Result<HashSet<String>> {
    let mut raw = conn.prepare_cached("SELECT 1 FROM memories WHERE id = ?1")?;
    let mut visible = conn.prepare_cached(&format!(
        "SELECT title, content, atomised_into IS NULL AND atom_of IS NULL \
         AND mentioned_entity_id IS NULL AND kind_provenance IS NULL \
         FROM memories WHERE id = ?1 {}",
        crate::models::lifecycle_visible_clause("")
    ))?;
    let mut out = HashSet::new();
    for e in entries {
        if !raw.exists(params![e.id])? {
            continue;
        }
        let row: Option<(String, String, bool)> = visible
            .query_row(params![e.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        let takes = match (row, bundle_rows.get(e.id.as_str())) {
            (Some((title, content, all_null)), Some((b_title, b_content))) => {
                present_row_takes_entry(true, title == *b_title && content == *b_content, all_null)
            }
            _ => false,
        };
        if !takes {
            out.insert(e.id.clone());
        }
    }
    Ok(out)
}

/// Whether the four columns of the row `id` are all NULL (an absent row
/// counts as all NULL; callers probe presence first).
///
/// # Errors
///
/// The underlying `SQLite` error.
pub fn columns_all_null(conn: &Connection, id: &str) -> Result<bool> {
    Ok(read(conn, &[id.to_string()])?.is_empty())
}

/// The one parent-presence query both backends run (`placeholder` is `?1` on
/// `SQLite`, `$1` on postgres): a row with that id in a recall-visible
/// lifecycle state (#10411 F3b).
#[must_use]
pub fn parent_present_sql(placeholder: &str) -> String {
    format!(
        "SELECT 1 FROM memories WHERE id = {placeholder} {}",
        crate::models::lifecycle_visible_clause("")
    )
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
    // #10411 F3b — a parent is present only in a recall-visible lifecycle
    // state, the same rule the postgres apply and the postgres admin
    // pre-check (`get`, which folds quarantined and tombstoned rows into
    // NotFound) use.
    let mut exists = conn.prepare_cached(&parent_present_sql("?1"))?;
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

    /// #10411 F3a: the whole truth table of both present-row rules, the
    /// expected column written out by hand.
    #[test]
    fn present_row_rules_full_truth_table_10411() {
        const PRESENT: [(bool, bool, bool, bool); 8] = [
            // (visible, same_memory, all_null) -> takes
            (false, false, false, false),
            (false, false, true, false),
            (false, true, false, false),
            (false, true, true, false),
            (true, false, false, false),
            (true, false, true, false),
            (true, true, false, false),
            (true, true, true, true),
        ];
        for (visible, same, all_null, want) in PRESENT {
            assert_eq!(
                present_row_takes_entry(visible, same, all_null),
                want,
                "{visible} {same} {all_null}"
            );
        }
        const WRITTEN: [(bool, bool, bool, bool); 8] = [
            // (before_same, before_all_null, after_same) -> takes
            (false, false, false, false),
            (false, false, true, true),
            (false, true, false, false),
            (false, true, true, true),
            (true, false, false, false),
            (true, false, true, false),
            (true, true, false, true),
            (true, true, true, true),
        ];
        for (before_same, all_null, after_same, want) in WRITTEN {
            assert_eq!(
                written_row_takes_entry(before_same, all_null, after_same),
                want,
                "{before_same} {all_null} {after_same}"
            );
        }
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
        // #10412 — the whole refusal text, not a fragment of it.
        assert_eq!(
            refused.unwrap_err().to_string(),
            "row savepoint refused: no BEGIN IMMEDIATE transaction is open (#5084)"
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
        // #10412 — the unit's own error comes back unchanged, whole.
        assert_eq!(row.unwrap_err().to_string(), "refused part-way");
        assert!(
            !conn.is_autocommit(),
            "a refused row ended the outer transaction"
        );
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

    /// #10411 F2 — an entry whose row, or whose `atom_of` parent, merged
    /// into another row refuses with the exact reason; no merge passes.
    #[test]
    fn check_merged_refuses_a_merged_row_and_a_merged_parent_10411() {
        let merged: std::collections::HashMap<String, String> =
            [("a".to_string(), "x".to_string())].into_iter().collect();
        assert_eq!(
            check_merged(&[entry("a")], &merged).unwrap_err(),
            AtomColumnsRefused {
                reason: "memory_atom_columns entry a names a row this import merged into the \
                         existing row x; its atomisation columns cannot follow it"
                    .to_string(),
            }
        );
        let mut child = entry("b");
        child.atom_of = Some("a".into());
        assert_eq!(
            check_merged(&[child], &merged).unwrap_err().reason,
            reason_row_merged("a", "x")
        );
        assert_eq!(check_merged(&[entry("b")], &merged), Ok(()));
        assert_eq!(
            check_merged(&[entry("a")], &std::collections::HashMap::new()),
            Ok(())
        );
    }

    /// #10411 F3b — one parent rule for both backends: the placeholder is
    /// the only difference, and the visibility clause is always present.
    #[test]
    fn parent_present_sql_carries_the_visibility_clause_on_both_backends_10411() {
        let vis = crate::models::lifecycle_visible_clause("");
        assert_eq!(
            parent_present_sql("?1"),
            format!("SELECT 1 FROM memories WHERE id = ?1 {vis}")
        );
        assert_eq!(
            parent_present_sql("$1"),
            format!("SELECT 1 FROM memories WHERE id = $1 {vis}")
        );
    }
}
