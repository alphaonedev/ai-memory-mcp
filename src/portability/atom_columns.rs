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

/// Reason text: an entry's `atom_of` names the entry's own row.
#[must_use]
pub fn reason_atom_of_self(id: &str) -> String {
    format!("{SIDECAR_KEY} entry {id} has atom_of {id}, the atom itself")
}

/// Reason text: an entry is on an `atom_of` chain inside the sidecar that
/// returns to itself.
#[must_use]
pub fn reason_atom_of_cycle(id: &str) -> String {
    format!("{SIDECAR_KEY} entry {id} is on an atom_of cycle inside this sidecar")
}

/// #10411 F1 — receipt key: the exact, uncapped number of atoms whose
/// `atom_of` parent was absent. On an import receipt each was restored with
/// `atom_of` NULL; on an export body each names a parent the export does not
/// carry.
pub const ATOM_PARENTS_ABSENT_KEY: &str = "atom_parents_absent";

/// #10411 F1 — receipt key: the capped list naming each such atom and its
/// absent parent, ending in one "more" entry when the cap is reached.
pub const ATOM_PARENTS_ABSENT_WARNINGS_KEY: &str = "atom_parents_absent_warnings";

/// #10411 F1 (3-agent vote (71472661) A-2) — how many atoms the warnings list
/// names before its final "more" entry; the count stays exact.
pub const ATOM_PARENTS_ABSENT_WARNINGS_MAX: usize = 50;

/// #10411 F1 — the atoms whose `atom_of` parent was absent: the exact total
/// and the first [`ATOM_PARENTS_ABSENT_WARNINGS_MAX`] warnings.
///
/// decision: a capped list plus an exact count over an uncapped list,
/// because a 100K-atom sidecar with every parent left out must not grow the
/// receipt without bound, and the count keeps the loss exact (vote A-2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AtomParentsAbsent {
    total: usize,
    named: Vec<String>,
}

impl AtomParentsAbsent {
    /// Count one atom and name it while the list is under the cap.
    pub fn record(&mut self, warning: String) {
        self.total = self.total.saturating_add(1);
        if self.named.len() < ATOM_PARENTS_ABSENT_WARNINGS_MAX {
            self.named.push(warning);
        }
    }

    /// The exact number of atoms counted.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.total
    }

    /// The warnings as reported: every named atom, then one entry for the
    /// atoms the cap left unnamed (only when there are any).
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut out = self.named.clone();
        let unnamed = self.total.saturating_sub(self.named.len());
        if unnamed > 0 {
            out.push(warning_more(unnamed));
        }
        out
    }

    /// Insert both receipt keys into a JSON object receipt (a non-object
    /// receipt is left as it is; every caller builds an object).
    pub fn insert_into(&self, receipt: &mut serde_json::Value) {
        if let Some(obj) = receipt.as_object_mut() {
            obj.insert(ATOM_PARENTS_ABSENT_KEY.to_string(), self.total.into());
            obj.insert(
                ATOM_PARENTS_ABSENT_WARNINGS_KEY.to_string(),
                self.warnings().into(),
            );
        }
    }
}

/// #10411 F1 — what an apply did: the rows it updated and the atoms it
/// restored with `atom_of` NULL because their parent was absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AtomColumnsApplied {
    /// Rows whose four columns were written (atoms in `parents_absent`
    /// included).
    pub applied: usize,
    /// Atoms written with `atom_of` NULL.
    pub parents_absent: AtomParentsAbsent,
}

/// Warning text: an atom's parent has no row at the destination.
#[must_use]
pub fn warning_parent_absent(id: &str, parent: &str) -> String {
    format!(
        "{SIDECAR_KEY} entry {id}: atom_of parent {parent} is not present at the destination; \
         the atom was restored with atom_of NULL"
    )
}

/// Warning text: an atom's parent row is at the destination in a lifecycle
/// state no reader sees (quarantined, tombstoned), so it counts as absent
/// (F3b, vote A-5).
#[must_use]
pub fn warning_parent_not_visible(id: &str, parent: &str, state: &str) -> String {
    format!(
        "{SIDECAR_KEY} entry {id}: atom_of parent {parent} is present at the destination but \
         {state}, so it counts as absent; the atom was restored with atom_of NULL"
    )
}

/// Warning text (export): an atom's parent is not carried by this export.
#[must_use]
pub fn warning_parent_left_out(id: &str, parent: &str) -> String {
    format!(
        "{SIDECAR_KEY} entry {id}: atom_of parent {parent} is not in this export; an import \
         restores the atom with atom_of NULL unless the parent is present at the destination"
    )
}

/// Warning text: the final entry of a capped warnings list.
#[must_use]
pub fn warning_more(unnamed: usize) -> String {
    format!("{unnamed} more atom(s) with an absent atom_of parent are not named here")
}

/// The CLI stderr line an export prints when it leaves parents out.
#[must_use]
pub fn export_warning_line(left_out: &AtomParentsAbsent) -> String {
    format!(
        "warning: {} atom(s) in {SIDECAR_KEY} name an atom_of parent this export does not \
         carry; an import restores them with atom_of NULL unless the parent is present at the \
         destination",
        left_out.total()
    )
}

/// #10411 F1 (vote A-6) — the export-time count: the entries whose `atom_of`
/// parent is not among `carried` (the ids this export carries). An import
/// can count more, because it also depends on the destination's state.
#[must_use]
pub fn parents_left_out(entries: &[AtomColumnsDto], carried: &[String]) -> AtomParentsAbsent {
    let carried: HashSet<&str> = carried.iter().map(String::as_str).collect();
    let mut out = AtomParentsAbsent::default();
    for e in entries {
        if let Some(parent) = e.atom_of.as_deref()
            && !carried.contains(parent)
        {
            out.record(warning_parent_left_out(&e.id, parent));
        }
    }
    out
}

/// Record one absent parent. `state` is the parent row's lifecycle state
/// when a row with that id exists at the destination (`None`: no row).
pub fn record_absent(out: &mut AtomParentsAbsent, id: &str, parent: &str, state: Option<&str>) {
    match state {
        Some(state) => out.record(warning_parent_not_visible(id, parent, state)),
        None => out.record(warning_parent_absent(id, parent)),
    }
}

/// The one parent-state query both backends run when a parent is not
/// visible (`placeholder` as in [`parent_present_sql`]): the lifecycle state
/// of a row with that id, if any.
#[must_use]
pub fn parent_state_sql(placeholder: &str) -> String {
    format!(
        "SELECT COALESCE({}, '') FROM memories WHERE id = {placeholder}",
        crate::models::field_names::LIFECYCLE_STATE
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
        if e.atom_of.as_deref() == Some(e.id.as_str()) {
            return Err(AtomColumnsRefused {
                reason: reason_atom_of_self(&e.id),
            });
        }
    }
    check_no_cycle(entries)
}

/// Refuse an `atom_of` chain inside the sidecar that returns to an entry it
/// already passed. Every entry enters the walk once via a single
/// pass-stamped map (no per-iteration `HashSet::drain` scan), so the check
/// stays strictly O(N) in any sidecar order, including reversed 100K chains
/// (ids are unique here: [`check_bundle`] refused repeats).
fn check_no_cycle(entries: &[AtomColumnsDto]) -> std::result::Result<(), AtomColumnsRefused> {
    let parent: std::collections::HashMap<&str, &str> = entries
        .iter()
        .filter_map(|e| e.atom_of.as_deref().map(|p| (e.id.as_str(), p)))
        .collect();
    let mut visit: std::collections::HashMap<&str, usize> =
        std::collections::HashMap::with_capacity(entries.len());
    for (pass, e) in entries.iter().enumerate() {
        let mut at = e.id.as_str();
        loop {
            match visit.get(at).copied() {
                Some(seen_pass) if seen_pass == pass => {
                    return Err(AtomColumnsRefused {
                        reason: reason_atom_of_cycle(at),
                    });
                }
                Some(_) => break,
                None => {
                    visit.insert(at, pass);
                    match parent.get(at) {
                        Some(next) => at = next,
                        None => break,
                    }
                }
            }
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
/// open transaction: this opens none of its own). Entries for rows this
/// import did not write are skipped.
///
/// #10411 F1 (3-agent vote (71472661)) — an entry whose `atom_of` parent is
/// not recall-visible at the destination (no row, or a quarantined or
/// tombstoned row) is written with `atom_of` NULL and its other three
/// columns intact, and is counted and named in the outcome; the import goes
/// on. The bundle's sidecar is not changed (vote A-3).
///
/// decision: decide each parent inside this transaction after every bundle
/// row is written, over a pre-pass before the writes, because the parent
/// check and the write then see the same rows (no check-then-use gap) and a
/// parent later in the bundle's file order is already written (order does
/// not matter).
///
/// # Errors
///
/// [`AtomColumnsRefused`] (as `anyhow`) when an entry's own row is absent;
/// the caller's transaction must then roll back. Otherwise the underlying
/// `SQLite` error.
pub fn apply(
    conn: &Connection,
    entries: &[AtomColumnsDto],
    written: &dyn Fn(&str) -> bool,
) -> Result<AtomColumnsApplied> {
    // #10411 F3b — a parent is present only in a recall-visible lifecycle
    // state, the same rule the postgres apply uses.
    let mut exists = conn.prepare_cached(&parent_present_sql("?1"))?;
    let mut state = conn.prepare_cached(&parent_state_sql("?1"))?;
    let mut update = conn.prepare_cached(
        "UPDATE memories SET atomised_into = ?2, atom_of = ?3, \
         mentioned_entity_id = ?4, kind_provenance = ?5 WHERE id = ?1",
    )?;
    let mut out = AtomColumnsApplied::default();
    for e in entries.iter().filter(|e| written(&e.id)) {
        let mut atom_of = e.atom_of.as_deref();
        if let Some(target) = atom_of
            && !exists.exists(params![target])?
        {
            let found: Option<String> =
                state.query_row(params![target], |r| r.get(0)).optional()?;
            record_absent(
                &mut out.parents_absent,
                &e.id,
                target,
                found.as_deref().map(state_label),
            );
            atom_of = None;
        }
        let changed = update.execute(params![
            e.id,
            e.atomised_into,
            atom_of,
            e.mentioned_entity_id,
            e.kind_provenance
        ])?;
        if changed == 0 {
            return Err(AtomColumnsRefused {
                reason: reason_row_absent(&e.id),
            }
            .into());
        }
        out.applied = out.applied.saturating_add(1);
    }
    Ok(out)
}

/// The label a parent's stored lifecycle state gets in a warning (the state
/// itself; an empty value never reaches here because a NULL state is
/// recall-visible, and is named rather than printed blank).
#[must_use]
pub fn state_label(state: &str) -> &str {
    if state.is_empty() {
        "in no lifecycle state"
    } else {
        state
    }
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

    fn atom(id: &str, parent: &str) -> AtomColumnsDto {
        AtomColumnsDto {
            atom_of: Some(parent.into()),
            ..entry(id)
        }
    }

    /// #10411 F1 (vote A-9) — the two NEW refusal texts, exact: an entry
    /// whose `atom_of` is itself, and an `atom_of` cycle inside the sidecar.
    #[test]
    fn check_bundle_refuses_a_self_parent_and_a_cycle_with_the_exact_text_10411() {
        let ids: HashSet<&str> = ["a", "b", "c"].into_iter().collect();
        assert_eq!(
            check_bundle(&[atom("a", "a")], &ids).unwrap_err().reason,
            "memory_atom_columns entry a has atom_of a, the atom itself"
        );
        assert_eq!(
            check_bundle(&[atom("a", "b"), atom("b", "c"), atom("c", "a")], &ids)
                .unwrap_err()
                .reason,
            "memory_atom_columns entry a is on an atom_of cycle inside this sidecar"
        );
        // A chain that ends outside the sidecar is no cycle, in either order.
        assert_eq!(
            check_bundle(&[atom("a", "b"), atom("b", "zz")], &ids),
            Ok(())
        );
        assert_eq!(
            check_bundle(&[atom("b", "zz"), atom("a", "b")], &ids),
            Ok(())
        );
    }

    /// #10411 F1 (vote A-2) — the count stays exact past the cap, the list
    /// names the first 50 and ends with one "more" entry.
    #[test]
    fn parents_absent_count_is_exact_and_the_list_is_capped_10411() {
        let mut out = AtomParentsAbsent::default();
        for i in 0..=ATOM_PARENTS_ABSENT_WARNINGS_MAX {
            record_absent(&mut out, &format!("a{i}"), "p", None);
        }
        assert_eq!(out.total(), 51);
        let warnings = out.warnings();
        assert_eq!(warnings.len(), 51);
        assert_eq!(
            warnings[0],
            "memory_atom_columns entry a0: atom_of parent p is not present at the destination; \
             the atom was restored with atom_of NULL"
        );
        assert_eq!(
            warnings[50],
            "1 more atom(s) with an absent atom_of parent are not named here"
        );
        let mut receipt = serde_json::json!({});
        out.insert_into(&mut receipt);
        assert_eq!(receipt["atom_parents_absent"], 51);
        assert_eq!(
            receipt["atom_parents_absent_warnings"]
                .as_array()
                .map(Vec::len),
            Some(51)
        );
        // At the cap exactly there is no "more" entry.
        let mut at_cap = AtomParentsAbsent::default();
        for i in 0..ATOM_PARENTS_ABSENT_WARNINGS_MAX {
            record_absent(&mut at_cap, &format!("a{i}"), "p", None);
        }
        assert_eq!(at_cap.warnings().len(), ATOM_PARENTS_ABSENT_WARNINGS_MAX);
        assert_eq!(
            AtomParentsAbsent::default().warnings(),
            Vec::<String>::new()
        );
    }

    /// #10411 F1 (vote A-5) — a quarantined parent gets its own text.
    #[test]
    fn record_absent_names_a_quarantined_parent_apart_from_an_absent_one_10411() {
        let mut out = AtomParentsAbsent::default();
        record_absent(&mut out, "a", "p", Some("quarantined"));
        record_absent(&mut out, "b", "q", None);
        assert_eq!(
            out.warnings(),
            vec![
                "memory_atom_columns entry a: atom_of parent p is present at the destination but \
                 quarantined, so it counts as absent; the atom was restored with atom_of NULL"
                    .to_string(),
                "memory_atom_columns entry b: atom_of parent q is not present at the destination; \
                 the atom was restored with atom_of NULL"
                    .to_string(),
            ]
        );
        assert_eq!(state_label(""), "in no lifecycle state");
    }

    /// #10411 F1 (vote A-6) — the export count: an entry whose parent the
    /// export carries is not counted, in either order.
    #[test]
    fn parents_left_out_counts_only_parents_the_export_does_not_carry_10411() {
        let carried = ["p".to_string(), "a".to_string()];
        let left = parents_left_out(&[atom("a", "p"), atom("b", "gone"), entry("p")], &carried);
        assert_eq!(left.total(), 1);
        assert_eq!(
            left.warnings(),
            vec![
                "memory_atom_columns entry b: atom_of parent gone is not in this export; an \
                 import restores the atom with atom_of NULL unless the parent is present at the \
                 destination"
                    .to_string()
            ]
        );
        assert_eq!(
            export_warning_line(&left),
            "warning: 1 atom(s) in memory_atom_columns name an atom_of parent this export does \
             not carry; an import restores them with atom_of NULL unless the parent is present \
             at the destination"
        );
    }

    /// #10411 F1 — the SQLite apply into a store whose parent is absent,
    /// present-but-quarantined, or written later in the entry list.
    #[test]
    fn apply_restores_an_absent_parent_as_null_and_counts_it_10411() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE memories (id TEXT PRIMARY KEY, lifecycle_state TEXT, \
             atomised_into INTEGER, atom_of TEXT, mentioned_entity_id TEXT, \
             kind_provenance TEXT);
             INSERT INTO memories (id) VALUES ('a'), ('b'), ('c'), ('p');
             INSERT INTO memories (id, lifecycle_state) VALUES ('q', 'quarantined');",
        )
        .unwrap();
        let mut a = atom("a", "gone");
        a.mentioned_entity_id = Some("e".into());
        a.kind_provenance = Some("declared".into());
        // `c` names `p`, which comes AFTER it in the entry list.
        let entries = [a, atom("b", "q"), atom("c", "p"), entry("p")];
        let out = apply(&conn, &entries, &|_| true).unwrap();
        assert_eq!(out.applied, 4);
        assert_eq!(out.parents_absent.total(), 2);
        let row: (Option<i64>, Option<String>, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT atomised_into, atom_of, mentioned_entity_id, kind_provenance \
                 FROM memories WHERE id = 'a'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            row,
            (Some(1), None, Some("e".into()), Some("declared".into()))
        );
        let of = |id: &str| -> Option<String> {
            conn.query_row("SELECT atom_of FROM memories WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .unwrap()
        };
        assert_eq!(of("b"), None);
        assert_eq!(of("c"), Some("p".into()));
        assert_eq!(
            out.parents_absent.warnings(),
            vec![
                warning_parent_absent("a", "gone"),
                warning_parent_not_visible("b", "q", "quarantined")
            ]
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
