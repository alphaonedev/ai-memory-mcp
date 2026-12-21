// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure backend-agnostic `memory_atom_columns[]` restore sidecar helpers
//! lifted from `src/portability/atom_columns.rs` so `store` (L3) depends
//! downward instead of upward on `portability` (L4).

use std::collections::HashSet;

pub use crate::store::sal_portability_dto::{
    ATOM_PARENTS_ABSENT_KEY, ATOM_PARENTS_ABSENT_WARNINGS_KEY, ATOM_PARENTS_ABSENT_WARNINGS_MAX,
    AtomColumnsApplied, AtomColumnsDto, AtomColumnsRefused, AtomParentsAbsent,
};

/// Top-level key of the sidecar in every export format.
pub const SIDECAR_KEY: &str = "memory_atom_columns";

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
