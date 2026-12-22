// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic portability restore/sidecar DTOs (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies and zero imports from
//! `crate::portability`; re-exported from `crate::portability::atom_columns`
//! so existing callers compile unchanged during Phase 3A.

/// Receipt key: exact count of atoms whose `atom_of` parent was absent (#10411 F1).
pub const ATOM_PARENTS_ABSENT_KEY: &str = "atom_parents_absent";

/// Receipt key: capped warning list for absent `atom_of` parents (#10411 F1).
pub const ATOM_PARENTS_ABSENT_WARNINGS_KEY: &str = "atom_parents_absent_warnings";

/// Maximum named warnings retained before the final summary entry (#10411 F1).
pub const ATOM_PARENTS_ABSENT_WARNINGS_MAX: usize = 50;

/// Error returned when an import is rejected due to its `memory_atom_columns[]`
/// sidecar.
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

/// Atoms whose `atom_of` parent was absent: exact total plus capped warning list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AtomParentsAbsent {
    total: usize,
    named: Vec<String>,
}

impl AtomParentsAbsent {
    /// Count one atom and retain its warning message while below the cap.
    pub fn record(&mut self, warning: String) {
        self.total = self.total.saturating_add(1);
        if self.named.len() < ATOM_PARENTS_ABSENT_WARNINGS_MAX {
            self.named.push(warning);
        }
    }

    /// Exact number of atoms counted.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.total
    }

    /// Warnings as reported, ending with a summary entry when capped.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut out = self.named.clone();
        let unnamed = self.total.saturating_sub(self.named.len());
        if unnamed > 0 {
            out.push(format!(
                "{unnamed} more atom(s) with an absent atom_of parent are not named here"
            ));
        }
        out
    }

    /// Insert both receipt keys into a JSON object receipt.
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

/// Summary of applying `memory_atom_columns[]`: rows updated plus absent parents.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AtomColumnsApplied {
    pub applied: usize,
    pub parents_absent: AtomParentsAbsent,
}

/// `memory_atom_columns[]` DTO carrying the four atomisation lineage columns.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AtomColumnsDto {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atomised_into: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atom_of: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mentioned_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind_provenance: Option<String>,
}

impl AtomColumnsDto {
    /// True when none of the four atomisation columns is set.
    #[must_use]
    pub fn is_all_null(&self) -> bool {
        self.atomised_into.is_none()
            && self.atom_of.is_none()
            && self.mentioned_entity_id.is_none()
            && self.kind_provenance.is_none()
    }
}

/// Wire key for the optional atomisation-columns sidecar (#10034).
pub const SIDECAR_KEY: &str = "memory_atom_columns";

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

/// Whether a present row takes a sidecar entry (all four columns NULL on the
/// same visible memory).
#[must_use]
pub const fn present_row_takes_entry(visible: bool, same_memory: bool, all_null: bool) -> bool {
    visible && same_memory && all_null
}

/// #10411 F3a — the write-aware form of [`present_row_takes_entry`].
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

/// The refusal of an insert a table constraint suppressed while no row holds
/// the natural key (#3151).
pub const LINK_SUPPRESSED: &str = "the INSERT was suppressed by a table constraint and NO row \
     holds this (source_id, target_id, relation) at the destination";

/// The most entries `link_warnings` carries in one receipt (#10414 LOW).
pub const LINK_WARNINGS_CAP: usize = 1_000;

/// `warnings` cut to [`LINK_WARNINGS_CAP`] entries, followed by one entry
/// naming how many more were not shown when the list is longer.
#[must_use]
pub fn cap_link_warnings(warnings: &[String]) -> Vec<String> {
    let Some((shown, rest)) = warnings.split_at_checked(LINK_WARNINGS_CAP) else {
        return warnings.to_vec();
    };
    if rest.is_empty() {
        return warnings.to_vec();
    }
    let mut capped = Vec::with_capacity(LINK_WARNINGS_CAP.saturating_add(1));
    capped.extend_from_slice(shown);
    capped.push(format!("{} more link warnings not shown", rest.len()));
    capped
}
