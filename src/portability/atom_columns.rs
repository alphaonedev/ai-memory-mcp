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

pub use crate::storage::portability_sqlite::{
    atom_columns_apply as apply, atom_columns_read as read, columns_all_null, in_row_savepoint,
};
pub use crate::store::sal_portability::atom_columns_pure::{
    ATOM_PARENTS_ABSENT_KEY, ATOM_PARENTS_ABSENT_WARNINGS_KEY, ATOM_PARENTS_ABSENT_WARNINGS_MAX,
    AtomColumnsApplied, AtomColumnsRefused, AtomParentsAbsent, SIDECAR_KEY, check_bundle,
    check_merged, export_warning_line, parent_present_sql, parent_state_sql, parents_left_out,
    present_row_takes_entry, reason_apply_refused, reason_atom_of_cycle, reason_atom_of_self,
    reason_atomised_into_range, reason_duplicate_id, reason_id_not_in_bundle, reason_row_absent,
    reason_row_merged, reason_rows_refused, record_absent, state_label, unwritten_needed,
    warning_more, warning_parent_absent, warning_parent_left_out, warning_parent_not_visible,
    written_row_takes_entry,
};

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
