// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure helper routines for `ai-memory import` receipts, link parsing, and
//! redaction-overwrite checks.

use super::super::types::ImportArgs;
use crate::cli::CliOutput;
use crate::db;
use crate::models;
use anyhow::Result;

/// #10411 F1 (3-agent vote (71472661)) — the text-receipt rows for the atoms
/// an import restored with `atom_of` NULL: one count line and the capped,
/// named list, on stderr. Nothing is written when there are none.
pub(in crate::cli::io) fn write_parents_absent(
    absent: &crate::portability::atom_columns::AtomParentsAbsent,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    write_parents_absent_lines(absent.total(), &absent.warnings(), out)
}

pub(in crate::cli::io) fn write_parents_absent_lines(
    total: usize,
    warnings: &[String],
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if total == 0 {
        return Ok(());
    }
    writeln!(
        out.stderr,
        "warning: {total} atom(s) restored with atom_of NULL because the parent is absent"
    )?;
    for w in warnings {
        writeln!(out.stderr, "  {w}")?;
    }
    Ok(())
}

/// #10411 F1 (vote A-6) — the one stderr line an export prints when its
/// sidecar names parents the export does not carry. Nothing is written when
/// there are none.
pub(in crate::cli::io) fn write_parents_left_out(
    left_out: &crate::portability::atom_columns::AtomParentsAbsent,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if left_out.total() > 0 {
        writeln!(
            out.stderr,
            "{}",
            crate::portability::atom_columns::export_warning_line(left_out)
        )?;
    }
    Ok(())
}

/// v1.0.0 #3405 — report the edges a bundle named but does not carry, and
/// return how many of them count toward the non-zero exit.
///
/// The skip itself is NOT optional and NOT silenceable: a dangling edge can
/// never be materialised (`memory_links` carries `REFERENCES memories(id)`
/// and `db::open` sets `PRAGMA foreign_keys=ON`), and it is always written to
/// the operator channel. `--allow-dangling` decides ONLY the exit code, the
/// same ratchet shape as `export --expect-withheld` (#2490): the default is
/// fail-closed, and the acknowledgement is an explicit operator act recorded
/// in the report rather than a mute that also hides the NEXT defect.
pub(in crate::cli::io) fn account_dangling_links(
    dangling: usize,
    args: &ImportArgs,
    out: &mut CliOutput<'_>,
) -> Result<usize> {
    if dangling == 0 {
        return Ok(0);
    }
    if args.allow_dangling {
        writeln!(
            out.stderr,
            "note: {dangling} edge(s) in this bundle name an endpoint memory the bundle does \
             not itself carry; --allow-dangling was passed, so they were SKIPPED and are NOT \
             counted against the exit code. Every other row and edge was applied. The stored \
             graph is smaller than the bundle claims (#3405)."
        )?;
        return Ok(0);
    }
    writeln!(
        out.stderr,
        "ERROR: {dangling} edge(s) in this bundle name an endpoint memory the bundle does not \
         itself carry — a DANGLING artifact. `memory_links` carries `REFERENCES memories(id)`, \
         so the destination cannot materialise them and cannot invent the missing rows; they \
         were SKIPPED and every other row and edge was applied. Re-export from a binary \
         carrying the #3405 producer fix (an export no longer emits edges it withheld the \
         endpoint of), or pass --allow-dangling to accept the incomplete graph."
    )?;
    Ok(dangling)
}

/// v1.0.0 #2490 — decide the `import` exit code from the count of rows /
/// edges the destination could NOT faithfully reconstruct.
///
/// Pre-fix, `import` returned `Ok(())` unconditionally: a bundle in which
/// every memory was refused and every link silently vanished still reported
/// success. That is the #2444 false-success class on the RESTORE side, which
/// is strictly worse than on the backup side — it is the moment the operator
/// has already lost the original.
///
/// Covenant-honoured skips are deliberately NOT counted by the caller (see
/// the call sites): a destination forget tombstone and a dest-archived id are
/// the substrate doing its job, and they recur on every repeat restore.
pub(in crate::cli::io) fn import_exit_code(refused: usize, out: &mut CliOutput<'_>) -> Result<i32> {
    if refused == 0 {
        return Ok(0);
    }
    writeln!(
        out.stderr,
        "ERROR: this import was INCOMPLETE — {refused} row(s)/edge(s) in the bundle could not \
         be applied (see the per-row reasons above). The destination does NOT hold a faithful \
         copy of the bundle. Exiting {} so a restore job cannot mistake it for a complete one \
         (#2490).",
        crate::export_scope::EXIT_EXPORT_INCOMPLETE
    )?;
    Ok(crate::export_scope::EXIT_EXPORT_INCOMPLETE)
}

/// v1.0.0 #2490 — deserialize the `links` array ELEMENT BY ELEMENT.
///
/// Returns the edges that parsed plus one operator-facing reason per edge
/// that did not. The pre-fix whole-array `unwrap_or_default()` meant one
/// bad edge silently discarded every good one; confining the failure keeps
/// the rest of the graph and makes the loss reportable.
pub(in crate::cli::io) fn parse_links_leniently(
    raw: Option<&serde_json::Value>,
) -> (Vec<models::MemoryLink>, Vec<String>) {
    let mut parsed = Vec::new();
    let mut malformed = Vec::new();
    let Some(serde_json::Value::Array(items)) = raw else {
        return (parsed, malformed);
    };
    for (idx, item) in items.iter().enumerate() {
        match serde_json::from_value::<models::MemoryLink>(item.clone()) {
            Ok(link) => parsed.push(link),
            Err(e) => malformed.push(format!(
                "link[{idx}] {}->{}: refused — the bundle entry did not parse ({e}); \
                 the rest of the graph was still applied (#2490)",
                item.get("source_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("<absent>"),
                item.get("target_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("<absent>"),
            )),
        }
    }
    (parsed, malformed)
}

/// v1.0.0 #2490 — would applying `incoming` REPLACE a live, unmasked
/// destination row with a secret-screen-masked one?
///
/// Returns the operator-facing reason when the write would destroy readable
/// content, `None` when it is safe.
///
/// The check is deliberately narrow: masking is only a problem when it
/// OVERWRITES something better. A masked row landing where the destination
/// has nothing loses no information (the artifact is all that survives), and
/// a masked row landing on an already-masked row is a no-op. Both are
/// admitted.
///
/// # The probe NEVER aborts the import
///
/// `db::get` is pinned to [`crate::storage::DecryptFailurePolicy::FailClosed`]
/// (env #146), so a destination row whose at-rest envelope will not open
/// returns `Err`. Propagating that would let ONE poisoned destination row
/// abort the whole restore — the #2497 lesson about building a gate on a
/// full-row read. The probe therefore returns a PER-ROW refusal instead:
/// when the destination cannot be inspected we cannot prove the overwrite is
/// safe, so the masked incoming row is refused (fail-closed on the one row)
/// while every other row in the bundle still applies.
pub(in crate::cli::io) fn redaction_would_clobber(
    conn: &rusqlite::Connection,
    incoming: &models::Memory,
) -> Option<String> {
    let placeholder = crate::secret_screen::REDACTION_PLACEHOLDER;
    if !incoming.content.contains(placeholder) && !incoming.title.contains(placeholder) {
        return None;
    }
    // The destination row this write would land on: same id first (the
    // ConflictMode::Merge upsert keys on `(title, namespace)`, but an id
    // collision is the more direct clobber).
    let by_id = match db::get(conn, &incoming.id) {
        Ok(row) => row,
        Err(e) => {
            return Some(format!(
                "the incoming row carries the secret-screen placeholder `{placeholder}`, and \
                 the destination row with the same id could not be read to check whether it \
                 holds unmasked content ({e}). Refusing this ONE row rather than risk \
                 persisting the mask over readable data; the rest of the bundle still \
                 applies (#2490)"
            ));
        }
    };
    let existing = match by_id {
        Some(row) => Some(row),
        None => match db::find_by_title_namespace(conn, &incoming.title, &incoming.namespace, None)
        {
            Ok(Some(id)) => match db::get(conn, &id) {
                Ok(row) => row,
                Err(e) => {
                    return Some(format!(
                        "the incoming row carries the secret-screen placeholder \
                         `{placeholder}`, and the colliding destination row {id} could not be \
                         read to check whether it holds unmasked content ({e}). Refusing this \
                         ONE row; the rest of the bundle still applies (#2490)"
                    ));
                }
            },
            Ok(None) => None,
            Err(e) => {
                return Some(format!(
                    "the incoming row carries the secret-screen placeholder `{placeholder}` \
                     and the destination collision probe failed ({e}). Refusing this ONE row; \
                     the rest of the bundle still applies (#2490)"
                ));
            }
        },
    };
    let existing = existing?;
    if existing.content.contains(placeholder) {
        return None;
    }
    Some(format!(
        "the incoming row's content carries the secret-screen placeholder `{placeholder}` \
         but the destination row {} holds unmasked content. Applying it would persist the \
         mask as the durable source of truth, destroying readable data that this import \
         cannot restore. Re-export from the source with AI_MEMORY_SECRET_SCREEN_MODE=off, \
         or delete the destination row first if the mask is intended (#2490)",
        existing.id
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn import_helpers_exhaustive_cov() {
        let mut so = Vec::new();
        let mut se = Vec::new();
        {
            let mut out = CliOutput::from_std(&mut so, &mut se);
            write_parents_absent_lines(0, &[], &mut out).expect("zero absent");
        }
        assert!(se.is_empty());
        {
            let mut out = CliOutput::from_std(&mut so, &mut se);
            write_parents_absent_lines(2, &["a1 -> p1".into()], &mut out).expect("two absent");
        }
        assert!(String::from_utf8_lossy(&se).contains("2 atom(s)"));

        let mut absent = crate::portability::atom_columns::AtomParentsAbsent::default();
        absent.record("atom-1 -> parent-1".to_string());
        se.clear();
        {
            let mut out = CliOutput::from_std(&mut so, &mut se);
            write_parents_absent(&absent, &mut out).expect("write_parents_absent");
            write_parents_left_out(&absent, &mut out).expect("write_parents_left_out");
        }
        assert!(!se.is_empty());

        let base_args = ImportArgs {
            trust_source: false,
            store_url: None,
            on_conflict: crate::cli::io::OnConflict::Version,
            allow_dangling: false,
            quarantine_unverified: false,
        };
        let allow_args = ImportArgs {
            trust_source: false,
            store_url: None,
            on_conflict: crate::cli::io::OnConflict::Version,
            allow_dangling: true,
            quarantine_unverified: false,
        };

        se.clear();
        {
            let mut out = CliOutput::from_std(&mut so, &mut se);
            assert_eq!(
                account_dangling_links(0, &base_args, &mut out).expect("0"),
                0
            );
            assert_eq!(
                account_dangling_links(3, &allow_args, &mut out).expect("allow"),
                0
            );
            assert_eq!(
                account_dangling_links(3, &base_args, &mut out).expect("deny"),
                3
            );
            assert_eq!(import_exit_code(0, &mut out).expect("exit 0"), 0);
            assert_ne!(import_exit_code(2, &mut out).expect("exit nonzero"), 0);
        }

        assert!(parse_links_leniently(None).0.is_empty());
        let (ok_links, bad_links) = parse_links_leniently(Some(&json!([
            {
                "source_id": "s1",
                "target_id": "t1",
                "relation": "related_to",
                "created_at": "2026-12-30T00:00:00Z"
            },
            {"source_id": "s2", "target_id": "t2", "relation": "not_a_real_rel"}
        ])));
        assert_eq!(ok_links.len(), 1);
        assert_eq!(bad_links.len(), 1);

        let dir = tempfile::tempdir().expect("tempdir");
        let conn = db::open(&dir.path().join("imp_helpers.db")).expect("open db");
        let orig = models::Memory {
            id: "m-clob-1".into(),
            title: "orig-title".into(),
            content: "clean readable secret value".into(),
            namespace: "global".into(),
            created_at: "2026-12-30T00:00:00Z".into(),
            updated_at: "2026-12-30T00:00:00Z".into(),
            ..Default::default()
        };
        db::insert(&conn, &orig).expect("insert orig");

        // Unmasked incoming -> None
        assert!(redaction_would_clobber(&conn, &orig).is_none());
        // Masked incoming colliding by id -> Some(reason)
        let mut masked_by_id = orig.clone();
        masked_by_id.content = format!(
            "prefix {} suffix",
            crate::secret_screen::REDACTION_PLACEHOLDER
        );
        assert!(redaction_would_clobber(&conn, &masked_by_id).is_some());
        // Masked incoming colliding by (title, namespace) -> Some(reason)
        let mut masked_by_title = masked_by_id.clone();
        masked_by_title.id = "different-id".into();
        assert!(redaction_would_clobber(&conn, &masked_by_title).is_some());
        // Masked incoming with no collision -> None
        let mut masked_fresh = masked_by_title;
        masked_fresh.title = "brand-new-title".into();
        assert!(redaction_would_clobber(&conn, &masked_fresh).is_none());
    }
}
