// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3324 / Boids item 3 (#3266) — the ONE builder for the
//! `metadata.contamination` marker, shared by the sqlite `contaminate_row` and
//! the postgres `contaminate_row_pg` so a tainted row reads byte-identically
//! whichever backend stamped it (parity by construction, not by copy). Its own
//! module keeps `storage/mod.rs` inside its `qual_10` budget (ruling R6).

/// Marker key: the root the taint propagated from.
pub use crate::models::vocab::CONTAMINATED_FROM_KEY;
/// Marker key: when a deliberate rewind upgraded an existing taint.
pub use crate::models::vocab::REWOUND_AT_KEY;

/// Build the marker object: base keys in the historical (#3324) order, then
/// `extra` (provenance such as `via` / `rewind`) appended without disturbing them.
pub use crate::store::sal_quarantine::build_contamination_marker as build;

/// Boids item 3 f1-review F1 (ruling `ITEM3-P1P4-f1`) — the authority a
/// contamination AUTO-stamp runs under. The stamp is an effect of the CALLER's
/// authority, never of source ownership alone: an admin (the sqlite
/// single-operator trust-all posture counts as one) taints the whole closure;
/// a non-admin taints ONLY rows it may mutate. Cross-owner containment is the
/// admin `swarm_rewind` route's job.
pub use crate::store::sal_types::StampAuthority;
// `impl StampAuthority::admits` moved to `ai_memory_sal::sal_types` (#10749 Wave 3).

/// The ONE structured WARN for rows a non-admin auto-stamp left untouched:
/// a COUNT only — never ids or content, which the caller cannot see.
pub use crate::store::sal_quarantine::warn_skipped_unauthorized;

/// The ONE refusal text for a rewind root that does not exist — both
/// backends, both the preview read and the locked re-read.
pub use crate::models::sal_pure::rewind_root_not_found;

/// Boids item 3 / #10646 (G-09a + G-09b) — shared SQLite twin of
/// `PostgresStore::stamp_on_reflection_supersedes_pg` (`#3324`, f1-review F1).
///
/// Honors [`AutoContaminatePolicy::from_env`] (`AI_MEMORY_AUTO_CONTAMINATE_LINKS`,
/// defaulting to `reflections`: `reflection --supersedes--> reflection`),
/// stamping downstream descendants of `target_id` up to
/// [`super::LINEAGE_MAX_DEPTH`] under `authority`. A non-admin caller that
/// does not own the target stamps nothing and logs
/// [`warn_skipped_unauthorized`]. Best-effort after the link has committed:
/// probe or stamp errors log a WARN and return `0` without rolling back the
/// committed edge.
pub fn stamp_on_reflection_supersedes_sqlite(
    conn: &rusqlite::Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
    authority: StampAuthority<'_>,
) -> usize {
    let policy = AutoContaminatePolicy::from_env();
    let supersedes = crate::models::MemoryLinkRelation::Supersedes.as_str();
    let contradicts = crate::models::MemoryLinkRelation::Contradicts.as_str();
    if policy == AutoContaminatePolicy::Off
        || (relation != supersedes && relation != contradicts)
        || (relation == contradicts && policy != AutoContaminatePolicy::All)
    {
        return 0;
    }
    let (src, tgt) = match (super::get(conn, source_id), super::get(conn, target_id)) {
        (Ok(s), Ok(t)) => (s, t),
        (Err(e), _) | (_, Err(e)) => {
            tracing::warn!(
                target: crate::models::layer_consts::INVALIDATION_TRACE_TARGET,
                invalidated_id = %target_id,
                invalidating_id = %source_id,
                "contaminated auto-stamp skipped: kind probe failed: {e}"
            );
            return 0;
        }
    };
    stamp_on_reflection_supersedes_with_rows_sqlite(
        conn,
        source_id,
        target_id,
        relation,
        authority,
        src.as_ref(),
        tgt.as_ref(),
    )
}

/// `#10816` — variant of [`stamp_on_reflection_supersedes_sqlite`] accepting
/// pre-captured endpoint rows (required when `ResolveMode::Archive` deletes
/// `target_id` before post-commit hooks fire).
#[allow(clippy::too_many_arguments)]
pub fn stamp_on_reflection_supersedes_with_rows_sqlite(
    conn: &rusqlite::Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
    authority: StampAuthority<'_>,
    src: Option<&crate::models::Memory>,
    tgt: Option<&crate::models::Memory>,
) -> usize {
    stamp_on_reflection_supersedes_with_descendants_sqlite(
        conn, source_id, target_id, relation, authority, src, tgt, None,
    )
}

/// `#10816` (`TB-R2-S1`) — variant accepting pre-captured descendant IDs so
/// `ResolveMode::Archive` still stamps downstream rows after deleting
/// `target_id` (whose live `memory_links` edges vanish on `ON DELETE CASCADE`).
#[allow(clippy::too_many_arguments)]
pub fn stamp_on_reflection_supersedes_with_descendants_sqlite(
    conn: &rusqlite::Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
    authority: StampAuthority<'_>,
    src: Option<&crate::models::Memory>,
    tgt: Option<&crate::models::Memory>,
    pre_descendants: Option<&[String]>,
) -> usize {
    let policy = AutoContaminatePolicy::from_env();
    let supersedes = crate::models::MemoryLinkRelation::Supersedes.as_str();
    let contradicts = crate::models::MemoryLinkRelation::Contradicts.as_str();
    if policy == AutoContaminatePolicy::Off
        || (relation != supersedes && relation != contradicts)
        || (relation == contradicts && policy != AutoContaminatePolicy::All)
    {
        return 0;
    }
    let is_reflection = |m: Option<&crate::models::Memory>| {
        m.is_some_and(|m| m.memory_kind == crate::models::MemoryKind::Reflection)
    };
    if !policy.should_stamp(relation, is_reflection(src), is_reflection(tgt)) {
        return 0;
    }
    let max_depth = super::LINEAGE_MAX_DEPTH;
    let site = crate::identity::owner_stamp::MutationSite::sqlite(
        crate::identity::owner_stamp::funnel::LINK,
    );
    if tgt.is_some_and(|t| !authority.admits(&t.metadata, &t.id, site)) {
        let skipped = pre_descendants.map_or_else(
            || super::lineage_descendants(conn, target_id, max_depth).map_or(0, |d| d.len()),
            <[String]>::len,
        );
        warn_skipped_unauthorized(target_id, skipped);
        return 0;
    }
    let outcome = match pre_descendants {
        Some(ids) => super::stamp_contaminated_ids_as(conn, target_id, ids, authority),
        None => super::stamp_contaminated_descendants_as(conn, target_id, max_depth, authority),
    };
    match outcome {
        Ok(report) => report.stamped,
        Err(e) => {
            tracing::warn!(
                target: crate::models::layer_consts::INVALIDATION_TRACE_TARGET,
                invalidated_id = %target_id,
                invalidating_id = %source_id,
                error = %e,
                "sqlite contaminated auto-stamp failed"
            );
            0
        }
    }
}

/// JSON response field naming the count of descendants stamped `Contaminated`.
pub const CONTAMINATED_STAMPED_FIELD: &str = "contaminated_stamped";

/// Environment variable selecting the `#3324` (`G-09b`) automatic link-creation
/// contamination policy across both SQLite and PostgreSQL.
///
/// Supported values (case-insensitive):
/// - `reflections` (default when unset or empty): fire only on
///   `reflection --supersedes--> reflection` (historical `#3324` scope).
/// - `supersedes`: fire on ANY `supersedes` edge regardless of `MemoryKind`
///   (`Observation`, `Decision`, `Pattern`, `Procedure`, `Fact`, `Entity`,
///   `Reflection`, `Claim`, etc.).
/// - `all` (or `supersedes,contradicts`): fire on ANY `supersedes` edge AND
///   any `contradicts` edge.
/// - `off` (or `none`): disable automatic link-creation contamination
///   (explicit `kg_invalidate --cascade` and `swarm_rewind` still operate).
#[allow(dead_code)]
pub const ENV_AUTO_CONTAMINATE_LINKS: &str = AutoContaminatePolicy::ENV_VAR;

/// Configurable `#3324` (`G-09b`) auto-contamination policy on link creation.
pub type AutoContaminatePolicy = crate::store::sal_quarantine::AutoContaminatePolicy;

// `impl AutoContaminatePolicy::from_env` moved to `ai_memory_sal::sal_quarantine` (#10749 Wave 3).

#[cfg(test)]
mod policy_tests {
    use super::AutoContaminatePolicy;

    #[test]
    fn parse_recognizes_all_canonical_values_and_rejects_unknown() {
        assert_eq!(
            AutoContaminatePolicy::parse(""),
            Some(AutoContaminatePolicy::Reflections)
        );
        assert_eq!(
            AutoContaminatePolicy::parse("reflections"),
            Some(AutoContaminatePolicy::Reflections)
        );
        assert_eq!(
            AutoContaminatePolicy::parse("  SUPERSEDES "),
            Some(AutoContaminatePolicy::Supersedes)
        );
        assert_eq!(
            AutoContaminatePolicy::parse("all"),
            Some(AutoContaminatePolicy::All)
        );
        assert_eq!(
            AutoContaminatePolicy::parse("supersedes,contradicts"),
            Some(AutoContaminatePolicy::All)
        );
        assert_eq!(
            AutoContaminatePolicy::parse("contradicts,supersedes"),
            Some(AutoContaminatePolicy::All)
        );
        assert_eq!(
            AutoContaminatePolicy::parse("off"),
            Some(AutoContaminatePolicy::Off)
        );
        assert_eq!(
            AutoContaminatePolicy::parse("none"),
            Some(AutoContaminatePolicy::Off)
        );
        assert_eq!(AutoContaminatePolicy::parse("bogus"), None);
    }

    #[test]
    fn should_stamp_truth_table() {
        assert!(!AutoContaminatePolicy::Off.should_stamp("supersedes", true, true));
        assert!(AutoContaminatePolicy::Reflections.should_stamp("supersedes", true, true));
        assert!(!AutoContaminatePolicy::Reflections.should_stamp("supersedes", false, false));
        assert!(!AutoContaminatePolicy::Reflections.should_stamp("contradicts", true, true));
        assert!(AutoContaminatePolicy::Supersedes.should_stamp("supersedes", false, false));
        assert!(!AutoContaminatePolicy::Supersedes.should_stamp("contradicts", false, false));
        assert!(!AutoContaminatePolicy::Supersedes.should_stamp("related_to", true, true));
        assert!(AutoContaminatePolicy::All.should_stamp("supersedes", false, false));
        assert!(AutoContaminatePolicy::All.should_stamp("contradicts", false, false));
        assert!(!AutoContaminatePolicy::All.should_stamp("derived_from", true, true));
    }
}
