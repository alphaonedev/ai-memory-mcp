// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3324 / Boids item 3 (#3266) — the ONE builder for the
//! `metadata.contamination` marker, shared by the sqlite `contaminate_row` and
//! the postgres `contaminate_row_pg` so a tainted row reads byte-identically
//! whichever backend stamped it (parity by construction, not by copy). Its own
//! module keeps `storage/mod.rs` inside its `qual_10` budget (ruling R6).

use crate::models::LifecycleState;

/// Marker key: the lifecycle state the row held before the taint (restore anchor).
pub(crate) const PRIOR_LIFECYCLE_STATE_KEY: &str = "prior_lifecycle_state";
/// Marker key: the root the taint propagated from.
pub(crate) const CONTAMINATED_FROM_KEY: &str = "contaminated_from";
/// Marker key: when the taint was stamped (RFC 3339).
pub(crate) const STAMPED_AT_KEY: &str = "stamped_at";
/// Marker key: when a deliberate rewind upgraded an existing taint.
pub(crate) const REWOUND_AT_KEY: &str = "rewound_at";

/// Build the marker object: base keys in the historical (#3324) order, then
/// `extra` (provenance such as `via` / `rewind`) appended without disturbing them.
pub(crate) fn build(
    prior: LifecycleState,
    contaminated_from: &str,
    now: &str,
    extra: &[(&str, serde_json::Value)],
) -> serde_json::Value {
    let mut marker = serde_json::Map::new();
    marker.insert(
        PRIOR_LIFECYCLE_STATE_KEY.to_string(),
        serde_json::json!(prior.as_str()),
    );
    marker.insert(
        CONTAMINATED_FROM_KEY.to_string(),
        serde_json::json!(contaminated_from),
    );
    marker.insert(STAMPED_AT_KEY.to_string(), serde_json::json!(now));
    for (k, v) in extra {
        marker.insert((*k).to_string(), v.clone());
    }
    serde_json::Value::Object(marker)
}

/// Boids item 3 f1-review F1 (ruling `ITEM3-P1P4-f1`) — the authority a
/// contamination AUTO-stamp runs under. The stamp is an effect of the CALLER's
/// authority, never of source ownership alone: an admin (the sqlite
/// single-operator trust-all posture counts as one) taints the whole closure;
/// a non-admin taints ONLY rows it may mutate. Cross-owner containment is the
/// admin `swarm_rewind` route's job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StampAuthority<'a> {
    /// Operator / admin: every row in the closure.
    Admin,
    /// A non-admin principal: only rows it owns for mutation.
    Caller(&'a str),
}

impl StampAuthority<'_> {
    /// `true` when this authority may stamp the row whose `metadata` is
    /// given — the SAME ownership SSOT every mutation funnel uses
    /// (`metadata_admits_mutation`, #3124 unstamped knob included; inbox
    /// recipients are NOT owners here).
    pub(crate) fn admits(
        self,
        metadata: &serde_json::Value,
        id: &str,
        site: crate::identity::owner_stamp::MutationSite,
    ) -> bool {
        match self {
            Self::Admin => true,
            Self::Caller(caller) => {
                caller == crate::identity::sentinels::DAEMON_PRINCIPAL
                    || crate::identity::owner_stamp::metadata_admits_mutation(
                        metadata, id, caller, false, site,
                    )
            }
        }
    }
}

/// The ONE structured WARN for rows a non-admin auto-stamp left untouched:
/// a COUNT only — never ids or content, which the caller cannot see.
pub(crate) fn warn_skipped_unauthorized(root_id: &str, skipped: usize) {
    if skipped > 0 {
        tracing::warn!(
            target: crate::notification::invalidation::TRACE_TARGET,
            invalidated_id = %root_id,
            skipped_unauthorized = skipped,
            "contaminated auto-stamp left rows outside the caller's authority untouched; \
             cross-owner containment is the admin swarm_rewind route"
        );
    }
}

/// The ONE refusal text for a rewind root that does not exist — both
/// backends, both the preview read and the locked re-read.
pub(crate) fn rewind_root_not_found(root_id: &str) -> String {
    format!("swarm_rewind: root memory {root_id} not found")
}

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
pub(crate) fn stamp_on_reflection_supersedes_sqlite(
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
    let is_reflection = |m: Option<&crate::models::Memory>| {
        m.is_some_and(|m| m.memory_kind == crate::models::MemoryKind::Reflection)
    };
    let (src, tgt) = match (super::get(conn, source_id), super::get(conn, target_id)) {
        (Ok(s), Ok(t)) => (s, t),
        (Err(e), _) | (_, Err(e)) => {
            tracing::warn!(
                target: crate::notification::invalidation::TRACE_TARGET,
                invalidated_id = %target_id,
                invalidating_id = %source_id,
                "contaminated auto-stamp skipped: kind probe failed: {e}"
            );
            return 0;
        }
    };
    if !policy.should_stamp(
        relation,
        is_reflection(src.as_ref()),
        is_reflection(tgt.as_ref()),
    ) {
        return 0;
    }
    let max_depth = super::LINEAGE_MAX_DEPTH;
    let site = crate::identity::owner_stamp::MutationSite::sqlite(
        crate::identity::owner_stamp::funnel::LINK,
    );
    if tgt.is_some_and(|t| !authority.admits(&t.metadata, &t.id, site)) {
        let skipped = super::lineage_descendants(conn, target_id, max_depth).map_or(0, |d| d.len());
        warn_skipped_unauthorized(target_id, skipped);
        return 0;
    }
    match super::stamp_contaminated_descendants_as(conn, target_id, max_depth, authority) {
        Ok(report) => report.stamped,
        Err(e) => {
            tracing::warn!(
                target: crate::notification::invalidation::TRACE_TARGET,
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
pub(crate) const CONTAMINATED_STAMPED_FIELD: &str = "contaminated_stamped";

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
pub const ENV_AUTO_CONTAMINATE_LINKS: &str = "AI_MEMORY_AUTO_CONTAMINATE_LINKS";

/// Configurable `#3324` (`G-09b`) auto-contamination policy on link creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoContaminatePolicy {
    /// Disabled on link creation.
    Off,
    /// Historical default: `reflection --supersedes--> reflection` only.
    Reflections,
    /// Any `supersedes` edge regardless of `MemoryKind`.
    Supersedes,
    /// Any `supersedes` edge or `contradicts` edge regardless of `MemoryKind`.
    All,
}

impl AutoContaminatePolicy {
    /// Parse a policy string (case-insensitive). Returns `None` for unknown values.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "reflections" => Some(Self::Reflections),
            s if s == crate::models::MemoryLinkRelation::Supersedes.as_str() => {
                Some(Self::Supersedes)
            }
            "all" | "supersedes,contradicts" | "contradicts,supersedes" => Some(Self::All),
            "off" | "none" => Some(Self::Off),
            _ => None,
        }
    }

    /// Resolve the active policy from [`ENV_AUTO_CONTAMINATE_LINKS`].
    ///
    /// Unknown values fall back safely to [`Self::Reflections`] with a warning
    /// so a typo never silently disables `#3324` containment.
    #[must_use]
    pub fn from_env() -> Self {
        match std::env::var(ENV_AUTO_CONTAMINATE_LINKS) {
            Ok(raw) => Self::parse(&raw).unwrap_or_else(|| {
                tracing::warn!(
                    target: crate::notification::invalidation::TRACE_TARGET,
                    value = %raw,
                    "unrecognized AI_MEMORY_AUTO_CONTAMINATE_LINKS value; falling back to `reflections`"
                );
                Self::Reflections
            }),
            Err(_) => Self::Reflections,
        }
    }

    /// Return `true` when creating a link with `relation` between `source` and
    /// `target` should trigger `#3324` downstream `Contaminated` stamping of
    /// `target`'s lineage.
    #[must_use]
    pub fn should_stamp(
        self,
        relation: &str,
        source_is_reflection: bool,
        target_is_reflection: bool,
    ) -> bool {
        let supersedes = crate::models::MemoryLinkRelation::Supersedes.as_str();
        let contradicts = crate::models::MemoryLinkRelation::Contradicts.as_str();
        match self {
            Self::Off => false,
            Self::Reflections => {
                relation == supersedes && source_is_reflection && target_is_reflection
            }
            Self::Supersedes => relation == supersedes,
            Self::All => relation == supersedes || relation == contradicts,
        }
    }
}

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
