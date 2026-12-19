// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Namespace-standard ancestor chain lookup, visibility gating, and response injection.

use crate::db;
use crate::models::field_names;
use serde_json::{Value, json};

pub(super) fn build_namespace_chain(conn: &rusqlite::Connection, namespace: &str) -> Vec<String> {
    db::build_namespace_chain(conn, namespace)
}

/// Outcome of resolving ONE namespace-chain link's bound standard (#2537).
///
/// The three arms are deliberately distinct so the caller can tell "no
/// standard is bound here" apart from "a standard IS bound but you may not
/// read it" — the second is disclosed as a bare count
/// ([`field_names::STANDARDS_WITHHELD`]) rather than silently swallowed.
pub(super) enum StandardLookup {
    /// No standard bound at this link, or the bound memory no longer exists.
    Absent,
    /// A standard is bound but the caller fails the canonical visibility
    /// predicate. The body is NOT injected.
    Withheld,
    /// The bound standard, serialized, admitted for this caller.
    Visible(Value),
}

/// Inject namespace standards into a `recall/session_start` response.
/// N-level rule layering: global ("*") → root → ... → namespace-specific.
/// Uses [`build_namespace_chain`] to resolve the full ancestor path.
///
/// # v1.0.0 #2537 — the injected standard is visibility-filtered
///
/// `set_namespace_standard` deliberately permits binding a standard memory
/// that lives in a DIFFERENT namespace (the documented shared-policy
/// feature: one `global/policies` standard shared by many namespaces).
/// Pre-fix, the READ path turned that into a cross-tenant read primitive:
/// [`lookup_namespace_standard`] `db::get`-ed the bound memory with NO
/// visibility filter and injected the FULL serialized `Memory` — title,
/// content, tags, metadata, owning namespace — into EVERY `memory_recall`
/// and `memory_session_start` response for the bound namespace. A caller
/// with no entitlement to namespace `B` received `B`'s memory content
/// verbatim by recalling in namespace `A`.
///
/// The fix is the SAME canonical predicate every other read path already
/// applies to the `memories` array — `crate::visibility::is_visible_to_caller`
/// (#951 single-implementation rule; #1468 / #1720 / #1420 precedent) — NOT
/// a bespoke namespace-chain carve-out. The 5-agent adversarial vote
/// (`4d3ea1c5`) ranked the carve-out LAST 4-of-5: `"*"` is a link in EVERY
/// chain, the recall `namespace` argument is caller-supplied and
/// unauthenticated, and `namespace_meta.parent_namespace` is caller-supplied
/// via `set_standard(parent=…)` — so a chain-membership admit arm is
/// attacker-reachable three separate ways.
///
/// `caller.is_none()` keeps the documented single-tenant MCP-stdio
/// trust-all posture byte-identical (the `None` arm of
/// `crate::identity::resolve_read_visibility_caller`).
///
/// # v1.0.0 #2537 — the results array is no longer silently shrunk
///
/// Pre-fix the function also `retain`-dropped every bound standard id from
/// `response["memories"]` and rewrote `response["count"]`, so whoever
/// controlled a namespace's binding controlled which row left the results
/// array for EVERY caller recalling that namespace — silently, with the
/// count adjusted so nothing looked missing, and with the row's
/// `decorate_memory_many` trust decoration (`score`, `provenance_tier`,
/// `confidence_tier`, `freshness_state`) stripped on the way to
/// `response["standard"]`. The retain is GONE: a matched row stays in
/// `memories` and `count` is the true match count. When the standard IS
/// among the results, its already-decorated value is reused as the
/// `standard` payload so the governing row never ships with weaker trust
/// signals than the rows it governs.
pub(super) fn inject_namespace_standard(
    conn: &rusqlite::Connection,
    namespace: Option<&str>,
    caller: Option<&str>,
    response: &mut Value,
) {
    let mut standards: Vec<Value> = Vec::new();
    let mut standard_ids: Vec<String> = Vec::new();
    let mut withheld: usize = 0;

    // Helper: add a standard if not already present (dedup by memory ID)
    let add_standard = |std: Value, ids: &mut Vec<String>, stds: &mut Vec<Value>| {
        let id = std["id"].as_str().unwrap_or_default().to_string();
        if !ids.contains(&id) {
            ids.push(id);
            stds.push(std);
        }
    };

    let chain = if let Some(ns) = namespace {
        build_namespace_chain(conn, ns)
    } else {
        // No namespace context — only the global standard applies.
        vec!["*".to_string()]
    };

    for link in chain {
        match lookup_namespace_standard(conn, &link, caller) {
            StandardLookup::Absent => {}
            // #2537 — a withheld standard NEVER enters `standard_ids`, so it
            // can never influence what the caller receives in `memories`.
            StandardLookup::Withheld => withheld += 1,
            StandardLookup::Visible(std) => {
                add_standard(std, &mut standard_ids, &mut standards);
            }
        }
    }

    // #2537 — count-only honesty marker. Deliberately carries NO id, owner,
    // or namespace: those would make the marker a cross-tenant existence
    // oracle over the resolved ancestor chain the caller never supplied.
    if withheld > 0 {
        response[field_names::STANDARDS_WITHHELD] = json!(withheld);
    }

    if standards.is_empty() {
        return;
    }

    // #2537 — prefer the DECORATED value when the standard also matched the
    // caller's query. `lookup_namespace_standard` serializes a bare `Memory`;
    // `decorate_memory_many` (#1709 §2.5 T2) attaches the trust signals
    // (`score` / `provenance_tier` / `confidence_tier` / `freshness_state`)
    // that a consumer uses to decide how much to trust a row. The row
    // promoted to governing authority must not be the one row delivered
    // without them.
    if let Some(memories) = response["memories"].as_array() {
        for std in &mut standards {
            let id = std["id"].as_str().unwrap_or_default();
            if id.is_empty() {
                continue;
            }
            if let Some(decorated) = memories.iter().find(|m| m["id"].as_str() == Some(id)) {
                *std = decorated.clone();
            }
        }
    }

    // Return as single object if one standard, array if multiple
    if standards.len() == 1 {
        response["standard"] = standards.into_iter().next().unwrap();
    } else {
        response["standards"] = json!(standards);
    }
}

/// Look up the namespace standard bound at `namespace` and return it as a
/// serialized `Memory`, THROUGH the caller's read-visibility predicate.
///
/// v1.0.0 #2537 — this is the ONE chokepoint every standard-body read goes
/// through ([`inject_namespace_standard`] for recall / session_start, and
/// both branches of
/// [`crate::mcp::tools::namespace::handle_namespace_get_standard`]), so the
/// predicate cannot drift between them (the #951 lesson: three divergent
/// copies of `is_visible_to_caller`, one of which had silently lost the
/// inbox carve-out).
///
/// `caller == None` preserves the documented single-tenant trust-all read
/// posture byte-for-byte (see [`crate::identity::resolve_read_visibility_caller`]);
/// `Some(c)` applies the canonical
/// `crate::visibility::is_visible_to_caller` predicate to the bound
/// memory before ANY of its bytes reach the response.
pub(super) fn lookup_namespace_standard(
    conn: &rusqlite::Connection,
    namespace: &str,
    caller: Option<&str>,
) -> StandardLookup {
    let Ok(Some(standard_id)) = db::get_namespace_standard(conn, namespace) else {
        return StandardLookup::Absent;
    };
    let Ok(Some(mem)) = db::get(conn, &standard_id) else {
        return StandardLookup::Absent;
    };
    // #2544 — a bound standard must be LIVE to govern. `db::get` now hides
    // non-recall-visible lifecycle states (#2402) but still has no expiry
    // predicate, so an expired (yet still-open) memory would otherwise be
    // served as the governing namespace standard into every recall /
    // session_start (with its tokens uncounted). Gate it with the SAME
    // fail-closed lifecycle allow-list (`is_recall_visible`, the Rust twin
    // of the SQL `lifecycle_visible_clause`) + the expiry guard the read
    // lanes apply, so a non-live standard is treated as if none is bound.
    if !mem.lifecycle_state.is_recall_visible()
        || crate::storage::lifecycle::is_expired(
            mem.expires_at.as_deref(),
            &chrono::Utc::now().to_rfc3339(),
        )
    {
        tracing::debug!(
            target: "namespace.standard.not_live",
            namespace = %namespace,
            "#2544: namespace standard not served — expired or non-visible lifecycle state"
        );
        return StandardLookup::Absent;
    }
    // #2537 — run the predicate on the typed `Memory` BEFORE serialization,
    // so a withheld standard's bytes are never materialised at all.
    if caller.is_some_and(|c| {
        !crate::visibility::is_readable_on_query(&mem, Some(c), Some(mem.namespace.as_str()))
    }) {
        tracing::debug!(
            target: "namespace.standard.withheld",
            namespace = %namespace,
            "#2537: namespace standard withheld — not visible to caller"
        );
        return StandardLookup::Withheld;
    }
    serde_json::to_value(&mem).map_or(StandardLookup::Absent, StandardLookup::Visible)
}
