// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

//! v1.0.0 #3505 — the NAMESPACE-level read scope the wake hub's topic
//! derivation is built on.
//!
//! These pin the two properties a wrong implementation would silently
//! break: the `/` boundary (a prefix must not swallow a longer sibling
//! name) and the substrate exclusion (#3348 rows are never namespace-level
//! readable, so a wake topic can never be another agent's mail).

use super::*;

/// The `/` in the descendant arm is the whole boundary. Without it,
/// `eng` would admit `engineering` — a different tenant.
#[test]
fn a_prefix_never_swallows_a_longer_sibling_name_3505() {
    assert!(namespace_subtree_contains("eng", "eng"));
    assert!(namespace_subtree_contains("eng", "eng/alpha"));
    assert!(!namespace_subtree_contains("eng", "engineering"));
    assert!(!namespace_subtree_contains("eng", "engineering/alpha"));
    assert!(!namespace_subtree_contains("eng/alpha", "eng"));

    // And through the caller-facing predicate: `eng/alice` holds exactly
    // one ancestor prefix, `eng`.
    assert!(namespace_read_scope_admits("eng/alice", "eng/shared"));
    assert!(!namespace_read_scope_admits("eng/alice", "engineering"));
}

/// EXACTLY `compute_visibility_prefixes` indices 1..=3 — the caller's own
/// namespace is absent because `private` is owner-keyed, not
/// namespace-keyed, and anything above the org prefix is out of scope.
#[test]
fn the_prefixes_are_the_1921_team_unit_org_ancestors_3505() {
    assert_eq!(
        namespace_read_scope_prefixes("a/b/c/d/e"),
        vec![
            "a/b/c/d".to_string(),
            "a/b/c".to_string(),
            "a/b".to_string()
        ],
        "team, unit, org — and never the caller's own namespace"
    );
    assert!(
        namespace_read_scope_prefixes("flat").is_empty(),
        "a flat id has no ancestor, so it proves no namespace read scope"
    );
    assert!(
        namespace_read_scope_prefixes("").is_empty(),
        "an empty caller proves nothing"
    );
    assert!(
        !namespace_read_scope_admits("a/b/c/d/e", "a"),
        "`a` is ABOVE the org prefix `a/b`"
    );
}

/// #3348 — substrate namespaces are reachable only by naming them, so a
/// namespace-level read scope over them does not exist. This is what stops
/// a derived topic set from ever carrying another agent's inbox.
#[test]
fn substrate_namespaces_are_never_namespace_readable_3505() {
    // Well inside the caller's own subtree, and still refused.
    assert!(!namespace_read_scope_admits(
        "_inbox/team/alice",
        "_inbox/team/bob"
    ));
    for substrate in ["_agents", "_agent_sessions", "_standards"] {
        assert!(
            !namespace_read_scope_admits("_agents/team/alice", substrate),
            "{substrate} is substrate bookkeeping, never a read scope"
        );
    }
    assert!(
        !namespace_read_scope_admits("team/alice", ""),
        "an empty namespace is never admitted"
    );
}
