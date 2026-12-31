// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn default_for_managed_namespace_helper_yields_write_owner() {
    // NHI-P4-T19 (v0.7.0 NHI testing): the
    // `GovernancePolicy::default_for_managed_namespace` helper
    // exists so operators can opt into K9 namespace-lock semantics
    // by writing the policy into their standard memory's metadata.
    // Changing the implicit fallback in `read_namespace_policy`
    // is deferred to v0.7.1 because it would break inheritance
    // chains where parent and child standards were registered
    // under distinct agent identities. Tests ensures the helper
    // returns the documented shape.
    let policy = crate::models::GovernancePolicy::default_for_managed_namespace();
    assert_eq!(policy.core.write, crate::models::GovernanceLevel::Owner);
    assert_eq!(policy.core.promote, crate::models::GovernanceLevel::Any);
    assert_eq!(policy.core.delete, crate::models::GovernanceLevel::Owner);
    assert!(policy.core.inherit);
}

#[test]
fn namespace_set_standard_with_explicit_owner_policy_enforces_lock() {
    // NHI-P4-T19 regression: when the operator explicitly writes
    // `governance.write=owner` into the standard memory's
    // metadata, the namespace lock is enforced. This is the
    // opt-in path the v0.7.0 verdict recommends documenting; the
    // helper `default_for_managed_namespace` is the canonical
    // shape.
    let conn = test_db();
    let mut standard = make_memory("std", "ns/locked", Tier::Long, 8);
    let policy =
        serde_json::to_value(crate::models::GovernancePolicy::default_for_managed_namespace())
            .unwrap();
    standard.metadata = serde_json::json!({"governance": policy});
    let standard_id = insert(&conn, &standard).unwrap();
    set_namespace_standard(&conn, "ns/locked", &standard_id, None).unwrap();

    let resolved = resolve_governance_policy(&conn, "ns/locked")
        .expect("policy read must succeed")
        .expect("policy must resolve when explicitly set");
    assert_eq!(resolved.core.write, crate::models::GovernanceLevel::Owner);
}

// ---- #1863 (TRACT-gap G10.3) promotion-court characterization ----------
//
// These pin the HONEST current state documented in contract §13: the
// `promote` GovernanceLevel governs CALLER-initiated promotion only; the
// access-count auto-promote in the fold MAINTENANCE verb is court-blind
// (maintenance-exempt, like substrate eviction), and `long` durability is
// ALSO reachable via the WRITE lane (gated by `write`, not `promote`). A
// future v1.x opt-in to suppress maintenance auto-promote in
// adjudicated-permanence namespaces would flip test 1's assertion —
// deliberately failing it so the behavior change is a conscious edit here +
// a §13 ledger update.

/// Test 1 — v1.0.0 Boids item 1 (5-agent vote 4d3ea1c5): the recall
/// MAINTENANCE verb no longer auto-promotes. `touch` on a `mid` row whose
/// access_count crosses the historical `PROMOTION_THRESHOLD` leaves the tier
/// `mid` — recall popularity can no longer rewrite a row's tier, so the
/// court-blindness question is moot (there is no callerless tier change to
/// gate). `memory_promote` remains the sole tier-raising verb (still court-
/// gated — Test 2).
#[test]
fn g10_3_touch_no_longer_auto_promotes() {
    let ns = "g10-3/court";
    let conn = court_ns_conn(ns);
    let mut m = make_memory("hot", ns, Tier::Mid, 5);
    m.access_count = crate::models::PROMOTION_THRESHOLD - 1;
    let id = insert(&conn, &m).unwrap();
    // One bump crosses the historical threshold; post-R2 it must NOT promote.
    touch(
        &conn,
        &id,
        crate::models::SHORT_TTL_EXTEND_SECS,
        crate::models::MID_TTL_EXTEND_SECS,
    )
    .unwrap();
    let (tier, access_count): (String, i64) = conn
        .query_row(
            "SELECT tier, access_count FROM memories WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        tier, "mid",
        "post-Boids-R2 touch does not auto-promote — recall popularity no \
         longer rewrites tier (memory_promote is the sole tier-raising verb)"
    );
    assert_eq!(
        access_count,
        crate::models::PROMOTION_THRESHOLD,
        "access_count still folds (the bump the fold/touch keeps)"
    );
}

/// Test 2 — CALLER-initiated promotion IS court-gated: `enforce_governance`
/// with `GovernedAction::Promote` against the `promote: Owner` namespace by
/// a non-owner is denied. (Contrast test 1 — same namespace, different lane.)
#[test]
fn g10_3_caller_promote_is_court_gated() {
    use crate::config::{
        PermissionsMode, lock_permissions_mode_for_test, override_active_permissions_mode_for_test,
    };
    use crate::models::{GovernanceDecision, GovernedAction};
    let _gate = lock_permissions_mode_for_test();
    override_active_permissions_mode_for_test(PermissionsMode::Enforce);

    let ns = "g10-3/court-promote";
    let conn = court_ns_conn(ns);
    let decision = enforce_governance(
        &conn,
        GovernedAction::Promote,
        ns,
        "ai:not-the-owner",
        None,
        None,
        &serde_json::json!({"title": "x"}),
        None,
    )
    .expect("enforce_governance must not error");
    assert!(
        matches!(decision, GovernanceDecision::Deny(_)),
        "caller-initiated promote IS court-gated (promote: Owner) — got {decision:?}"
    );
}

/// Test 3 — the DIRECT `tier=long` WRITE lane uses the `write` level, NOT
/// `promote`: a store into the `promote: Owner` (but `write: Any`) namespace
/// is Allowed, so `long` durability is reachable WITHOUT the promote court.
/// This is why "no `long` past a configured court" is not achievable by
/// gating the auto-promote lane alone (§13).
#[test]
fn g10_3_direct_long_write_uses_write_level_not_promote() {
    use crate::config::{
        PermissionsMode, lock_permissions_mode_for_test, override_active_permissions_mode_for_test,
    };
    use crate::models::{GovernanceDecision, GovernedAction};
    let _gate = lock_permissions_mode_for_test();
    override_active_permissions_mode_for_test(PermissionsMode::Enforce);

    let ns = "g10-3/court-write";
    let conn = court_ns_conn(ns);
    let decision = enforce_governance(
        &conn,
        GovernedAction::Store,
        ns,
        "ai:anyone",
        None,
        None,
        &serde_json::json!({"title": "x", "tier": "long"}),
        None,
    )
    .expect("enforce_governance must not error");
    assert!(
        matches!(decision, GovernanceDecision::Allow),
        "a tier=long store is gated by the WRITE level (Any here), NOT the promote \
         court — long is reachable via the write lane (§13) — got {decision:?}"
    );
}

// ---- #1864 (TRACT-gap G10.4) bridge-capability characterization --------
//
// Pin the HONEST current state documented in contract §14: cross-namespace
// recall is UNRESTRICTED — the namespace filter is EXACT-match (not
// hierarchical), `None` spans every namespace, and the read path consults
// NO capability token (namespace is a filter, not an enforced trust
// boundary). A future v1.x read-side bridge-capability would make a
// cross-namespace read require a token, flipping test 1 — deliberately
// failing it so the behavior change is a conscious edit + a §14 update.

/// Test 1 — cross-namespace recall SPANS namespaces un-gated: a keyword
/// search with `namespace = None` returns rows from BOTH `A` and `B` with
/// no capability token presented (the search signature has no capability
/// parameter — the read path has no gate).
#[test]
fn g10_4_cross_namespace_recall_is_unrestricted() {
    let conn = test_db();
    let mut a = make_memory("bridgeword alpha", "g10-4/a", Tier::Mid, 5);
    a.content = "bridgeword payload in namespace a".to_string();
    let mut b = make_memory("bridgeword beta", "g10-4/b", Tier::Mid, 5);
    b.content = "bridgeword payload in namespace b".to_string();
    insert(&conn, &a).unwrap();
    insert(&conn, &b).unwrap();

    // namespace=None spans ALL namespaces — no capability required.
    let all = search(
        &conn,
        "bridgeword",
        None, // <- cross-namespace: no boundary, no token
        None,
        10,
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        None,
    )
    .unwrap();
    let namespaces: std::collections::HashSet<&str> =
        all.iter().map(|m| m.namespace.as_str()).collect();
    assert!(
        namespaces.contains("g10-4/a") && namespaces.contains("g10-4/b"),
        "cross-namespace recall is UNRESTRICTED (G10.4 §14): namespace=None returns \
         rows from every namespace with NO bridge-capability; got {namespaces:?}"
    );
}

/// Test 2 — the namespace filter is EXACT-match, NOT hierarchical: a search
/// scoped to the ancestor `g10-4` returns NOTHING from the child `g10-4/a`.
/// This is why the hierarchical `Caveat::NamespacePrefix` bridge-cap does
/// not compose with the recall filter (§14) — a v1.x concern.
#[test]
fn g10_4_namespace_filter_is_exact_match_not_hierarchical() {
    let conn = test_db();
    let mut child = make_memory("exactword one", "g10-4/a", Tier::Mid, 5);
    child.content = "exactword lives in the child namespace".to_string();
    insert(&conn, &child).unwrap();

    // Exact-match: the ancestor filter does NOT match the child namespace.
    let ancestor_scoped = search(
        &conn,
        "exactword",
        Some("g10-4"),
        None,
        10,
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        None,
    )
    .unwrap();
    assert!(
        ancestor_scoped.is_empty(),
        "namespace filter is EXACT-match (§14): 'g10-4' does not match child \
         'g10-4/a' — got {} rows",
        ancestor_scoped.len()
    );
    // The exact child namespace DOES return it.
    let exact = search(
        &conn,
        "exactword",
        Some("g10-4/a"),
        None,
        10,
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        None,
    )
    .unwrap();
    assert_eq!(exact.len(), 1, "exact-namespace recall returns the row");
}

/// F1 regression (v0.7.0 round-2-fixes): when a parent namespace
/// has `governance.write = owner` with `inherit: true` and a deep
/// child has no standard of its own, the owner-level check must
/// resolve the namespace owner by walking the same chain that
/// `resolve_governance_policy` walks. Pre-fix the helper looked
/// only at the leaf's standard, returning None and producing a
/// "no resolvable owner" Deny even for the rightful owner.
#[test]
fn enforce_governance_inherits_owner_for_deep_child_owner_write() {
    use crate::config::{
        PermissionsMode, lock_permissions_mode_for_test, override_active_permissions_mode_for_test,
    };
    use crate::models::{
        ApproverType, CorePolicy, GovernanceDecision, GovernanceLevel, GovernancePolicy,
        GovernedAction, default_metadata,
    };

    let _gate = lock_permissions_mode_for_test();
    override_active_permissions_mode_for_test(PermissionsMode::Enforce);

    let conn = test_db();

    // Seed a parent standard that enforces write=owner with inherit=true.
    let parent_ns = "f1/parent";
    let owner = "ai:alice";
    let policy = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Owner,
            promote: GovernanceLevel::Any,
            delete: GovernanceLevel::Owner,
            approver: ApproverType::Human,
            inherit: true,
            max_reflection_depth: None,
            required_scope: None,
        },
        ..Default::default()
    };

    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String(owner.to_string()),
        );
        obj.insert(
            "governance".to_string(),
            serde_json::to_value(&policy).unwrap(),
        );
    }
    let standard = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: format!("_standards-{parent_ns}"),
        title: "f1-standard".to_string(),
        content: "f1 policy".to_string(),
        tags: vec![],
        priority: 9,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let standard_id = insert(&conn, &standard).unwrap();
    set_namespace_standard(&conn, parent_ns, &standard_id, None).unwrap();

    // Deep child has NO standard of its own; everything must
    // resolve via the chain walk.
    let child_ns = "f1/parent/a/b/c";
    let payload = serde_json::json!({"title": "deep-child"});

    // Owner-level write by the rightful owner: ALLOW.
    let allow = enforce_governance(
        &conn,
        GovernedAction::Store,
        child_ns,
        owner,
        None,
        None,
        &payload,
        None,
    )
    .expect("enforce_governance must not error on inherited owner policy");
    assert!(
        matches!(allow, GovernanceDecision::Allow),
        "owner write at deep child must Allow when chain walk finds the parent's owner: got {allow:?}"
    );

    // Owner-level write by a non-owner: DENY.
    let deny = enforce_governance(
        &conn,
        GovernedAction::Store,
        child_ns,
        "ai:eve",
        None,
        None,
        &payload,
        None,
    )
    .expect("enforce_governance must not error");
    match deny {
        GovernanceDecision::Deny(refusal) => {
            assert!(
                refusal.reason.contains("not the owner"),
                "non-owner deny should cite ownership mismatch, got: {refusal:?}"
            );
            assert_eq!(
                refusal.denied_level,
                GovernanceLevel::Owner,
                "owner-level refusal must carry GovernanceLevel::Owner; got {refusal:?}",
            );
        }
        other => panic!("expected Deny for non-owner, got {other:?}"),
    }
}

/// F1 corollary: `inherit = false` on the parent must STOP the
/// chain walk at the parent. The deep child has no policy of its
/// own and the parent declines to share, so the action is
/// ungoverned (Allow).
///
/// Note: under `resolve_governance_policy` semantics, the
/// `inherit` flag is documentation/contract — the leaf-first walk
/// stops at the most-specific policy regardless. The flag flows
/// through to consumers (e.g. pending_action approver resolution)
/// to signal "do not re-walk above me." This test pins the
/// observable outcome: a deep child with NO standard inherits a
/// parent policy regardless of the `inherit` flag value, because
/// the walk only stops at policies that exist. The flag's
/// "stop" semantics apply when an intermediate policy declines to
/// be inherited above itself, not below.
#[test]
fn enforce_governance_deep_child_with_inherit_false_still_resolves_via_walk() {
    use crate::config::{
        PermissionsMode, lock_permissions_mode_for_test, override_active_permissions_mode_for_test,
    };
    use crate::models::{
        ApproverType, CorePolicy, GovernanceDecision, GovernanceLevel, GovernancePolicy,
        GovernedAction, default_metadata,
    };

    let _gate = lock_permissions_mode_for_test();
    override_active_permissions_mode_for_test(PermissionsMode::Enforce);

    let conn = test_db();

    // Parent has inherit=false: descendants without a policy of
    // their own should still resolve to this policy on the
    // leaf-first walk; inherit=false is a forward-blocker
    // ("nothing above me applies to namespaces I govern"), not a
    // backward-blocker ("namespaces below me cannot inherit").
    // This matches the documented semantics in
    // `resolve_governance_policy`'s docstring.
    let parent_ns = "f1nb/parent";
    let owner = "ai:alice";
    let policy = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Owner,
            promote: GovernanceLevel::Any,
            delete: GovernanceLevel::Owner,
            approver: ApproverType::Human,
            inherit: false,
            max_reflection_depth: None,
            required_scope: None,
        },
        ..Default::default()
    };
    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String(owner.to_string()),
        );
        obj.insert(
            "governance".to_string(),
            serde_json::to_value(&policy).unwrap(),
        );
    }
    let standard = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: format!("_standards-{parent_ns}"),
        title: "f1nb-standard".to_string(),
        content: "policy".to_string(),
        tags: vec![],
        priority: 9,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let standard_id = insert(&conn, &standard).unwrap();
    set_namespace_standard(&conn, parent_ns, &standard_id, None).unwrap();

    // Deep child write by owner is still Allow (chain walk finds
    // parent owner; inherit=false on the parent does not block
    // descendants).
    let decision = enforce_governance(
        &conn,
        GovernedAction::Store,
        "f1nb/parent/x/y",
        owner,
        None,
        None,
        &serde_json::json!({}),
        None,
    )
    .unwrap();
    assert!(
        matches!(decision, GovernanceDecision::Allow),
        "owner write at deep child resolves via leaf-first walk: got {decision:?}"
    );
}

#[test]
fn find_paths_default_excludes_invalidated_edges() {
    // NHI-P3-T7 regression: find_paths must skip edges whose
    // valid_until lies in the past unless the caller asks for the
    // full historical link graph.
    let conn = test_db();
    let a = make_memory("fp-a", "ns", Tier::Long, 5);
    let b = make_memory("fp-b", "ns", Tier::Long, 5);
    let c = make_memory("fp-c", "ns", Tier::Long, 5);
    insert(&conn, &a).unwrap();
    insert(&conn, &b).unwrap();
    insert(&conn, &c).unwrap();
    // Live path A → C.
    insert_link_full(&conn, &a.id, &c.id, "related_to", None, None, None);
    // Dead path A → B → C (the A→B leg is invalidated).
    insert_link_full(
        &conn,
        &a.id,
        &b.id,
        "supersedes",
        None,
        Some("2020-01-01T00:00:00+00:00"),
        None,
    );
    insert_link_full(&conn, &b.id, &c.id, "related_to", None, None, None);

    // Default: only the live A→C path.
    let current = find_paths(&conn, &a.id, &c.id, Some(3), None, false).unwrap();
    assert_eq!(current.len(), 1);
    assert_eq!(current[0], vec![a.id.clone(), c.id.clone()]);

    // Opt-in: include_invalidated=true returns both paths.
    let full = find_paths(&conn, &a.id, &c.id, Some(3), None, true).unwrap();
    assert_eq!(full.len(), 2);
}

// ---- v1.0.0 #3196 — find_paths traversal-budget BFS engine ------------

#[test]
fn find_paths_bfs_reports_completed_and_orders_shortest_lexicographic_3196() {
    // Two routes a->d: the direct a->d and the longer a->b->d. The engine
    // records both and `finish` orders shortest-first, then lexicographic
    // — matching the recursive CTE's `ORDER BY depth ASC, path ASC`.
    let mut t = FindPathsTraversal::seed("a", "d", FIND_PATHS_MAX_PREFIXES);
    t.expand(&adj(&[("a", &["b", "d"])])).unwrap();
    t.expand(&adj(&[("b", &["d"]), ("d", &["a", "b"])]))
        .unwrap();
    let paths = t.finish();
    assert_eq!(
        paths,
        vec![
            vec!["a".to_string(), "d".to_string()],
            vec!["a".to_string(), "b".to_string(), "d".to_string()],
        ]
    );
}

#[test]
fn find_paths_bfs_cycle_guard_skips_revisited_nodes_3196() {
    // From prefix [a,b], neighbour `a` is already in the prefix and must
    // be skipped (the CTE's `NOT EXISTS(json_each(path))` rule); `c` is
    // fresh and extends the path.
    let mut t = FindPathsTraversal::seed("a", "c", FIND_PATHS_MAX_PREFIXES);
    t.expand(&adj(&[("a", &["b"])])).unwrap();
    t.expand(&adj(&[("b", &["a", "c"])])).unwrap();
    let paths = t.finish();
    assert_eq!(
        paths,
        vec![vec!["a".to_string(), "b".to_string(), "c".to_string()]]
    );
}

#[test]
fn find_paths_bfs_trips_budget_fail_closed_3196() {
    // A tight budget trips on a fan-out that would otherwise materialise
    // more prefixes than allowed — fail-closed, never a partial result.
    let mut t = FindPathsTraversal::seed("hub", "none", 3);
    let err = t
        .expand(&adj(&[("hub", &["s0", "s1", "s2", "s3", "s4"])]))
        .is_err();
    assert!(err, "expand must refuse once the prefix budget is exceeded");
}

#[test]
fn build_undirected_adjacency_dedups_and_is_undirected_3196() {
    // Edges: a->b (twice), b->a (reverse dup of a<->b), a->c, and x->y
    // (neither endpoint in the frontier). Frontier = {a, b}. Expect a's
    // neighbours = {b, c} and b's = {a}, de-duplicated and sorted; x/y
    // absent.
    let edges = vec![
        ("a".to_string(), "b".to_string()),
        ("a".to_string(), "b".to_string()),
        ("b".to_string(), "a".to_string()),
        ("a".to_string(), "c".to_string()),
        ("x".to_string(), "y".to_string()),
    ];
    let frontier: std::collections::HashSet<&str> = ["a", "b"].into_iter().collect();
    let map = build_undirected_adjacency(&edges, &frontier);
    assert_eq!(map.get("a"), Some(&vec!["b".to_string(), "c".to_string()]));
    assert_eq!(map.get("b"), Some(&vec!["a".to_string()]));
    assert!(!map.contains_key("x"));
    assert!(!map.contains_key("y"));
}

#[test]
fn find_paths_dense_clique_refuses_with_typed_budget_error_3196() {
    // A dense clique explodes the prefix count well past
    // FIND_PATHS_MAX_PREFIXES inside the depth ceiling, so `db::find_paths`
    // must REFUSE with the typed TraversalBudgetExceeded rather than stall
    // (the write-plane-availability property) or truncate silently.
    let conn = test_db();
    let n = 14usize;
    let ids: Vec<String> = (0..n)
        .map(|i| {
            let m = make_memory(&format!("clique-{i}"), "ns", Tier::Long, 5);
            insert(&conn, &m).unwrap();
            m.id
        })
        .collect();
    for i in 0..n {
        for j in (i + 1)..n {
            insert_link_full(&conn, &ids[i], &ids[j], "related_to", None, None, None);
        }
    }
    let err = find_paths(&conn, &ids[0], &ids[n - 1], Some(7), Some(50), false)
        .expect_err("dense clique at depth 7 must trip the prefix budget");
    let typed = err
        .downcast_ref::<StorageError>()
        .expect("budget refusal must be a typed StorageError");
    assert!(
        matches!(typed, StorageError::TraversalBudgetExceeded),
        "expected TraversalBudgetExceeded, got: {typed:?}"
    );
    // The wire message names the tunable knob so operators can grep it.
    assert!(
        err.to_string().contains("FIND_PATHS_MAX_PREFIXES"),
        "refusal must name the budget knob: {err}"
    );
}

#[test]
fn find_paths_within_budget_multi_hop_unchanged_3196() {
    // A small chain a-b-c-d plus a shortcut a-d: within budget the BFS
    // returns the SAME set the recursive CTE did (direct first, then the
    // 3-hop), proving the rewrite preserves results.
    let conn = test_db();
    let ids: Vec<String> = ["a", "b", "c", "d"]
        .iter()
        .map(|t| {
            let m = make_memory(&format!("chain-{t}"), "ns", Tier::Long, 5);
            insert(&conn, &m).unwrap();
            m.id
        })
        .collect();
    insert_link_full(&conn, &ids[0], &ids[1], "related_to", None, None, None);
    insert_link_full(&conn, &ids[1], &ids[2], "related_to", None, None, None);
    insert_link_full(&conn, &ids[2], &ids[3], "related_to", None, None, None);
    insert_link_full(&conn, &ids[0], &ids[3], "related_to", None, None, None);
    let paths = find_paths(&conn, &ids[0], &ids[3], Some(4), Some(10), false).unwrap();
    assert_eq!(
        paths,
        vec![
            vec![ids[0].clone(), ids[3].clone()],
            vec![
                ids[0].clone(),
                ids[1].clone(),
                ids[2].clone(),
                ids[3].clone()
            ],
        ]
    );
}

#[test]
fn kg_current_views_parse_offset_valid_until_2266() {
    let conn = test_db();
    let src = make_memory("offset-current-src", "ns", Tier::Long, 5);
    let target = make_memory("offset-current-target", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &target).unwrap();
    // This instant is one hour in the future, but its -12:00 wall-clock
    // rendering sorts before the current UTC rendering byte-wise.
    let west = chrono::FixedOffset::west_opt(12 * 60 * 60).unwrap();
    let future_offset = (chrono::Utc::now() + chrono::Duration::hours(1))
        .with_timezone(&west)
        .to_rfc3339();
    insert_link_full(
        &conn,
        &src.id,
        &target.id,
        "related_to",
        Some("2026-01-01T00:00:00Z"),
        Some(&future_offset),
        None,
    );

    let current = kg_query(&conn, &src.id, 1, None, None, None, false).unwrap();
    assert_eq!(current.len(), 1, "future edge remains current");
    let paths = find_paths(&conn, &src.id, &target.id, Some(1), None, false).unwrap();
    assert_eq!(paths, vec![vec![src.id, target.id]]);
}

#[test]
fn kg_valid_time_malformed_values_fail_closed_2266() {
    let conn = test_db();
    let src = make_memory("malformed-src", "ns", Tier::Long, 5);
    let bad_start = make_memory("malformed-start", "ns", Tier::Long, 5);
    let bad_end = make_memory("malformed-end", "ns", Tier::Long, 5);
    let valid = make_memory("malformed-control", "ns", Tier::Long, 5);
    for memory in [&src, &bad_start, &bad_end, &valid] {
        insert(&conn, memory).unwrap();
    }
    insert_link_full(
        &conn,
        &src.id,
        &bad_start.id,
        "related_to",
        Some("not-rfc3339"),
        None,
        None,
    );
    insert_link_full(
        &conn,
        &src.id,
        &bad_end.id,
        "related_to",
        Some("2026-01-01T00:00:00Z"),
        Some("not-rfc3339"),
        None,
    );
    insert_link_full(
        &conn,
        &src.id,
        &valid.id,
        "related_to",
        Some("2026-01-01T00:00:00Z"),
        None,
        None,
    );

    let timeline = kg_timeline(&conn, &src.id, None, None, None).unwrap();
    assert_eq!(timeline.len(), 2, "malformed valid_from must be hidden");
    assert!(timeline.iter().all(|row| row.target_id != bad_start.id));

    let at = kg_query(
        &conn,
        &src.id,
        1,
        Some("2026-01-02T00:00:00Z"),
        None,
        None,
        false,
    )
    .unwrap();
    assert_eq!(at.len(), 1, "malformed stored bounds must fail closed");
    assert_eq!(at[0].target_id, valid.id);

    let current = kg_query(&conn, &src.id, 1, None, None, None, false).unwrap();
    assert!(current.iter().all(|row| row.target_id != bad_end.id));
    assert!(
        find_paths(&conn, &src.id, &bad_end.id, Some(1), None, false)
            .unwrap()
            .is_empty(),
        "malformed valid_until must not remain current"
    );

    assert!(
        kg_timeline(&conn, &src.id, Some("invalid"), None, None)
            .unwrap()
            .is_empty()
    );
    assert!(
        kg_timeline(&conn, &src.id, None, Some("invalid"), None)
            .unwrap()
            .is_empty()
    );
    assert!(
        kg_query(&conn, &src.id, 1, Some("invalid"), None, None, false)
            .unwrap()
            .is_empty()
    );
}

// -- Pillar 2 / Stream C — kg_query (depth=1) ---------------------------

#[test]
fn kg_query_returns_outbound_neighbors_at_depth_1() {
    let conn = test_db();
    let src = make_memory("alpha", "kg/projects/alpha", Tier::Long, 5);
    let n1 = make_memory("kickoff", "kg/projects/alpha", Tier::Long, 5);
    let n2 = make_memory("design", "kg/projects/alpha", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &n1).unwrap();
    insert(&conn, &n2).unwrap();
    insert_link_full(
        &conn,
        &src.id,
        &n1.id,
        "related_to",
        Some("2026-01-15T00:00:00+00:00"),
        None,
        Some("agent-1"),
    );
    insert_link_full(
        &conn,
        &src.id,
        &n2.id,
        "supersedes",
        Some("2026-02-03T00:00:00+00:00"),
        None,
        Some("agent-2"),
    );

    let nodes = kg_query(&conn, &src.id, 1, None, None, None, false).unwrap();
    assert_eq!(nodes.len(), 2);
    // #3893 - the sqlite temporal key (valid_from) stays the primary order.
    assert_eq!(nodes[0].target_id, n1.id);
    assert_eq!(nodes[1].target_id, n2.id);
    assert_eq!(nodes[0].title, "kickoff");
    assert_eq!(nodes[0].relation, "related_to");
    assert_eq!(nodes[0].observed_by.as_deref(), Some("agent-1"));
    assert_eq!(nodes[0].depth, 1);
    assert_eq!(nodes[0].path, format!("{}->{}", src.id, n1.id));
    assert_eq!(nodes[0].target_namespace, "kg/projects/alpha");
}
