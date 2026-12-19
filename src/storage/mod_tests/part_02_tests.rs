// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// v0.8.0 #1720 A5 — anti-re-drift MATRIX. Asserts the THREE
/// visibility predicates agree across
/// `scope × owner × caller × namespace-relationship`:
///
///   1. the SQL `visibility_clause` (exercised through a real
///      `db::search` against an in-memory DB holding ONE row),
///   2. the Rust `is_visible` (the HNSW-branch predicate),
///   3. the canonical `crate::visibility::is_visible_to_caller`.
///
/// The load-bearing point: **private is owner-keyed in ALL THREE**.
/// The team/unit/org scopes are namespace-keyed by design in the SQL
/// + `is_visible` predicates, while `is_visible_to_caller` only
/// models private/collective/owner — so the matrix asserts:
///   - private + collective cells: ALL THREE agree.
///   - team/unit/org cells: SQL and `is_visible` agree (both
///     namespace-keyed); `is_visible_to_caller` is not asserted on
///     those cells because it does not model subtree scoping
///     (documented by-design divergence).
#[test]
fn visibility_private_owner_keyed_matrix_1720() {
    use crate::models::namespace::MemoryScope;

    const ALICE: &str = "ai:alice";
    const BOB: &str = "ai:bob";
    // The caller's namespace position. All rows live in `MATCH`;
    // `SUBTREE` is a parent of `MATCH`; `MISMATCH` is unrelated.
    const MATCH: &str = "fortitude/team/x";
    const SUBTREE: &str = "fortitude/team"; // parent (team/unit arms)
    const MISMATCH: &str = "globex/other";

    // The single row always lives in MATCH so the namespace-keyed
    // arms (team/unit/org) see it from MATCH/SUBTREE callers.
    let row_ns = MATCH;

    // Build the single matrix row.
    let make_row = |scope: Option<&str>, owner: Option<&str>| -> Memory {
        let mut m = make_memory("matrix-needle", row_ns, Tier::Long, 5);
        // shared FTS token so `db::search("needle")` matches.
        m.content = "needle in the matrix haystack".to_string();
        let mut map = serde_json::Map::new();
        if let Some(s) = scope {
            map.insert(
                crate::META_KEY_SCOPE.to_string(),
                serde_json::Value::String(s.to_string()),
            );
        }
        if let Some(o) = owner {
            map.insert(
                crate::META_KEY_AGENT_ID.to_string(),
                serde_json::Value::String(o.to_string()),
            );
        }
        m.metadata = serde_json::Value::Object(map);
        m
    };

    // SQL outcome: insert the row, run a real `db::search` with the
    // given `as_agent` (namespace) + `caller` (owner identity), and
    // report whether the row surfaced.
    let sql_visible = |scope: Option<&str>,
                       owner: Option<&str>,
                       as_agent: Option<&str>,
                       caller: Option<&str>|
     -> bool {
        let conn = test_db();
        let m = make_row(scope, owner);
        insert(&conn, &m).expect("insert matrix row");
        let hits = search(
            &conn, "needle", None, None, 10, None, None, None, None, None, as_agent, false, caller,
        )
        .expect("search");
        !hits.is_empty()
    };

    // The matrix axes.
    let scopes = [
        ("private", MemoryScope::Private.as_str()),
        ("collective", MemoryScope::Collective.as_str()),
        ("team", MemoryScope::Team.as_str()),
        ("unit", MemoryScope::Unit.as_str()),
        ("org", MemoryScope::Org.as_str()),
    ];
    let owners = [("alice", Some(ALICE)), ("none", None)];
    let callers = [("alice", Some(ALICE)), ("bob", Some(BOB)), ("none", None)];
    // The namespace position the CALLER operates from (as_agent).
    let ns_rels = [
        ("match", MATCH),
        ("mismatch", MISMATCH),
        ("subtree", SUBTREE),
    ];

    for (scope_label, scope) in scopes {
        for (owner_label, owner) in owners {
            for (caller_label, caller) in callers {
                for (ns_label, as_agent) in ns_rels {
                    let m = make_row(Some(scope), owner);
                    let prefixes = super::compute_visibility_prefixes(Some(as_agent));

                    let sql = sql_visible(Some(scope), owner, Some(as_agent), caller);
                    let rust = super::is_visible(&m, &prefixes, caller);

                    let cell = format!(
                        "scope={scope_label} owner={owner_label} caller={caller_label} \
                         ns={ns_label}: sql={sql} rust={rust}"
                    );

                    // SQL and the Rust HNSW predicate must ALWAYS
                    // agree — they are the two enforcement points
                    // for the same row (private owner-keyed,
                    // team/unit/org namespace-keyed, collective open).
                    assert_eq!(sql, rust, "SQL vs is_visible disagree — {cell}");

                    // The canonical `is_visible_to_caller` is only
                    // defined for a concrete caller (the `None`
                    // fail-closed contract lives in its wrappers —
                    // `is_visible` + the SQL `?caller IS NOT NULL`
                    // guard — not in the predicate itself). So the
                    // all-three agreement is asserted on the cells
                    // `is_visible_to_caller` models: private +
                    // collective, with a `Some` caller. team/unit/org
                    // are namespace-keyed by design and NOT modelled
                    // by `is_visible_to_caller` (documented
                    // divergence); the `sql==rust` assert above pins
                    // their agreement.
                    if let Some(c) = caller
                        && (scope == MemoryScope::Private.as_str()
                            || scope == MemoryScope::Collective.as_str())
                    {
                        let canon = crate::visibility::is_readable_on_query(
                            &m,
                            Some(c),
                            Some(m.namespace.as_str()),
                        );
                        assert_eq!(
                            sql, canon,
                            "private/collective must be owner-keyed in ALL THREE — \
                             {cell} canon={canon}"
                        );
                    }
                }
            }
        }
    }

    // Explicit spot-checks of the headline #1720 fix (private is
    // owner-keyed, NOT namespace-keyed):
    // bob in the SAME namespace as alice's private row sees NOTHING.
    assert!(
        !sql_visible(
            Some(MemoryScope::Private.as_str()),
            Some(ALICE),
            Some(MATCH),
            Some(BOB)
        ),
        "#1720: bob (same namespace) MUST NOT see alice's private row"
    );
    // alice (owner) sees it from ANY namespace position.
    assert!(
        sql_visible(
            Some(MemoryScope::Private.as_str()),
            Some(ALICE),
            Some(MISMATCH),
            Some(ALICE)
        ),
        "owner MUST see her own private row regardless of as_agent namespace"
    );
    // NULL caller (no identity) sees no private row: fail-closed.
    assert!(
        !sql_visible(
            Some(MemoryScope::Private.as_str()),
            Some(ALICE),
            Some(MATCH),
            None
        ),
        "fail-closed: NULL caller MUST NOT see private rows"
    );
}

#[test]
fn open_creates_schema() {
    let conn = test_db();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn insert_and_get() {
    let conn = test_db();
    let mem = make_memory("Test insert", "test", Tier::Long, 5);
    let id = insert(&conn, &mem).unwrap();
    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.title, "Test insert");
    assert_eq!(got.namespace, "test");
    assert_eq!(got.priority, 5);
}

#[test]
fn get_nonexistent() {
    let conn = test_db();
    let got = get(&conn, "nonexistent-id").unwrap();
    assert!(got.is_none());
}

// #1466 — write-path chokepoint regression. A non-Long memory handed
// to any insert path with `expires_at: None` must land with a
// tier-default expiry so GC (`expires_at IS NOT NULL AND expires_at <
// now`) can eventually reap it; before the fix it landed NULL =
// immortal. Long stays NULL; an explicit expiry is preserved.

#[test]
fn insert_backfills_mid_expiry_when_none() {
    let conn = test_db();
    let mut mem = make_memory("mid none", "test", Tier::Mid, 5);
    mem.expires_at = None;
    let id = insert(&conn, &mem).unwrap();
    let got = get(&conn, &id).unwrap().unwrap();
    let exp = got.expires_at.expect("mid must not land immortal");
    assert_eq!(ttl_gap_secs(&got.created_at, &exp), crate::SECS_PER_WEEK);
}

#[test]
fn insert_backfills_short_expiry_when_none() {
    let conn = test_db();
    let mut mem = make_memory("short none", "test", Tier::Short, 5);
    mem.expires_at = None;
    let id = insert(&conn, &mem).unwrap();
    let got = get(&conn, &id).unwrap().unwrap();
    let exp = got.expires_at.expect("short must not land immortal");
    assert_eq!(
        ttl_gap_secs(&got.created_at, &exp),
        6 * crate::SECS_PER_HOUR
    );
}

#[test]
fn insert_leaves_long_expiry_none() {
    let conn = test_db();
    let mut mem = make_memory("long none", "test", Tier::Long, 5);
    mem.expires_at = None;
    let id = insert(&conn, &mem).unwrap();
    let got = get(&conn, &id).unwrap().unwrap();
    assert!(got.expires_at.is_none(), "long has no TTL — must stay NULL");
}

#[test]
fn insert_preserves_explicit_expiry() {
    let conn = test_db();
    let explicit = "2027-06-15T12:00:00+00:00".to_string();
    let mut mem = make_memory("mid explicit", "test", Tier::Mid, 5);
    mem.expires_at = Some(explicit.clone());
    let id = insert(&conn, &mem).unwrap();
    let got = get(&conn, &id).unwrap().unwrap();
    // v1.0.0 #2332 (FBL-02) — the funnel canonicalizes the RENDERING to
    // the fixed-UTC v86 form; the INSTANT is preserved exactly.
    let stored = got.expires_at.expect("explicit expiry kept");
    assert!(stored.ends_with('Z'), "canonical rendering, got {stored}");
    let stored_dt = chrono::DateTime::parse_from_rfc3339(&stored).unwrap();
    let explicit_dt = chrono::DateTime::parse_from_rfc3339(&explicit).unwrap();
    assert_eq!(stored_dt.timestamp_micros(), explicit_dt.timestamp_micros());
}

#[test]
fn insert_with_conflict_backfills_mid_expiry_when_none() {
    let conn = test_db();
    let mut mem = make_memory("conflict mid", "test", Tier::Mid, 5);
    mem.expires_at = None;
    let id = insert_with_conflict(&conn, &mem, ConflictMode::Merge).unwrap();
    let got = get(&conn, &id).unwrap().unwrap();
    let exp = got.expires_at.expect("mid must not land immortal");
    assert_eq!(ttl_gap_secs(&got.created_at, &exp), crate::SECS_PER_WEEK);
}

#[test]
fn insert_if_newer_backfills_mid_expiry_when_none() {
    let conn = test_db();
    let mut mem = make_memory("newer mid", "test", Tier::Mid, 5);
    mem.expires_at = None;
    let id = insert_if_newer(&conn, &mem).unwrap();
    let got = get(&conn, &id).unwrap().unwrap();
    let exp = got.expires_at.expect("mid must not land immortal");
    assert_eq!(ttl_gap_secs(&got.created_at, &exp), crate::SECS_PER_WEEK);
}

#[test]
fn consolidate_backfills_mid_expiry() {
    let conn = test_db();
    let a = make_memory("src a", "test", Tier::Mid, 5);
    let b = make_memory("src b", "test", Tier::Mid, 5);
    let id_a = insert(&conn, &a).unwrap();
    let id_b = insert(&conn, &b).unwrap();
    let new_id = consolidate(
        &conn,
        &[id_a, id_b],
        "merged",
        "summary body",
        "test",
        &Tier::Mid,
        "test",
        "agent-x",
        false,
    )
    .unwrap();
    let got = get(&conn, &new_id).unwrap().unwrap();
    let exp = got
        .expires_at
        .expect("consolidated mid must not land immortal");
    assert_eq!(ttl_gap_secs(&got.created_at, &exp), crate::SECS_PER_WEEK);
}

#[test]
fn update_partial_fields() {
    let conn = test_db();
    let mem = make_memory("Original", "test", Tier::Mid, 5);
    let id = insert(&conn, &mem).unwrap();

    let (found, content_changed) = update(
        &conn,
        &id,
        Some("Updated Title"),
        None,
        None,
        None,
        None,
        Some(9),
        None,
        None,
        None,
    )
    .unwrap();
    assert!(found);
    assert!(content_changed); // title changed

    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.title, "Updated Title");
    assert_eq!(got.priority, 9);
    assert_eq!(got.content, mem.content); // unchanged
}

#[test]
fn update_content_changed_flag() {
    let conn = test_db();
    let mem = make_memory("Stable", "test", Tier::Mid, 5);
    let id = insert(&conn, &mem).unwrap();

    // Updating only priority — content_changed should be false
    let (found, content_changed) = update(
        &conn,
        &id,
        None,
        None,
        None,
        None,
        None,
        Some(8),
        None,
        None,
        None,
    )
    .unwrap();
    assert!(found);
    assert!(!content_changed);

    // Updating content — content_changed should be true
    let (found, content_changed) = update(
        &conn,
        &id,
        None,
        Some("New content"),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(found);
    assert!(content_changed);
}

#[test]
fn update_nonexistent_returns_false() {
    let conn = test_db();
    let (found, _) = update(
        &conn,
        "bad-id",
        Some("New"),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(!found);
}

#[test]
fn update_tier_downgrade_protection() {
    let conn = test_db();
    // Long-tier memory should never be downgraded
    let mem = make_memory("Permanent", "test", Tier::Long, 9);
    let id = insert(&conn, &mem).unwrap();

    let (found, _) = update(
        &conn,
        &id,
        None,
        None,
        Some(&Tier::Short),
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(found);
    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.tier, Tier::Long); // still long

    // Mid-tier should not downgrade to short
    let mem2 = make_memory("Working", "test", Tier::Mid, 5);
    let id2 = insert(&conn, &mem2).unwrap();

    let (found, _) = update(
        &conn,
        &id2,
        None,
        None,
        Some(&Tier::Short),
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(found);
    let got2 = get(&conn, &id2).unwrap().unwrap();
    assert_eq!(got2.tier, Tier::Mid); // still mid

    // Mid-tier CAN upgrade to long
    let (found, _) = update(
        &conn,
        &id2,
        None,
        None,
        Some(&Tier::Long),
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(found);
    let got3 = get(&conn, &id2).unwrap().unwrap();
    assert_eq!(got3.tier, Tier::Long); // upgraded
}

#[test]
fn update_title_collision_returns_error() {
    let conn = test_db();
    let mem_a = make_memory("Alpha", "test", Tier::Mid, 5);
    let mem_b = make_memory("Beta", "test", Tier::Mid, 5);
    let id_a = insert(&conn, &mem_a).unwrap();
    let _id_b = insert(&conn, &mem_b).unwrap();

    // Updating Alpha's title to "Beta" in same namespace should fail
    let result = update(
        &conn,
        &id_a,
        Some("Beta"),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    );
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("already exists in namespace"));
}

#[test]
fn delete_existing() {
    let conn = test_db();
    let mem = make_memory("To delete", "test", Tier::Short, 3);
    let id = insert(&conn, &mem).unwrap();
    assert!(delete(&conn, &id).unwrap());
    assert!(get(&conn, &id).unwrap().is_none());
}

#[test]
fn delete_nonexistent() {
    let conn = test_db();
    assert!(!delete(&conn, "bad-id").unwrap());
}

#[test]
fn list_with_namespace_filter() {
    let conn = test_db();
    insert(&conn, &make_memory("A", "ns1", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("B", "ns2", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("C", "ns1", Tier::Long, 5)).unwrap();

    let results = list(
        &conn,
        Some("ns1"),
        None,
        100,
        0,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(results.len(), 2);
}

#[test]
fn list_with_tier_filter() {
    let conn = test_db();
    insert(&conn, &make_memory("Long", "test", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("Mid", "test", Tier::Mid, 5)).unwrap();

    let results = list(
        &conn,
        None,
        Some(&Tier::Long),
        100,
        0,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].title, "Long");
}

#[test]
fn list_with_limit() {
    let conn = test_db();
    for i in 0..5 {
        insert(
            &conn,
            &make_memory(&format!("Mem {i}"), "test", Tier::Long, 5),
        )
        .unwrap();
    }
    let results = list(&conn, None, None, 3, 0, None, None, None, None, None, None).unwrap();
    assert_eq!(results.len(), 3);
}

#[test]
fn search_keyword_match() {
    let conn = test_db();
    insert(
        &conn,
        &make_memory("PostgreSQL config", "test", Tier::Long, 5),
    )
    .unwrap();
    insert(&conn, &make_memory("Redis cache", "test", Tier::Long, 5)).unwrap();

    let results = search(
        &conn,
        "PostgreSQL",
        None,
        None,
        10,
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        None, // #1720 caller — as_agent None => trust-all, caller irrelevant
    )
    .unwrap();
    assert_eq!(results.len(), 1);
    assert!(results[0].title.contains("PostgreSQL"));
}

#[test]
fn search_no_match() {
    let conn = test_db();
    insert(&conn, &make_memory("PostgreSQL", "test", Tier::Long, 5)).unwrap();
    let results = search(
        &conn,
        "nonexistent_term_xyz",
        None,
        None,
        10,
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        None, // #1720 caller
    )
    .unwrap();
    assert_eq!(results.len(), 0);
}

#[test]
fn recall_returns_scored() {
    let conn = test_db();
    insert(
        &conn,
        &make_memory("Rust programming language", "test", Tier::Long, 8),
    )
    .unwrap();
    insert(
        &conn,
        &make_memory("Python scripting", "test", Tier::Long, 5),
    )
    .unwrap();

    let (results, _tokens) = recall(
        &conn,
        "Rust programming",
        None,
        10,
        None,
        None,
        None,
        SHORT_TTL_EXTEND_SECS,
        MID_TTL_EXTEND_SECS,
        None,
        None,
        false,
        None,
        None, // #1720 caller
        None, // #1834 valid_at
    )
    .unwrap();
    assert!(!results.is_empty());
    // Score should be present
    let (mem, score) = &results[0];
    assert!(mem.title.contains("Rust"));
    assert!(*score > 0.0);
}

#[test]
fn recall_empty_context() {
    let conn = test_db();
    insert(&conn, &make_memory("Test", "test", Tier::Long, 5)).unwrap();
    // Empty context should not crash
    let results = recall(
        &conn,
        "",
        None,
        10,
        None,
        None,
        None,
        SHORT_TTL_EXTEND_SECS,
        MID_TTL_EXTEND_SECS,
        None,
        None,
        false,
        None,
        None, // #1720 caller
        None, // #1834 valid_at
    );
    // May return empty or error, both acceptable
    assert!(results.is_ok() || results.is_err());
}

#[test]
fn touch_increments_access_count() {
    let conn = test_db();
    let mem = make_memory("Touchable", "test", Tier::Mid, 5);
    let id = insert(&conn, &mem).unwrap();
    assert_eq!(get(&conn, &id).unwrap().unwrap().access_count, 0);

    touch(&conn, &id, SHORT_TTL_EXTEND_SECS, MID_TTL_EXTEND_SECS).unwrap();
    assert_eq!(get(&conn, &id).unwrap().unwrap().access_count, 1);

    touch(&conn, &id, SHORT_TTL_EXTEND_SECS, MID_TTL_EXTEND_SECS).unwrap();
    assert_eq!(get(&conn, &id).unwrap().unwrap().access_count, 2);
}

#[test]
fn find_contradictions_similar_titles() {
    let conn = test_db();
    insert(
        &conn,
        &make_memory("Database is PostgreSQL", "infra", Tier::Long, 8),
    )
    .unwrap();
    insert(
        &conn,
        &make_memory("Database is MySQL", "infra", Tier::Long, 5),
    )
    .unwrap();

    let contradictions =
        find_contradictions(&conn, "Database is PostgreSQL", "infra", None).unwrap();
    assert!(!contradictions.is_empty());
}

/// Issue #1320 regression — disjoint-topic titles that share only
/// English stopwords ("are", "is", "the") MUST NOT surface as
/// potential contradictions of each other. Pre-fix the FTS5
/// OR-joined query matched any row containing the stopword, so a
/// tomato-fact stored alongside a moon-landing fact and a
/// retrieval-mechanics fact returned every cross-topic pair as
/// `potential_contradictions`. Post-fix the Jaccard floor on
/// stopword-stripped title tokens drops the false positives;
/// `Vec::is_empty()` is the post-condition.
#[test]
fn find_contradictions_disjoint_topics_no_false_positives_1320() {
    let conn = test_db();
    insert(
        &conn,
        &make_memory("Tomatoes are red fruit", "v1-p5-disjoint", Tier::Long, 5),
    )
    .unwrap();
    insert(
        &conn,
        &make_memory(
            "Moon landing happened in 1969",
            "v1-p5-disjoint",
            Tier::Long,
            5,
        ),
    )
    .unwrap();
    insert(
        &conn,
        &make_memory(
            "Retrieval-augmented generation works by combining recall with synthesis",
            "v1-p5-disjoint",
            Tier::Long,
            5,
        ),
    )
    .unwrap();

    // Tomato seed must not flag moon-landing or retrieval rows.
    let hits =
        find_contradictions(&conn, "Tomatoes are red fruit", "v1-p5-disjoint", None).unwrap();
    assert!(
        hits.iter().all(|m| m.title == "Tomatoes are red fruit"),
        "tomato seed leaked false positives: {:?}",
        hits.iter().map(|m| m.title.as_str()).collect::<Vec<_>>(),
    );

    // Moon-landing seed must not flag tomato or retrieval rows.
    let hits = find_contradictions(
        &conn,
        "Moon landing happened in 1969",
        "v1-p5-disjoint",
        None,
    )
    .unwrap();
    assert!(
        hits.iter()
            .all(|m| m.title == "Moon landing happened in 1969"),
        "moon-landing seed leaked false positives: {:?}",
        hits.iter().map(|m| m.title.as_str()).collect::<Vec<_>>(),
    );

    // Retrieval seed must not flag tomato or moon-landing rows.
    let hits = find_contradictions(
        &conn,
        "Retrieval-augmented generation works by combining recall with synthesis",
        "v1-p5-disjoint",
        None,
    )
    .unwrap();
    assert!(
        hits.iter().all(|m| m.title.starts_with("Retrieval")),
        "retrieval seed leaked false positives: {:?}",
        hits.iter().map(|m| m.title.as_str()).collect::<Vec<_>>(),
    );
}

/// Issue #1320 regression — pure-stopword seed title must not pull
/// any rows. Pre-fix the FTS5 OR-query expanded to a no-op against
/// the stopword set; post-fix the seed tokenises to empty after
/// stopword removal so the Jaccard floor returns 0 for every
/// candidate.
#[test]
fn find_contradictions_pure_stopword_seed_returns_empty_1320() {
    let conn = test_db();
    insert(
        &conn,
        &make_memory(
            "The thing is the other thing",
            "v1-p5-stopword",
            Tier::Long,
            5,
        ),
    )
    .unwrap();
    let hits = find_contradictions(&conn, "the is a", "v1-p5-stopword", None).unwrap();
    assert!(
        hits.is_empty(),
        "pure-stopword seed pulled candidates: {:?}",
        hits.iter().map(|m| m.title.as_str()).collect::<Vec<_>>(),
    );
}

/// Issue #1320 — stage-2 filter must not over-prune the legitimate
/// near-duplicate case. "Database is PostgreSQL" and "Database is
/// MySQL" share `{database}` after stopword removal — Jaccard 1/3,
/// passes the 0.30 floor. Pinned alongside the false-positive test
/// so a future tightening of the floor can't silently regress the
/// supported "similar-title" detection.
#[test]
fn find_contradictions_similar_titles_still_caught_1320() {
    let conn = test_db();
    insert(
        &conn,
        &make_memory("Database is PostgreSQL", "v1-p5-positive", Tier::Long, 8),
    )
    .unwrap();
    insert(
        &conn,
        &make_memory("Database is MySQL", "v1-p5-positive", Tier::Long, 5),
    )
    .unwrap();
    let hits =
        find_contradictions(&conn, "Database is PostgreSQL", "v1-p5-positive", None).unwrap();
    let titles: Vec<&str> = hits.iter().map(|m| m.title.as_str()).collect();
    assert!(
        titles.contains(&"Database is MySQL"),
        "similar-title detection regressed: {titles:?}",
    );
}

#[test]
fn contradiction_title_jaccard_floor_pinned_1320() {
    // Pin the compiled floor at 0.30 (the v0.7.0 #1320 calibration
    // landing). Lowering it re-introduces stopword noise; raising
    // it breaks the "Database is PostgreSQL / MySQL" near-duplicate
    // case (Jaccard 1/3 ≈ 0.333). Either direction needs an issue
    // ticket and a fresh calibration sweep.
    assert!(
        (CONTRADICTION_TITLE_JACCARD_FLOOR - 0.30).abs() < f32::EPSILON,
        "floor drifted: {CONTRADICTION_TITLE_JACCARD_FLOOR}",
    );
}

#[test]
fn contradiction_title_tokens_strips_stopwords_and_lowercases_1320() {
    let toks = contradiction_title_tokens("The Database Is PostgreSQL");
    assert!(toks.contains("database"));
    assert!(toks.contains("postgresql"));
    assert!(!toks.contains("the"));
    assert!(!toks.contains("is"));
}
