// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn kg_query_filters_by_valid_at_window() {
    let conn = test_db();
    let src = make_memory("e", "ns", Tier::Long, 5);
    let t1 = make_memory("e1", "ns", Tier::Long, 5);
    let t2 = make_memory("e2", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &t1).unwrap();
    insert(&conn, &t2).unwrap();
    // t1 valid 2026-01-01 → 2026-02-01; t2 valid from 2026-03-01.
    insert_link_full(
        &conn,
        &src.id,
        &t1.id,
        "related_to",
        Some("2026-01-01T00:00:00+00:00"),
        Some("2026-02-01T00:00:00+00:00"),
        None,
    );
    insert_link_full(
        &conn,
        &src.id,
        &t2.id,
        "related_to",
        Some("2026-03-01T00:00:00+00:00"),
        None,
        None,
    );

    // At 2026-01-15 only t1 is valid.
    let n_jan = kg_query(
        &conn,
        &src.id,
        1,
        Some("2026-01-15T00:00:00+00:00"),
        None,
        None,
        false,
    )
    .unwrap();
    assert_eq!(n_jan.len(), 1);
    assert_eq!(n_jan[0].target_id, t1.id);

    // At 2026-02-15 the first link is closed, the second hasn't
    // started yet — empty.
    let n_feb = kg_query(
        &conn,
        &src.id,
        1,
        Some("2026-02-15T00:00:00+00:00"),
        None,
        None,
        false,
    )
    .unwrap();
    assert!(n_feb.is_empty());

    // At 2026-04-01 only t2 is valid.
    let n_apr = kg_query(
        &conn,
        &src.id,
        1,
        Some("2026-04-01T00:00:00+00:00"),
        None,
        None,
        false,
    )
    .unwrap();
    assert_eq!(n_apr.len(), 1);
    assert_eq!(n_apr[0].target_id, t2.id);
}

#[test]
fn kg_valid_time_compares_instants_without_rewriting_signed_bytes_2266() {
    use crate::identity::{keypair, sign as link_sign, verify as link_verify};

    let conn = test_db();
    let src = make_memory("offset-src", "ns", Tier::Long, 5);
    let target = make_memory("offset-target", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &target).unwrap();
    // Stored rendering denotes 00:00Z -> 01:00Z. Byte-wise comparison
    // against the Z-rendered query would incorrectly treat the start as
    // later merely because its wall-clock hour is `01`.
    let signed_start = "2026-01-01T01:00:00+01:00";
    let signed_end = "2026-01-01T02:00:00+01:00";
    let kp = keypair::generate("ai:peer").expect("generate signing key");
    let created_at = chrono::Utc::now().to_rfc3339();
    let signable = link_sign::SignableLink {
        src_id: &src.id,
        dst_id: &target.id,
        relation: "related_to",
        observed_by: Some(kp.agent_id.as_str()),
        created_at: Some(created_at.as_str()),
        valid_from: Some(signed_start),
        valid_until: Some(signed_end),
    };
    let signature = link_sign::sign(&kp, &signable).expect("sign noncanonical-offset link");
    conn.execute(
        "INSERT INTO memory_links \
         (source_id, target_id, relation, created_at, valid_from, valid_until, \
          observed_by, signature, attest_level) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'self_signed')",
        params![
            &src.id,
            &target.id,
            "related_to",
            &created_at,
            signed_start,
            signed_end,
            &kp.agent_id,
            &signature,
        ],
    )
    .expect("insert signed noncanonical-offset link");

    let at_half_hour = kg_query(
        &conn,
        &src.id,
        1,
        Some("2026-01-01T00:30:00Z"),
        None,
        None,
        false,
    )
    .unwrap();
    assert_eq!(at_half_hour.len(), 1);
    assert_eq!(at_half_hour[0].target_id, target.id);

    let immediately_before_end = kg_query(
        &conn,
        &src.id,
        1,
        Some("2026-01-01T00:59:59.999999Z"),
        None,
        None,
        false,
    )
    .unwrap();
    assert_eq!(immediately_before_end.len(), 1);
    let at_end = kg_query(
        &conn,
        &src.id,
        1,
        Some("2026-01-01T01:00:00Z"),
        None,
        None,
        false,
    )
    .unwrap();
    assert!(at_end.is_empty(), "valid_until must remain end-exclusive");

    let timeline = kg_timeline(
        &conn,
        &src.id,
        Some("2026-01-01T00:00:00Z"),
        Some("2026-01-01T00:00:00Z"),
        None,
    )
    .unwrap();
    assert_eq!(timeline.len(), 1);
    assert_eq!(timeline[0].valid_from, signed_start);
    // #3809 - readers emit the canonical `Z` stamp; the stored signed
    // bytes are asserted unchanged below.
    assert_eq!(
        timeline[0].valid_until.as_deref(),
        Some("2026-01-01T01:00:00Z")
    );

    let (stored_start, stored_end, stored_signature): (String, String, Vec<u8>) = conn
        .query_row(
            "SELECT valid_from, valid_until, signature FROM memory_links \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = 'related_to'",
            params![&src.id, &target.id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("read signed link after temporal queries");
    assert_eq!(stored_start, signed_start);
    assert_eq!(stored_end, signed_end);
    assert_eq!(stored_signature, signature);
    let persisted = link_sign::SignableLink {
        src_id: &src.id,
        dst_id: &target.id,
        relation: "related_to",
        observed_by: Some(kp.agent_id.as_str()),
        created_at: Some(created_at.as_str()),
        valid_from: Some(stored_start.as_str()),
        valid_until: Some(stored_end.as_str()),
    };
    link_verify::verify(&kp.public, &persisted, &stored_signature)
        .expect("temporal reads must preserve the authoritative H2 signature");

    // The parser projection is integer microseconds, not julianday's
    // floating-point approximation: a one-microsecond boundary remains
    // observable under the v86 precision contract.
    let micro_target = make_memory("micro-target", "ns", Tier::Long, 5);
    insert(&conn, &micro_target).unwrap();
    insert_link_full(
        &conn,
        &src.id,
        &micro_target.id,
        "related_to",
        Some("2026-01-01T00:00:00.000002Z"),
        None,
        None,
    );
    let before_micro = kg_query(
        &conn,
        &src.id,
        1,
        Some("2026-01-01T00:00:00.000001Z"),
        None,
        None,
        false,
    )
    .unwrap();
    assert_eq!(before_micro.len(), 1);
    assert_eq!(before_micro[0].target_id, target.id);
    let at_micro = kg_query(
        &conn,
        &src.id,
        1,
        Some("2026-01-01T00:00:00.000002Z"),
        None,
        None,
        false,
    )
    .unwrap();
    assert_eq!(at_micro.len(), 2);
}

#[test]
fn kg_timeline_orders_by_parsed_instant_2266() {
    let conn = test_db();
    let src = make_memory("timeline-order-src", "ns", Tier::Long, 5);
    let earlier = make_memory("timeline-order-earlier", "ns", Tier::Long, 5);
    let later = make_memory("timeline-order-later", "ns", Tier::Long, 5);
    for memory in [&src, &earlier, &later] {
        insert(&conn, memory).unwrap();
    }
    // Lexically `00:00Z` sorts before `01:30+02`, but the latter denotes
    // 23:30Z on the previous day and must appear first chronologically.
    insert_link_full(
        &conn,
        &src.id,
        &later.id,
        "related_to",
        Some("2026-01-01T00:00:00Z"),
        None,
        None,
    );
    insert_link_full(
        &conn,
        &src.id,
        &earlier.id,
        "related_to",
        Some("2026-01-01T01:30:00+02:00"),
        None,
        None,
    );

    let timeline = kg_timeline(&conn, &src.id, None, None, None).unwrap();
    assert_eq!(timeline.len(), 2);
    assert_eq!(timeline[0].target_id, earlier.id);
    assert_eq!(timeline[1].target_id, later.id);
}

#[test]
fn kg_query_skips_null_valid_from_when_valid_at_filter_active() {
    let conn = test_db();
    let src = make_memory("s", "ns", Tier::Long, 5);
    let t = make_memory("t", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &t).unwrap();
    // Link with NULL valid_from — must be invisible to a temporally
    // scoped query (we cannot tell if it was valid at any point).
    insert_link_full(&conn, &src.id, &t.id, "related_to", None, None, None);

    let with_filter = kg_query(
        &conn,
        &src.id,
        1,
        Some("2026-01-15T00:00:00+00:00"),
        None,
        None,
        false,
    )
    .unwrap();
    assert!(with_filter.is_empty());

    // Without the filter, the same link IS returned.
    let without = kg_query(&conn, &src.id, 1, None, None, None, false).unwrap();
    assert_eq!(without.len(), 1);
    assert_eq!(without[0].target_id, t.id);
}

#[test]
fn kg_query_filters_by_allowed_agents() {
    let conn = test_db();
    let src = make_memory("s", "ns", Tier::Long, 5);
    let t1 = make_memory("t1", "ns", Tier::Long, 5);
    let t2 = make_memory("t2", "ns", Tier::Long, 5);
    let t3 = make_memory("t3", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &t1).unwrap();
    insert(&conn, &t2).unwrap();
    insert(&conn, &t3).unwrap();
    insert_link_full(
        &conn,
        &src.id,
        &t1.id,
        "related_to",
        Some("2026-01-01T00:00:00+00:00"),
        None,
        Some("agent-a"),
    );
    insert_link_full(
        &conn,
        &src.id,
        &t2.id,
        "related_to",
        Some("2026-01-02T00:00:00+00:00"),
        None,
        Some("agent-b"),
    );
    // Link with NULL observed_by must be excluded once the agent
    // filter is active (`NULL IN (...)` is NULL/false in SQLite).
    insert_link_full(
        &conn,
        &src.id,
        &t3.id,
        "related_to",
        Some("2026-01-03T00:00:00+00:00"),
        None,
        None,
    );

    let allow_a = vec!["agent-a".to_string()];
    let only_a = kg_query(&conn, &src.id, 1, None, Some(&allow_a), None, false).unwrap();
    assert_eq!(only_a.len(), 1);
    assert_eq!(only_a[0].target_id, t1.id);

    let allow_both = vec!["agent-a".to_string(), "agent-b".to_string()];
    let both = kg_query(&conn, &src.id, 1, None, Some(&allow_both), None, false).unwrap();
    assert_eq!(both.len(), 2);
}

#[test]
fn kg_query_empty_allowed_agents_returns_zero_rows() {
    let conn = test_db();
    let src = make_memory("s", "ns", Tier::Long, 5);
    let t = make_memory("t", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &t).unwrap();
    insert_link_full(
        &conn,
        &src.id,
        &t.id,
        "related_to",
        Some("2026-01-01T00:00:00+00:00"),
        None,
        Some("agent-a"),
    );

    // Sanity: no filter returns the link.
    let unfiltered = kg_query(&conn, &src.id, 1, None, None, None, false).unwrap();
    assert_eq!(unfiltered.len(), 1);

    // Empty allowlist == "no agents trusted" — must return zero
    // rows, not silently fall through to the unfiltered path.
    let empty: Vec<String> = Vec::new();
    let none = kg_query(&conn, &src.id, 1, None, Some(&empty), None, false).unwrap();
    assert!(none.is_empty());
}

#[test]
fn kg_query_rejects_max_depth_zero() {
    let conn = test_db();
    let src = make_memory("s", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    let err = kg_query(&conn, &src.id, 0, None, None, None, false).unwrap_err();
    assert!(err.to_string().contains("max_depth"));
}

#[test]
fn kg_query_rejects_unsupported_max_depth() {
    // The recursive-CTE slice supports depth 1..=5; passing 6+ must
    // produce an explicit error so callers learn they hit the
    // ceiling rather than receiving a partial graph.
    let conn = test_db();
    let src = make_memory("s", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    let err = kg_query(
        &conn,
        &src.id,
        KG_QUERY_MAX_SUPPORTED_DEPTH + 1,
        None,
        None,
        None,
        false,
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains(&format!("max_depth={}", KG_QUERY_MAX_SUPPORTED_DEPTH + 1)));
    assert!(msg.contains(&format!("supported depth={KG_QUERY_MAX_SUPPORTED_DEPTH}")));
}

#[test]
fn kg_query_traverses_multiple_hops() {
    // src -> mid -> leaf. depth=2 must return both hops, with
    // depth/path reflecting the chain.
    let conn = test_db();
    let src = make_memory("src", "ns", Tier::Long, 5);
    let mid = make_memory("mid", "ns", Tier::Long, 5);
    let leaf = make_memory("leaf", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &mid).unwrap();
    insert(&conn, &leaf).unwrap();
    insert_link_full(
        &conn,
        &src.id,
        &mid.id,
        "related_to",
        Some("2026-01-01T00:00:00+00:00"),
        None,
        Some("agent-x"),
    );
    insert_link_full(
        &conn,
        &mid.id,
        &leaf.id,
        "supersedes",
        Some("2026-01-02T00:00:00+00:00"),
        None,
        Some("agent-x"),
    );

    // depth=1 sees only mid.
    let d1 = kg_query(&conn, &src.id, 1, None, None, None, false).unwrap();
    assert_eq!(d1.len(), 1);
    assert_eq!(d1[0].target_id, mid.id);
    assert_eq!(d1[0].depth, 1);

    // depth=2 sees both, ordered shallow-first.
    let d2 = kg_query(&conn, &src.id, 2, None, None, None, false).unwrap();
    assert_eq!(d2.len(), 2);
    assert_eq!(d2[0].target_id, mid.id);
    assert_eq!(d2[0].depth, 1);
    assert_eq!(d2[0].path, format!("{}->{}", src.id, mid.id));
    assert_eq!(d2[1].target_id, leaf.id);
    assert_eq!(d2[1].depth, 2);
    assert_eq!(d2[1].relation, "supersedes");
    assert_eq!(d2[1].path, format!("{}->{}->{}", src.id, mid.id, leaf.id));
}

#[test]
fn kg_query_multi_hop_respects_valid_at_per_hop() {
    // src -> mid valid 2026-01..02; mid -> leaf valid 2026-04+.
    // At valid_at=2026-01-15 the second hop is not yet valid, so
    // only mid is returned; at valid_at=2026-04-15 the first hop is
    // closed, so both are filtered out.
    let conn = test_db();
    let src = make_memory("s", "ns", Tier::Long, 5);
    let mid = make_memory("m", "ns", Tier::Long, 5);
    let leaf = make_memory("l", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &mid).unwrap();
    insert(&conn, &leaf).unwrap();
    insert_link_full(
        &conn,
        &src.id,
        &mid.id,
        "related_to",
        Some("2026-01-01T00:00:00+00:00"),
        Some("2026-02-01T00:00:00+00:00"),
        None,
    );
    insert_link_full(
        &conn,
        &mid.id,
        &leaf.id,
        "related_to",
        Some("2026-04-01T00:00:00+00:00"),
        None,
        None,
    );

    let mid_only = kg_query(
        &conn,
        &src.id,
        3,
        Some("2026-01-15T00:00:00+00:00"),
        None,
        None,
        false,
    )
    .unwrap();
    assert_eq!(mid_only.len(), 1);
    assert_eq!(mid_only[0].target_id, mid.id);

    let neither = kg_query(
        &conn,
        &src.id,
        3,
        Some("2026-04-15T00:00:00+00:00"),
        None,
        None,
        false,
    )
    .unwrap();
    assert!(neither.is_empty());
}

#[test]
fn kg_query_detects_cycles() {
    // a -> b -> c -> a forms a cycle. Even with max_depth=5, the
    // traversal must stop revisiting nodes that are already on the
    // path; the result lists each reachable node at most once.
    let conn = test_db();
    let a = make_memory("a", "ns", Tier::Long, 5);
    let b = make_memory("b", "ns", Tier::Long, 5);
    let c = make_memory("c", "ns", Tier::Long, 5);
    insert(&conn, &a).unwrap();
    insert(&conn, &b).unwrap();
    insert(&conn, &c).unwrap();
    insert_link_full(
        &conn,
        &a.id,
        &b.id,
        "related_to",
        Some("2026-01-01T00:00:00+00:00"),
        None,
        None,
    );
    insert_link_full(
        &conn,
        &b.id,
        &c.id,
        "related_to",
        Some("2026-01-02T00:00:00+00:00"),
        None,
        None,
    );
    insert_link_full(
        &conn,
        &c.id,
        &a.id,
        "related_to",
        Some("2026-01-03T00:00:00+00:00"),
        None,
        None,
    );

    let nodes = kg_query(&conn, &a.id, 5, None, None, None, false).unwrap();
    // Expect b at depth 1 and c at depth 2; the cycle back to a is
    // pruned. (The c->a edge could in principle surface a again at
    // depth 3, but only if a is not on its own path — and the
    // anchor seeds path with `a->b`, so a IS on every descendant
    // path through b/c.)
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].target_id, b.id);
    assert_eq!(nodes[0].depth, 1);
    assert_eq!(nodes[1].target_id, c.id);
    assert_eq!(nodes[1].depth, 2);
}

#[test]
fn kg_query_multi_hop_filters_by_allowed_agents_per_hop() {
    // src -> mid (agent-a), mid -> leaf (agent-b). With allow=[a]
    // only the first hop survives; with allow=[a,b] both surface.
    let conn = test_db();
    let src = make_memory("s", "ns", Tier::Long, 5);
    let mid = make_memory("m", "ns", Tier::Long, 5);
    let leaf = make_memory("l", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &mid).unwrap();
    insert(&conn, &leaf).unwrap();
    insert_link_full(
        &conn,
        &src.id,
        &mid.id,
        "related_to",
        Some("2026-01-01T00:00:00+00:00"),
        None,
        Some("agent-a"),
    );
    insert_link_full(
        &conn,
        &mid.id,
        &leaf.id,
        "related_to",
        Some("2026-01-02T00:00:00+00:00"),
        None,
        Some("agent-b"),
    );

    let allow_a = vec!["agent-a".to_string()];
    let only_first = kg_query(&conn, &src.id, 3, None, Some(&allow_a), None, false).unwrap();
    assert_eq!(only_first.len(), 1);
    assert_eq!(only_first[0].target_id, mid.id);

    let allow_both = vec!["agent-a".to_string(), "agent-b".to_string()];
    let both = kg_query(&conn, &src.id, 3, None, Some(&allow_both), None, false).unwrap();
    assert_eq!(both.len(), 2);
    assert_eq!(both[1].target_id, leaf.id);
    assert_eq!(both[1].depth, 2);
}

#[test]
fn kg_query_limit_clamped_to_max() {
    let conn = test_db();
    let src = make_memory("s", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    for i in 0..3 {
        let t = make_memory(&format!("t{i}"), "ns", Tier::Long, 5);
        insert(&conn, &t).unwrap();
        insert_link_full(
            &conn,
            &src.id,
            &t.id,
            "related_to",
            Some(&format!("2026-01-{:02}T00:00:00+00:00", i + 1)),
            None,
            None,
        );
    }

    // limit=usize::MAX clamps to KG_QUERY_MAX_LIMIT (1000),
    // which is bigger than our 3 rows — all returned.
    let all = kg_query(&conn, &src.id, 1, None, None, Some(usize::MAX), false).unwrap();
    assert_eq!(all.len(), 3);

    // limit=0 clamps up to 1.
    let one = kg_query(&conn, &src.id, 1, None, None, Some(0), false).unwrap();
    assert_eq!(one.len(), 1);
}

#[test]
fn kg_query_empty_for_unknown_source() {
    let conn = test_db();
    let nodes = kg_query(&conn, "no-such-id", 1, None, None, None, false).unwrap();
    assert!(nodes.is_empty());
}

#[test]
fn schema_v15_existing_links_get_valid_from_backfilled() {
    // Simulate a v14 database with one link, then re-run the
    // v15 migration and assert valid_from was backfilled to the
    // source memory's created_at. We do this by opening a fresh
    // db (which is at v15), inserting a link with NULL valid_from,
    // rolling schema_version back to 14, and re-opening to force
    // the v15 block to re-execute the backfill UPDATE.
    let path = std::env::temp_dir().join(format!(
        "ai_memory_v15_backfill_{}.db",
        uuid::Uuid::new_v4()
    ));
    {
        let conn = open(&path).unwrap();
        let src = make_memory("src", "test", Tier::Long, 5);
        let tgt = make_memory("tgt", "test", Tier::Long, 5);
        insert(&conn, &src).unwrap();
        insert(&conn, &tgt).unwrap();
        // Insert a link directly with NULL valid_from to mimic
        // pre-migration state.
        conn.execute(
            "INSERT INTO memory_links (source_id, target_id, relation, created_at, valid_from) \
             VALUES (?1, ?2, 'related_to', ?3, NULL)",
            params![&src.id, &tgt.id, &chrono::Utc::now().to_rfc3339()],
        )
        .unwrap();
        // Roll schema back to v14 and re-run migrate via re-open.
        conn.execute("DELETE FROM schema_version", []).unwrap();
        conn.execute("INSERT INTO schema_version (version) VALUES (14)", [])
            .unwrap();
    }

    let conn2 = open(&path).unwrap();
    let backfilled: Option<String> = conn2
        .query_row("SELECT valid_from FROM memory_links LIMIT 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(
        backfilled.is_some(),
        "expected valid_from to be backfilled, got NULL"
    );
    drop(crate::test_tmp_retain::DbFiles::new(path));
}

#[test]
fn namespace_prefix_query_index_available() {
    let conn = test_db();
    // SQLite's default BINARY collation supports prefix-matching LIKE queries
    // with the idx_memories_namespace index. Verify the index exists and a
    // simple prefix query can execute (EXPLAIN QUERY PLAN output varies by
    // SQLite version and query planner heuristics, so we just check that the
    // query completes without error).
    let result: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_memories_namespace'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        result,
        Some("idx_memories_namespace".to_string()),
        "idx_memories_namespace index should exist"
    );

    // Execute a prefix LIKE query to ensure it compiles and runs
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace LIKE 'test/%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}

// -----------------------------------------------------------------
// Doctor (P7) helper unit tests.
// -----------------------------------------------------------------

#[test]
fn doctor_dim_violations_post_p2_returns_zero_on_fresh_db() {
    // Post-P2 (schema v18+), a fresh DB has the `embedding_dim` column
    // but zero rows in violation. The helper must report Some(0), not
    // None. (Pre-P2 it returned None to indicate "column not yet
    // present"; that path is now obsolete.)
    let conn = test_db();
    let result = doctor_dim_violations(&conn).unwrap();
    assert_eq!(result, Some(0));
}

#[test]
fn doctor_oldest_pending_age_secs_empty_queue() {
    let conn = test_db();
    let age = doctor_oldest_pending_age_secs(&conn).unwrap();
    assert_eq!(age, None);
}

#[test]
fn doctor_oldest_pending_age_secs_reports_age() {
    let conn = test_db();
    let one_hour_ago = (Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
    conn.execute(
        "INSERT INTO pending_actions (id, action_type, namespace, payload, requested_by, requested_at, status)
         VALUES ('p1', 'store', 'ns', '{}', 'agent', ?1, 'pending')",
        params![one_hour_ago],
    )
    .unwrap();
    let age = doctor_oldest_pending_age_secs(&conn).unwrap().unwrap();
    // Allow a generous margin — the test machine clock is the source of truth.
    assert!((3500..=3700).contains(&age), "expected ~3600s, got {age}");
}

#[test]
fn doctor_governance_coverage_with_namespace_meta() {
    let conn = test_db();
    // No namespaces — both counts zero.
    let (with, without) = doctor_governance_coverage(&conn).unwrap();
    assert_eq!((with, without), (0, 0));
}

#[test]
fn doctor_governance_depth_distribution_chains() {
    let conn = test_db();
    // Build a small inheritance tree: root -> a -> a/b -> a/b/c
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO namespace_meta (namespace, parent_namespace, updated_at) VALUES ('root', NULL, ?1)",
        params![now],
    ).unwrap();
    conn.execute(
        "INSERT INTO namespace_meta (namespace, parent_namespace, updated_at) VALUES ('a', 'root', ?1)",
        params![now],
    ).unwrap();
    conn.execute(
        "INSERT INTO namespace_meta (namespace, parent_namespace, updated_at) VALUES ('a/b', 'a', ?1)",
        params![now],
    ).unwrap();
    conn.execute(
        "INSERT INTO namespace_meta (namespace, parent_namespace, updated_at) VALUES ('a/b/c', 'a/b', ?1)",
        params![now],
    ).unwrap();
    let dist = doctor_governance_depth_distribution(&conn).unwrap();
    assert_eq!(dist[0], 1, "root has depth 0");
    assert_eq!(dist[1], 1, "a has depth 1");
    assert_eq!(dist[2], 1, "a/b has depth 2");
    assert_eq!(dist[3], 1, "a/b/c has depth 3");
}

#[test]
fn doctor_webhook_delivery_totals_empty() {
    let conn = test_db();
    let (dispatched, failed) = doctor_webhook_delivery_totals(&conn).unwrap();
    assert_eq!((dispatched, failed), (0, 0));
}

#[test]
fn doctor_sync_peer_watermarks_empty_3655() {
    let conn = test_db();
    let w = doctor_sync_peer_watermarks(&conn, Utc::now()).unwrap();
    assert_eq!(w, SyncWatermarks::default());
    assert_eq!(w.row_count(), 0);
}

/// #3655 — a missing table is a FAILED probe, never `Ok(empty)`.
#[test]
fn doctor_sync_peer_watermarks_absent_table_is_err_3655() {
    let conn = test_db();
    conn.execute_batch("DROP TABLE sync_state;").unwrap();
    assert!(doctor_sync_peer_watermarks(&conn, Utc::now()).is_err());
}
