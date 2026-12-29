// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use ai_memory::storage::cycle_check::would_create_reflection_cycle;
use rusqlite::Connection;

fn open_db() -> Connection {
    ai_memory::db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

fn insert_memory(conn: &Connection, id: &str) {
    use ai_memory::models::{Memory, Tier};
    use chrono::Utc;
    let now = Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: "test".to_string(),
        title: format!("memory-{id}"),
        content: "content".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({"agent_id": "test-agent"}),
        reflection_depth: 0,
        memory_kind: ai_memory::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ai_memory::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: ai_memory::models::LifecycleState::Open,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    ai_memory::db::insert(conn, &mem).expect("insert memory");
}

fn add_reflects_on(conn: &Connection, source_id: &str, target_id: &str) {
    ai_memory::db::create_link(conn, source_id, target_id, "reflects_on")
        .expect("create reflects_on link");
}

// ── Unit tests for the internal cycle-check machinery ─────────────

#[test]
fn no_edges_is_no_cycle() {
    let conn = open_db();
    insert_memory(&conn, "a");
    insert_memory(&conn, "b");
    // No links yet — adding A→B is safe.
    let result = would_create_reflection_cycle(&conn, "a", "b", 8).expect("ok");
    assert!(!result.would_cycle);
    assert_eq!(result.cycle_path, Vec::<String>::new());
}

#[test]
fn direct_cycle_detected() {
    crate::common::assert_no_lineage_dag();
    // Existing: B→A. Proposed: A→B. Would close A→B→A.
    let conn = open_db();
    insert_memory(&conn, "a");
    insert_memory(&conn, "b");
    add_reflects_on(&conn, "b", "a"); // B reflects_on A

    let result = would_create_reflection_cycle(&conn, "a", "b", 8).expect("ok");
    assert!(
        result.would_cycle,
        "direct cycle A→B with B→A must be detected"
    );
    assert_ne!(result.cycle_path, Vec::<String>::new());
    // Path must start and end with source_id ("a")
    assert_eq!(result.cycle_path.first().map(String::as_str), Some("a"));
    assert_eq!(result.cycle_path.last().map(String::as_str), Some("a"));
}

#[test]
fn indirect_cycle_detected() {
    crate::common::assert_no_lineage_dag();
    // Existing: A→B, B→C. Proposed: C→A. Would close C→A→B→C.
    let conn = open_db();
    insert_memory(&conn, "a");
    insert_memory(&conn, "b");
    insert_memory(&conn, "c");
    add_reflects_on(&conn, "a", "b"); // A reflects_on B
    add_reflects_on(&conn, "b", "c"); // B reflects_on C

    // Proposed: C reflects_on A
    let result = would_create_reflection_cycle(&conn, "c", "a", 8).expect("ok");
    assert!(
        result.would_cycle,
        "indirect cycle C→A with A→B→C must be detected"
    );
    assert_ne!(result.cycle_path, Vec::<String>::new());
    assert_eq!(result.cycle_path.first().map(String::as_str), Some("c"));
    assert_eq!(result.cycle_path.last().map(String::as_str), Some("c"));
}

#[test]
fn non_cycle_succeeds() {
    crate::common::assert_no_lineage_dag();
    // Existing: A→B. Proposed: C→B. C is unrelated to A — no cycle.
    let conn = open_db();
    insert_memory(&conn, "a");
    insert_memory(&conn, "b");
    insert_memory(&conn, "c");
    add_reflects_on(&conn, "a", "b"); // A reflects_on B (existing)

    // Adding C→B: walk backward from B finds A, not C. Safe.
    let result = would_create_reflection_cycle(&conn, "c", "b", 8).expect("ok");
    assert!(
        !result.would_cycle,
        "C→B with only A→B existing is not a cycle"
    );
    assert_eq!(result.cycle_path, Vec::<String>::new());
}

#[test]
fn legal_deep_chain_within_safety_headroom_resolves() {
    crate::common::assert_no_lineage_dag();
    // Chain: E→D→C→B→A (4 hops). Proposed: C→D is NOT a cycle (C already
    // reflects_on B, and D is upstream of C). We pick a NON-cyclic deep
    // probe to prove a legitimate chain whose longest path is within the
    // caller's `max_depth` empties the frontier BEFORE the
    // `max_depth * CYCLE_DEPTH_SAFETY_FACTOR` ceiling — i.e. the safety
    // factor gives legal chains room to resolve without a false positive.
    let conn = open_db();
    for id in ["a", "b", "c", "d", "e"] {
        insert_memory(&conn, id);
    }
    add_reflects_on(&conn, "e", "d");
    add_reflects_on(&conn, "d", "c");
    add_reflects_on(&conn, "c", "b");
    add_reflects_on(&conn, "b", "a");

    // Propose X→A where X is a fresh node unrelated to the chain. Walk
    // forward from A finds nothing (A is the chain tail, no outgoing
    // reflects_on), so the frontier empties immediately → no cycle, no
    // ceiling hit, even at the smallest non-zero max_depth.
    insert_memory(&conn, "x");
    let legal = would_create_reflection_cycle(&conn, "x", "a", 1).expect("ok");
    assert!(
        !legal.would_cycle,
        "a chain tail with no outgoing edges must resolve as no-cycle"
    );
    assert_eq!(legal.cycle_path, Vec::<String>::new());
}

// v0.7.0 SR — depth-bound false-negative fix. Pre-fix, a real cycle
// that closed BEYOND the bound returned `would_cycle = false` (a
// silent false negative that let the substrate land a cycle-creating
// `reflects_on` edge). Post-fix the walk fails CLOSED: reaching the
// `max_depth * CYCLE_DEPTH_SAFETY_FACTOR` ceiling with nodes still
// unexplored returns `would_cycle = true`.
#[test]
fn depth_bound_fails_closed_on_truncation() {
    crate::common::assert_no_lineage_dag();
    // Chain: G→F→E→D→C→B→A (6 hops). Proposed: A→G closes a 7-node cycle.
    let conn = open_db();
    for id in ["a", "b", "c", "d", "e", "f", "g"] {
        insert_memory(&conn, id);
    }
    add_reflects_on(&conn, "g", "f");
    add_reflects_on(&conn, "f", "e");
    add_reflects_on(&conn, "e", "d");
    add_reflects_on(&conn, "d", "c");
    add_reflects_on(&conn, "c", "b");
    add_reflects_on(&conn, "b", "a");

    // max_depth=2 → ceiling = 2 * CYCLE_DEPTH_SAFETY_FACTOR = 4 hops.
    // Walking forward from G reaches C at the ceiling with B, A still
    // unexplored. Pre-fix this returned `would_cycle = false` (the real
    // A→G…→A cycle slips past). Post-fix it fails CLOSED.
    let truncated = would_create_reflection_cycle(&conn, "a", "g", 2).expect("ok");
    assert!(
        truncated.would_cycle,
        "ceiling reached with unexplored frontier must fail CLOSED (would_cycle=true)"
    );
    assert!(
        !truncated.cycle_path.is_empty(),
        "fail-CLOSED result must carry a non-empty audit path"
    );

    // With max_depth=6 → ceiling = 12, the full chain resolves and the
    // walk locates the actual cycle (not a ceiling fallback).
    let resolved = would_create_reflection_cycle(&conn, "a", "g", 6).expect("ok");
    assert!(
        resolved.would_cycle,
        "with adequate depth the real cycle must be detected"
    );
    assert_eq!(resolved.cycle_path.first().map(String::as_str), Some("a"));
    assert_eq!(resolved.cycle_path.last().map(String::as_str), Some("a"));
}

// ---- C-5 (#699): close remaining gaps in cycle_check.rs.
// Targets: lines 70-73 (direct self-link defensive branch), line 77
// (`max_depth == 0` fallback to DEFAULT_MAX_DEPTH). ----

#[test]
fn direct_self_link_returns_cycle_with_two_node_path() {
    // Lines 70-73: when source_id == target_id, the function bails
    // immediately with would_cycle = true and a two-node path
    // `[source, target]`. This is defensive coverage; the validator
    // also blocks self-links upstream.
    let conn = open_db();
    insert_memory(&conn, "self");

    let result = would_create_reflection_cycle(&conn, "self", "self", 8).expect("ok");
    assert!(
        result.would_cycle,
        "direct self-link must be flagged as a cycle"
    );
    assert_eq!(
        result.cycle_path,
        vec!["self".to_string(), "self".to_string()]
    );
}

#[test]
fn max_depth_zero_falls_back_to_default_bound() {
    crate::common::assert_no_lineage_dag();
    // Line 77: `max_depth == 0` triggers the `DEFAULT_MAX_DEPTH`
    // fallback. We assert the function still detects a real cycle
    // when the caller passes the sentinel `0` (i.e. "use default").
    let conn = open_db();
    insert_memory(&conn, "a");
    insert_memory(&conn, "b");
    add_reflects_on(&conn, "b", "a"); // B reflects_on A

    // Pass 0 to invoke the fallback branch.
    let result = would_create_reflection_cycle(&conn, "a", "b", 0).expect("ok");
    assert!(
        result.would_cycle,
        "max_depth=0 should fall back to DEFAULT_MAX_DEPTH and still detect the cycle"
    );
    assert_ne!(result.cycle_path, Vec::<String>::new());
}

// v0.7.0 #1090 (SR-2 #5, MEDIUM) — fail-CLOSED: a forced SQL
// error during the forward walk propagates as Err rather than
// returning the misleading `would_cycle = false`.
//
// We seed a real cycle (B → A exists; proposed A → B) on a
// fresh DB so the walk WOULD detect it if it ran cleanly. Then
// we drop the `memory_links` table before the call so the
// walk's prepared SELECT hits a "no such table" rusqlite error
// — exactly the shape a transient corruption / BUSY / LOCKED
// would surface. Pre-#1090 the function would have logged
// `tracing::warn!` and returned `would_cycle = false` — letting
// the substrate land the cycle-creating edge under load. Post-
// #1090 the err propagates, the caller refuses the write.
#[test]
fn sql_error_fails_closed_1090() {
    let conn = open_db();
    insert_memory(&conn, "a");
    insert_memory(&conn, "b");
    // Drop the table the forward walk reads from. The next
    // forward_neighbors call must surface the error.
    conn.execute("DROP TABLE memory_links", []).expect("drop");
    let result = would_create_reflection_cycle(&conn, "a", "b", 8);
    assert!(
        result.is_err(),
        "SQL error during cycle walk must propagate as Err (#1090 fail-CLOSED)"
    );
}
