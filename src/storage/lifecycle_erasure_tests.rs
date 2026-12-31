// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for fail-closed lifecycle visibility (#1948), TRACT covenant
//! helpers (#2059/#2060), and erasure-primitive data-integrity pins (#3272/#3286).
//!
//! Extracted from `storage::mod::tests` to keep `src/storage/mod.rs` below
//! the `qual_10` module-size ceiling.

use super::tests::{make_memory, test_db};
use super::*;
use crate::models::Tier;

// -----------------------------------------------------------------------
// v1.0.0 R19/A3 (#1948) — fail-closed lifecycle-visibility allow-list.
//
// One regression test PER read/egress lane proving a Tombstoned row (THE
// LIVE BUG — no SQL predicate excluded it before this change) AND a
// Quarantined row are BOTH invisible, while an Open row still surfaces.
// -----------------------------------------------------------------------

fn raw_set_lifecycle(conn: &Connection, id: &str, state: &str) {
    // Raw UPDATE — deliberately bypasses the `set_lifecycle_state`
    // transition gate to plant a terminal system-only state, exactly as
    // the tombstone / quarantine system paths do.
    conn.execute(
        "UPDATE memories SET lifecycle_state = ?1 WHERE id = ?2",
        rusqlite::params![state, id],
    )
    .unwrap();
}

/// Insert three rows sharing the searchable token "widget": one Open
/// (visible), one raw-Tombstoned, one raw-Quarantined. Returns
/// `(open_id, tomb_id, quar_id)`.
fn seed_lifecycle_corpus(conn: &Connection, ns: &str) -> (String, String, String) {
    let vis = insert(conn, &make_memory("widget open", ns, Tier::Long, 5)).unwrap();
    let tomb = insert(conn, &make_memory("widget tomb", ns, Tier::Long, 5)).unwrap();
    let quar = insert(conn, &make_memory("widget quar", ns, Tier::Long, 5)).unwrap();
    raw_set_lifecycle(conn, &tomb, "tombstoned");
    raw_set_lifecycle(conn, &quar, "quarantined");
    (vis, tomb, quar)
}

#[test]
fn lifecycle_allowlist_lane_recall() {
    let conn = test_db();
    let (vis, tomb, quar) = seed_lifecycle_corpus(&conn, "ns/life");
    let (rows, _) = recall(
        &conn, "widget", None, 50, None, None, None, 0, 0, None, None, false, None, None,
        None, // #1834 valid_at
    )
    .unwrap();
    let ids: Vec<&str> = rows.iter().map(|(m, _)| m.id.as_str()).collect();
    assert!(
        ids.contains(&vis.as_str()),
        "open row must surface in recall"
    );
    assert!(
        !ids.contains(&tomb.as_str()),
        "LIVE BUG: tombstoned row leaked into recall"
    );
    assert!(
        !ids.contains(&quar.as_str()),
        "quarantined row leaked into recall"
    );
}

#[test]
fn lifecycle_allowlist_lane_search() {
    let conn = test_db();
    let (vis, tomb, quar) = seed_lifecycle_corpus(&conn, "ns/life");
    let rows = search(
        &conn, "widget", None, None, 50, None, None, None, None, None, None, false, None,
    )
    .unwrap();
    let ids: Vec<&str> = rows.iter().map(|m| m.id.as_str()).collect();
    assert!(ids.contains(&vis.as_str()));
    assert!(
        !ids.contains(&tomb.as_str()),
        "LIVE BUG: tombstoned in search"
    );
    assert!(!ids.contains(&quar.as_str()), "quarantined in search");
}

#[test]
fn lifecycle_allowlist_lane_list() {
    let conn = test_db();
    let (vis, tomb, quar) = seed_lifecycle_corpus(&conn, "ns/life");
    let rows = list(
        &conn,
        Some("ns/life"),
        None,
        50,
        0,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    let ids: Vec<&str> = rows.iter().map(|m| m.id.as_str()).collect();
    assert!(ids.contains(&vis.as_str()));
    assert!(
        !ids.contains(&tomb.as_str()),
        "LIVE BUG: tombstoned in list"
    );
    assert!(!ids.contains(&quar.as_str()), "quarantined in list");
}

#[test]
fn lifecycle_allowlist_lane_export_all() {
    let conn = test_db();
    let (vis, tomb, quar) = seed_lifecycle_corpus(&conn, "ns/life");
    let rows = export_all(&conn).unwrap();
    let ids: Vec<&str> = rows.iter().map(|m| m.id.as_str()).collect();
    assert!(ids.contains(&vis.as_str()));
    assert!(
        !ids.contains(&tomb.as_str()),
        "LIVE BUG: tombstoned in export"
    );
    assert!(!ids.contains(&quar.as_str()), "quarantined in export");
}

#[test]
fn lifecycle_allowlist_lane_memories_updated_since() {
    let conn = test_db();
    let (vis, tomb, quar) = seed_lifecycle_corpus(&conn, "ns/life");
    // Both the None (no `since`) and Some(`since`) sargable branches.
    for since in [None, Some("2000-01-01T00:00:00Z")] {
        let rows = memories_updated_since(&conn, since, 50).unwrap();
        let ids: Vec<&str> = rows.iter().map(|m| m.id.as_str()).collect();
        assert!(ids.contains(&vis.as_str()), "open row must relay onward");
        assert!(
            !ids.contains(&tomb.as_str()),
            "LIVE BUG: tombstoned relayed on /sync/since (since={since:?})"
        );
        assert!(
            !ids.contains(&quar.as_str()),
            "quarantined relayed on /sync/since (since={since:?})"
        );
    }
}

#[test]
fn lifecycle_allowlist_lane_list_by_source_uri() {
    let conn = test_db();
    let uri = "doc:widget";
    let mk = |title: &str, state: &str| -> String {
        let mut m = make_memory(title, "ns/life", Tier::Long, 5);
        m.source_uri = Some(uri.to_string());
        let id = insert(&conn, &m).unwrap();
        if state != "open" {
            raw_set_lifecycle(&conn, &id, state);
        }
        id
    };
    let vis = mk("uri open", "open");
    let tomb = mk("uri tomb", "tombstoned");
    let quar = mk("uri quar", "quarantined");
    let rows = list_by_source_uri(&conn, uri, None, Some(50), None, None).unwrap();
    let ids: Vec<&str> = rows.iter().map(|m| m.id.as_str()).collect();
    assert!(ids.contains(&vis.as_str()));
    assert!(
        !ids.contains(&tomb.as_str()),
        "tombstoned in list_by_source_uri"
    );
    assert!(
        !ids.contains(&quar.as_str()),
        "quarantined in list_by_source_uri"
    );
}

#[test]
fn lifecycle_allowlist_lane_kg_query() {
    let conn = test_db();
    let src = insert(&conn, &make_memory("kg source", "ns/kg", Tier::Long, 5)).unwrap();
    let vis = insert(&conn, &make_memory("kg visible", "ns/kg", Tier::Long, 5)).unwrap();
    let tomb = insert(&conn, &make_memory("kg tomb", "ns/kg", Tier::Long, 5)).unwrap();
    let quar = insert(&conn, &make_memory("kg quar", "ns/kg", Tier::Long, 5)).unwrap();
    for t in [&vis, &tomb, &quar] {
        create_link(&conn, &src, t, "related_to").unwrap();
    }
    raw_set_lifecycle(&conn, &tomb, "tombstoned");
    raw_set_lifecycle(&conn, &quar, "quarantined");
    let nodes = kg_query(&conn, &src, 3, None, None, Some(50), false).unwrap();
    let targets: Vec<&str> = nodes.iter().map(|n| n.target_id.as_str()).collect();
    assert!(
        targets.contains(&vis.as_str()),
        "open target must appear in kg walk"
    );
    assert!(
        !targets.contains(&tomb.as_str()),
        "LIVE BUG: tombstoned target in kg walk"
    );
    assert!(
        !targets.contains(&quar.as_str()),
        "quarantined target in kg walk"
    );
}

#[test]
fn lifecycle_lineage_deliberately_keeps_tombstoned_ancestor() {
    // The intentional EXCEPTION: the lineage-DAG walk conserves provenance,
    // so a Tombstoned ancestor MUST still be reachable (contrast kg_query).
    let _lineage = crate::test_support::no_lineage_dag_guard();
    let conn = test_db();
    let parent = insert(
        &conn,
        &make_memory("lineage parent", "ns/lin", Tier::Long, 5),
    )
    .unwrap();
    let child = insert(
        &conn,
        &make_memory("lineage child", "ns/lin", Tier::Long, 5),
    )
    .unwrap();
    create_link(&conn, &child, &parent, "derived_from").unwrap();
    raw_set_lifecycle(&conn, &parent, "tombstoned");
    let ancestors = lineage_ancestors(&conn, &child, 3).unwrap();
    let ids: Vec<&str> = ancestors.iter().map(|n| n.id.as_str()).collect();
    assert!(
        ids.contains(&parent.as_str()),
        "lineage must conserve a tombstoned ancestor (the whole point of lineage)"
    );
}

#[test]
fn dequarantine_clears_only_quarantined_rows() {
    let conn = test_db();
    let (open_id, tomb, quar) = seed_lifecycle_corpus(&conn, "ns/deq");
    // Stamp an owner so the #4208/#6224 evidence-bound dequarantine verifier
    // can match `agent_id` on both persisted and verified inbound units.
    conn.execute(
        "UPDATE memories SET metadata = json_set(metadata, '$.agent_id', ?1) WHERE id = ?2",
        rusqlite::params!["agent-deq", quar],
    )
    .unwrap();
    let mut verified = get_any(&conn, &quar).unwrap().expect("quarantined row");
    verified.metadata["attest_level"] =
        serde_json::json!(crate::identity::verify::AttestLevel::AgentAttested.as_str());
    // Unattested quarantined row stays held (#9147 merge barrier + #6224).
    assert!(
        !dequarantine_if_verified_unit(&conn, &quar, &verified).unwrap(),
        "unattested quarantined row must stay held"
    );
    // Mark the quarantined row agent_attested so dequarantine_if_verified_unit admits it.
    conn.execute(
        "UPDATE memories SET metadata = json_set(metadata, '$.attest_level', ?1) WHERE id = ?2",
        rusqlite::params![
            crate::identity::verify::AttestLevel::AgentAttested.as_str(),
            quar
        ],
    )
    .unwrap();
    // Quarantined → Open, idempotent, and returns true once.
    assert!(
        dequarantine_if_verified_unit(&conn, &quar, &verified).unwrap(),
        "should clear a quarantined row"
    );
    assert!(
        !dequarantine_if_verified_unit(&conn, &quar, &verified).unwrap(),
        "second call is a no-op"
    );
    let now_open: String = conn
        .query_row(
            "SELECT lifecycle_state FROM memories WHERE id = ?1",
            rusqlite::params![quar],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(now_open, "open");
    // No-op on Open + Tombstoned rows (only clears quarantine).
    let open_row = get_any(&conn, &open_id).unwrap().expect("open row");
    let tomb_row = get_any(&conn, &tomb).unwrap().expect("tomb row");
    assert!(!dequarantine_if_verified_unit(&conn, &open_id, &open_row).unwrap());
    assert!(!dequarantine_if_verified_unit(&conn, &tomb, &tomb_row).unwrap());
    let tomb_state: String = conn
        .query_row(
            "SELECT lifecycle_state FROM memories WHERE id = ?1",
            rusqlite::params![tomb],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        tomb_state, "tombstoned",
        "dequarantine must not touch tombstoned"
    );
}

#[test]
fn set_lifecycle_state_cannot_reach_quarantined() {
    // System-only: the caller transition path can never set Quarantined
    // (absent from `can_transition_to`).
    let conn = test_db();
    let id = insert(
        &conn,
        &make_memory("no self quarantine", "ns/q", Tier::Long, 5),
    )
    .unwrap();
    let err = set_lifecycle_state(&conn, &id, crate::models::LifecycleState::Quarantined);
    assert!(err.is_err(), "caller must not be able to set Quarantined");
}

// ── #2059 / #2060 — TRACT covenant clauses 1+2 (issues #2059, #2060) ──
//
// Only ENV-FREE assertions live here. `AI_MEMORY_REQUIRE_WHY_TRACE` /
// `AI_MEMORY_REQUIRE_IMMUTABLE_AUTHORSHIP` are read via bare
// `std::env::var` with no test-only override seam, and this module's
// `mod tests` shares ONE multi-threaded process with every other unit
// test in the crate (`cargo test --lib`) — a local mutex only
// serializes tests that explicitly acquire it, it does NOT stop an
// unrelated concurrently-running test (e.g. any of the hundreds of
// other `insert`/`update_with_expected_version` callers in this very
// file) from observing a mutated global env var mid-flight. The
// env-mutating enforce/advisory + end-to-end `insert`/`update_*`
// coverage for both gates lives in the isolated integration-test
// process `tests/issue_2059_2060_covenant_write_gates.rs` instead,
// where no other test shares the binary.
#[test]
fn why_trace_present_detects_presence_and_absence() {
    assert!(!why_trace_present(&serde_json::json!({})));
    assert!(!why_trace_present(&serde_json::json!({"why_trace": ""})));
    assert!(!why_trace_present(&serde_json::json!({"why_trace": "   "})));
    assert!(why_trace_present(
        &serde_json::json!({"why_trace": "operator requested a memo of the incident"})
    ));
}

// ---- #3272 / #3286 erasure-primitive data-integrity pins --------------

/// #3272 C-1 — a federated `deletions[]` (via `apply_remote_deletion` →
/// `db::delete` → `delete_inner`) naming an id whose live row is ALREADY
/// GONE locally but whose `namespace_meta.standard_id` still dangles at it
/// (#1642) MUST still sever the pointer to the #2503 severed floor. Pre-fix
/// the probe-first short-circuit returned before the sever, leaving the
/// dangling pointer → allow-on-silence governance.
#[test]
fn apply_remote_deletion_of_gone_id_still_severs_namespace_meta_3272() {
    use rusqlite::OptionalExtension;
    // Returns `Some(inner)` when the namespace_meta row exists (`inner` is
    // the nullable standard_id), `None` when the row is absent.
    fn standard_id_of(conn: &Connection, ns: &str) -> Option<Option<String>> {
        conn.query_row(
            "SELECT standard_id FROM namespace_meta WHERE namespace = ?1",
            params![ns],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()
        .unwrap()
    }
    let conn = test_db();
    let ns = "c1/dangle";
    let standard = make_memory("std", ns, Tier::Long, 8);
    let sid = insert(&conn, &standard).unwrap();
    set_namespace_standard(&conn, ns, &sid, None).unwrap();
    // Simulate the #1642 dangling state: raw-delete the memories row WITHOUT
    // going through the sever funnel, so the pointer is left dangling.
    conn.execute("DELETE FROM memories WHERE id = ?1", params![sid])
        .unwrap();
    assert_eq!(
        standard_id_of(&conn, ns),
        Some(Some(sid.clone())),
        "precondition: pointer dangles at the already-gone id"
    );
    // The federated-deletion funnel for an already-gone id.
    let changed = delete(&conn, &sid).unwrap();
    assert!(!changed, "no live row remained to delete");
    assert_eq!(
        standard_id_of(&conn, ns),
        Some(None),
        "#3272 C-1: the row survives (parent link intact) but the pointer is \
         severed to NULL, even though the memory row was already gone"
    );
}

/// #3272 C-2 — a curator/operator rollback re-inserts a consolidated
/// original via the sanctioned `insert_restore_same_id` funnel; that MUST
/// clear the FORGET tombstone so the restored row is federation-syncable
/// (`insert_if_newer` accepts a later legitimate update) and re-importable.
/// Pre-fix the tombstone survived → the restored original was silently
/// federation-deaf + un-importable.
#[test]
fn restore_same_id_clears_forget_tombstone_so_restored_is_syncable_3272() {
    let conn = test_db();
    let ns = "c2/restore";
    let m = make_memory("orig", ns, Tier::Long, 5);
    let id = insert(&conn, &m).unwrap();
    // Consolidate/forget hard-deletes the source → tombstone written.
    delete(&conn, &id).unwrap();
    assert!(
        memory_is_tombstoned(&conn, &id).unwrap(),
        "delete tombstones the source id (#3192)"
    );
    // While tombstoned, a federation re-push is DROPPED (resurrection guard).
    let mut premature = m.clone();
    premature.updated_at = "2099-12-31T23:59:59Z".to_string();
    insert_if_newer(&conn, &premature).unwrap();
    assert!(
        get(&conn, &id).unwrap().is_none(),
        "tombstone-wins: re-push refused while genuinely forgotten"
    );
    // Operator rollback restores the original via the sanctioned funnel.
    insert_restore_same_id(&conn, &m).unwrap();
    assert!(
        get(&conn, &id).unwrap().is_some(),
        "restore brings the row back live"
    );
    assert!(
        !memory_is_tombstoned(&conn, &id).unwrap(),
        "#3272 C-2: restore must clear the forget tombstone"
    );
    // A later legitimate federation update of the restored row is ACCEPTED.
    let mut newer = m.clone();
    newer.content = "updated after restore".to_string();
    newer.updated_at = "2099-12-31T23:59:59Z".to_string();
    insert_if_newer(&conn, &newer).unwrap();
    let got = get(&conn, &id)
        .unwrap()
        .expect("restored row is federation-syncable");
    assert_eq!(
        got.content, "updated after restore",
        "#3272 C-2: insert_if_newer now accepts an update to the restored id"
    );
}

/// #3272 C-2 (non-regression) — clearing the tombstone on RESTORE must not
/// re-open LWW resurrection: a GENUINELY deleted id (no restore) still
/// tombstones and a later fresher-timestamp peer re-push stays REFUSED.
#[test]
fn genuine_delete_still_refuses_lww_resurrection_3272() {
    let conn = test_db();
    let ns = "c2/guard";
    let m = make_memory("gone", ns, Tier::Long, 5);
    let id = insert(&conn, &m).unwrap();
    delete(&conn, &id).unwrap();
    assert!(memory_is_tombstoned(&conn, &id).unwrap());
    // No restore. A peer LWW re-push with a far-future timestamp must lose.
    let mut repush = m.clone();
    repush.updated_at = "2099-12-31T23:59:59Z".to_string();
    insert_if_newer(&conn, &repush).unwrap();
    assert!(
        get(&conn, &id).unwrap().is_none(),
        "#3272 C-2 must NOT re-open resurrection: a genuinely deleted id stays refused"
    );
    assert!(
        memory_is_tombstoned(&conn, &id).unwrap(),
        "the tombstone persists for a genuinely deleted id"
    );
}

/// #3286 — TTL/byte-cap eviction (via the shared `tombstone_and_erase`
/// primitive reached by `evict_tombstone_and_erase`) MUST purge the two
/// non-cascaded crypto-erase remanence tables. Pre-fix the purge lived in
/// `delete_inner` only, so an evicted encrypted row kept its
/// `federation_push_dlq` cleartext + `transcript_line_dedup` content-hash
/// oracle after the "crypto-erase".
#[test]
fn eviction_purges_dlq_and_dedup_remanence_3286() {
    let conn = test_db();
    let ns = "c3/evict";
    let m = make_memory("victim", ns, Tier::Long, 5);
    let id = insert(&conn, &m).unwrap();
    conn.execute(
        "INSERT INTO federation_push_dlq \
             (memory_id, peer_id, payload_json, last_error, failed_at) \
         VALUES (?1, 'peer-x', '{\"secret\":\"undelivered cleartext\"}', 'boom', \
                 '2026-01-01T00:00:00Z')",
        params![id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO transcript_line_dedup \
             (sha256, memory_id, host_kind, recovered_at) \
         VALUES (?1, ?2, 'claude-code', 1)",
        params![vec![9u8; 32], id],
    )
    .unwrap();
    // The TTL/byte-cap eviction funnel (gc / size_gc land here).
    let now = Utc::now().to_rfc3339();
    evict_tombstone_and_erase(&conn, &id, ns, None, &now).unwrap();
    let dlq: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM federation_push_dlq WHERE memory_id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap();
    let dedup: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM transcript_line_dedup WHERE memory_id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        dlq, 0,
        "#3286: eviction must purge federation_push_dlq cleartext"
    );
    assert_eq!(
        dedup, 0,
        "#3286: eviction must purge the transcript_line_dedup content-hash oracle"
    );
    // The resurrection guard (tombstone) is still written by the same primitive.
    assert!(
        memory_is_tombstoned(&conn, &id).unwrap(),
        "eviction still tombstones for the federation resurrection guard"
    );
}
