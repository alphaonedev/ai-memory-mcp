// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use rusqlite::Connection;

fn fresh() -> Connection {
    // Go through the public `storage::open` entry point so the
    // canonical SCHEMA is applied before the migration ladder
    // runs (the ladder ALTERs columns on `memories` etc., which
    // would fail on an empty DB).
    crate::storage::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

fn seed_memory(conn: &Connection, id: &str) {
    conn.execute(
        "INSERT INTO memories \
            (id, tier, namespace, title, content, created_at, updated_at) \
         VALUES (?1, 'long', 'test', ?2, 'content', '2025-01-01T00:00:00Z', '2025-01-01T00:00:00Z')",
        params![id, format!("title-{id}")],
    )
    .expect("seed memory");
}

#[test]
fn record_recall_writes_one_row_per_candidate() {
    let conn = fresh();
    seed_memory(&conn, "m1");
    seed_memory(&conn, "m2");
    let candidates = vec![
        Candidate {
            memory_id: "m1",
            retriever: "hybrid",
            rank: 1,
            score: 0.9,
        },
        Candidate {
            memory_id: "m2",
            retriever: "hybrid",
            rank: 2,
            score: 0.8,
        },
    ];
    let n = record_recall(&conn, "r1", &candidates).expect("record");
    assert_eq!(n, 2);

    let obs = list_observations(
        &conn,
        ObservationScope::All,
        Some("r1"),
        None,
        None,
        None,
        10,
    )
    .expect("list");
    assert_eq!(obs.len(), 2);
    assert!(obs.iter().any(|o| o.memory_id == "m1"));
    assert!(obs.iter().any(|o| o.memory_id == "m2"));
    assert!(obs.iter().all(|o| !o.consumed));
}

#[test]
fn record_recall_is_idempotent_under_replay() {
    let conn = fresh();
    seed_memory(&conn, "m1");
    let candidates = vec![Candidate {
        memory_id: "m1",
        retriever: "fts5",
        rank: 1,
        score: 0.5,
    }];
    record_recall(&conn, "r1", &candidates).expect("first");
    let n = record_recall(&conn, "r1", &candidates).expect("replay");
    // INSERT OR IGNORE on the composite PK collapses the replay
    // to zero inserts. (Caller's perspective: idempotent.)
    assert_eq!(n, 0);
}

/// #2989 — the read struct + `list_observations` surface the v58 identity
/// binding (`agent_id`, `namespace`) + the v77 `folded` fold-state that the
/// ledger stores, so "who recalled what, in which namespace, folded or not"
/// is answerable through the sanctioned read surface (they were hidden, and
/// the "1:1 column mirror" doc claim was false).
#[test]
fn list_observations_surfaces_identity_and_fold_state_2989() {
    let conn = fresh();
    seed_memory(&conn, "m1");
    record_recall_with_identity(
        &conn,
        "r1",
        &[Candidate {
            memory_id: "m1",
            retriever: "hybrid",
            rank: 1,
            score: 0.9,
        }],
        Some("ai:cert-fed-proxy"),
        Some("team/eng"),
    )
    .expect("record");

    let obs = list_observations(
        &conn,
        ObservationScope::All,
        Some("r1"),
        None,
        None,
        None,
        10,
    )
    .expect("list");
    assert_eq!(obs.len(), 1);
    let o = &obs[0];
    assert_eq!(o.agent_id.as_deref(), Some("ai:cert-fed-proxy"));
    assert_eq!(o.namespace.as_deref(), Some("team/eng"));
    assert!(!o.folded, "a fresh recall row lands unfolded (folded=0)");

    // And they travel onto the wire (the MCP tool / HTTP output envelope).
    let j = serde_json::to_value(o).expect("serialize");
    assert_eq!(j["agent_id"].as_str(), Some("ai:cert-fed-proxy"));
    assert_eq!(j["namespace"].as_str(), Some("team/eng"));
    assert_eq!(j["folded"].as_bool(), Some(false));
}

#[test]
fn mark_consumed_flips_only_matching_rows() {
    let conn = fresh();
    seed_memory(&conn, "m1");
    seed_memory(&conn, "m2");
    seed_memory(&conn, "m3");
    seed_memory(&conn, "consumer");
    record_recall(
        &conn,
        "r1",
        &[
            Candidate {
                memory_id: "m1",
                retriever: "hybrid",
                rank: 1,
                score: 0.9,
            },
            Candidate {
                memory_id: "m2",
                retriever: "hybrid",
                rank: 2,
                score: 0.8,
            },
            Candidate {
                memory_id: "m3",
                retriever: "hybrid",
                rank: 3,
                score: 0.7,
            },
        ],
    )
    .expect("record");

    let flipped = mark_consumed(&conn, "r1", &["m1", "m3"], "consumer").expect("mark");
    assert_eq!(flipped, 2);

    let obs = list_observations(
        &conn,
        ObservationScope::All,
        Some("r1"),
        None,
        None,
        None,
        10,
    )
    .expect("list");
    let m1 = obs.iter().find(|o| o.memory_id == "m1").unwrap();
    let m2 = obs.iter().find(|o| o.memory_id == "m2").unwrap();
    let m3 = obs.iter().find(|o| o.memory_id == "m3").unwrap();
    assert!(m1.consumed && m1.consumed_at.is_some());
    assert!(!m2.consumed && m2.consumed_at.is_none());
    assert!(m3.consumed);
    assert_eq!(m1.consumed_by_memory_id.as_deref(), Some("consumer"));
}

#[test]
fn mark_consumed_idempotent_no_replay_flip() {
    let conn = fresh();
    seed_memory(&conn, "m1");
    seed_memory(&conn, "consumer");
    record_recall(
        &conn,
        "r1",
        &[Candidate {
            memory_id: "m1",
            retriever: "hybrid",
            rank: 1,
            score: 0.9,
        }],
    )
    .unwrap();
    assert_eq!(mark_consumed(&conn, "r1", &["m1"], "consumer").unwrap(), 1);
    assert_eq!(
        mark_consumed(&conn, "r1", &["m1"], "consumer").unwrap(),
        0,
        "second call must be a no-op because consumed=1 already"
    );
}

#[test]
fn parse_cite_batch_accepts_both_field_names() {
    let v1 = serde_json::json!({
        "recall_id": "r1",
        "cited_memory_ids": ["m1", "m2"],
    });
    let v2 = serde_json::json!({
        "consumed_from_recall_id": "r1",
        "cited_memory_ids": ["m1", "m2"],
    });
    let (rid, ids) = parse_cite_batch(&v1).expect("v1");
    assert_eq!(rid, "r1");
    assert_eq!(ids, vec!["m1".to_string(), "m2".to_string()]);
    let (rid2, ids2) = parse_cite_batch(&v2).expect("v2");
    assert_eq!(rid2, "r1");
    assert_eq!(ids2, ids);
}

#[test]
fn parse_cite_batch_returns_none_on_missing_fields() {
    assert!(parse_cite_batch(&serde_json::json!({})).is_none());
    assert!(
        parse_cite_batch(&serde_json::json!({"recall_id": "r1"})).is_none(),
        "missing cited_memory_ids"
    );
    assert!(
        parse_cite_batch(&serde_json::json!({"cited_memory_ids": ["m1"]})).is_none(),
        "missing recall_id"
    );
    assert!(
        parse_cite_batch(&serde_json::json!({"recall_id": "   ", "cited_memory_ids": ["m1"]}))
            .is_none(),
        "blank recall_id"
    );
}

#[test]
fn parse_cite_batch_dedupes_and_skips_blank_ids() {
    let v = serde_json::json!({
        "recall_id": "r1",
        "cited_memory_ids": ["m1", "m1", "", "  ", "m2"],
    });
    let (_rid, ids) = parse_cite_batch(&v).unwrap();
    assert_eq!(ids, vec!["m1".to_string(), "m2".to_string()]);
}

#[test]
fn list_observations_filters_compose() {
    let conn = fresh();
    for id in &["m1", "m2", "m3", "consumer"] {
        seed_memory(&conn, id);
    }
    record_recall(
        &conn,
        "r1",
        &[
            Candidate {
                memory_id: "m1",
                retriever: "hybrid",
                rank: 1,
                score: 0.9,
            },
            Candidate {
                memory_id: "m2",
                retriever: "hybrid",
                rank: 2,
                score: 0.8,
            },
        ],
    )
    .unwrap();
    record_recall(
        &conn,
        "r2",
        &[Candidate {
            memory_id: "m3",
            retriever: "fts5",
            rank: 1,
            score: 0.4,
        }],
    )
    .unwrap();
    mark_consumed(&conn, "r1", &["m1"], "consumer").unwrap();

    // Per-recall filter:
    assert_eq!(
        list_observations(
            &conn,
            ObservationScope::All,
            Some("r1"),
            None,
            None,
            None,
            10
        )
        .unwrap()
        .len(),
        2
    );
    // Consumed=true ⇒ only the one flipped row.
    let only_consumed = list_observations(
        &conn,
        ObservationScope::All,
        None,
        Some(true),
        None,
        None,
        10,
    )
    .unwrap();
    assert_eq!(only_consumed.len(), 1);
    assert_eq!(only_consumed[0].memory_id, "m1");
    // Consumed=false ⇒ the remaining two.
    let only_pending = list_observations(
        &conn,
        ObservationScope::All,
        None,
        Some(false),
        None,
        None,
        10,
    )
    .unwrap();
    assert_eq!(only_pending.len(), 2);
}

#[test]
fn guarded_consume_rejects_cross_agent_replay() {
    // #1705 — record with an identity, then prove the guard: a
    // different agent citing the recall_id flips nothing; the owning
    // agent flips the row.
    let conn = fresh();
    seed_memory(&conn, "m1");
    seed_memory(&conn, "consumer");
    record_recall_with_identity(
        &conn,
        "r1",
        &[Candidate {
            memory_id: "m1",
            retriever: "hybrid",
            rank: 1,
            score: 0.9,
        }],
        Some("alice"),
        Some("ns/a"),
    )
    .unwrap();

    // Wrong agent → rejected (0 flipped), row stays unconsumed.
    let replay = mark_consumed_guarded(&conn, "r1", &["m1"], "consumer", Some("bob")).unwrap();
    assert_eq!(replay, 0, "cross-agent replay rejected");
    assert_eq!(
        list_observations(
            &conn,
            ObservationScope::All,
            Some("r1"),
            Some(true),
            None,
            None,
            10
        )
        .unwrap()
        .len(),
        0,
        "no consumed row after a rejected replay"
    );

    // Owning agent → flips.
    let ok = mark_consumed_guarded(&conn, "r1", &["m1"], "consumer", Some("alice")).unwrap();
    assert_eq!(ok, 1, "owning agent flips the row");

    // Unbound (NULL agent_id) rows flip for any caller.
    record_recall_with_identity(
        &conn,
        "r2",
        &[Candidate {
            memory_id: "m1",
            retriever: "hybrid",
            rank: 1,
            score: 0.8,
        }],
        None,
        None,
    )
    .unwrap();
    let unbound = mark_consumed_guarded(&conn, "r2", &["m1"], "consumer", Some("anyone")).unwrap();
    assert_eq!(unbound, 1, "NULL-agent (unbound) row flips for any caller");
}

#[test]
fn try_mark_consumed_from_params_uses_explicit_caller_not_raw_params_10803() {
    let conn = fresh();
    seed_memory(&conn, "m1");
    record_recall_with_identity(
        &conn,
        "r1",
        &[Candidate {
            memory_id: "m1",
            retriever: "hybrid",
            rank: 1,
            score: 0.9,
        }],
        Some("ai:alice"),
        Some("ns/a"),
    )
    .unwrap();

    // Unauthenticated (None) caller spoofing params["agent_id"] = "ai:alice" must NOT flip.
    let spoof = serde_json::json!({
        "recall_id": "r1",
        "cited_memory_ids": ["m1"],
        "agent_id": "ai:alice",
    });
    try_mark_consumed_from_params(&conn, &spoof, "c-none", None);
    assert!(
        list_observations(
            &conn,
            ObservationScope::All,
            Some("r1"),
            Some(true),
            None,
            None,
            10,
        )
        .unwrap()
        .is_empty(),
        "None caller spoofing params.agent_id must not flip alice's row (#10803/#1705)"
    );

    // Different resolved caller spoofing params["agent_id"] = "ai:alice" must NOT flip.
    try_mark_consumed_from_params(&conn, &spoof, "c-bob", Some("ai:bob"));
    assert!(
        list_observations(
            &conn,
            ObservationScope::All,
            Some("r1"),
            Some(true),
            None,
            None,
            10,
        )
        .unwrap()
        .is_empty(),
        "bob spoofing params.agent_id must not flip alice's row (#10803/#1705)"
    );

    // Resolved caller ai:alice with NO params["agent_id"] flips the row.
    seed_memory(&conn, "c-alice");
    seed_memory(&conn, "c-legacy");
    let no_agent = serde_json::json!({
        "recall_id": "r1",
        "cited_memory_ids": ["m1"],
    });
    try_mark_consumed_from_params(&conn, &no_agent, "c-alice", Some("ai:alice"));
    let flipped = list_observations(
        &conn,
        ObservationScope::All,
        Some("r1"),
        Some(true),
        None,
        None,
        10,
    )
    .unwrap();
    assert_eq!(flipped.len(), 1);
    assert_eq!(flipped[0].consumed_by_memory_id.as_deref(), Some("c-alice"));

    // Unbound (NULL agent_id) row still flips via consumed_from_recall_id alias with None caller.
    record_recall_with_identity(
        &conn,
        "r2",
        &[Candidate {
            memory_id: "m1",
            retriever: "keyword",
            rank: 1,
            score: 0.5,
        }],
        None,
        None,
    )
    .unwrap();
    let alias_params = serde_json::json!({
        "consumed_from_recall_id": "r2",
        "cited_memory_ids": ["m1"],
    });
    try_mark_consumed_from_params(&conn, &alias_params, "c-legacy", None);
    let flipped_r2 = list_observations(
        &conn,
        ObservationScope::All,
        Some("r2"),
        Some(true),
        None,
        None,
        10,
    )
    .unwrap();
    assert_eq!(flipped_r2.len(), 1);
    assert_eq!(
        flipped_r2[0].consumed_by_memory_id.as_deref(),
        Some("c-legacy")
    );
}
