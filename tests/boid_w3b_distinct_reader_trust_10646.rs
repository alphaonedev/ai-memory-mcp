// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 Wave 3B (`G-06` / `#3930`) — Per-DISTINCT-reader trust weighting,
//! bound reader identity, and single-agent TTL floor-extension cap (SQLite).

use ai_memory::db;
use ai_memory::models::{
    MID_TTL_EXTEND_SECS, MID_TTL_MAX_LIFETIME_SECS, Memory, SHORT_TTL_EXTEND_SECS,
    SHORT_TTL_MAX_LIFETIME_SECS, Tier,
};
use ai_memory::observations::{Candidate, is_attributed_reader, record_recall_with_identity};
use chrono::{DateTime, Duration, Utc};
use rusqlite::params;

fn fresh_db() -> rusqlite::Connection {
    db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

fn seed_memory(
    conn: &rusqlite::Connection,
    id: &str,
    tier: Tier,
    created_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
) {
    let created_str = ai_memory::validate::render_canonical_utc(created_at);
    let expires_str = expires_at.map(ai_memory::validate::render_canonical_utc);
    let mem = Memory {
        id: id.to_string(),
        tier,
        namespace: "g06-ns".to_string(),
        title: format!("title-{id}"),
        content: "g06 distinct reader trust body".to_string(),
        priority: 5,
        access_count: 0,
        created_at: created_str.clone(),
        updated_at: created_str.clone(),
        expires_at: expires_str.clone(),
        ..Memory::default()
    };
    db::insert(conn, &mem).expect("insert");
    conn.execute(
        "UPDATE memories SET created_at = ?1, updated_at = ?1, expires_at = ?2 WHERE id = ?3",
        params![created_str, expires_str, id],
    )
    .expect("pin timestamps");
}

fn record_obs(
    conn: &rusqlite::Connection,
    recall_id: &str,
    memory_id: &str,
    agent_id: Option<&str>,
    observed_at: DateTime<Utc>,
) {
    record_recall_with_identity(
        conn,
        recall_id,
        &[Candidate {
            memory_id,
            retriever: "fts5",
            rank: 1,
            score: 1.0,
        }],
        agent_id,
        Some("g06-ns"),
    )
    .expect("record recall");
    let ts = ai_memory::validate::render_canonical_utc(observed_at);
    conn.execute(
        "UPDATE recall_observations SET observed_at = ?1 WHERE recall_id = ?2 AND memory_id = ?3",
        params![ts, recall_id, memory_id],
    )
    .expect("pin observed_at");
}

fn read_access_and_expiry(conn: &rusqlite::Connection, id: &str) -> (i64, Option<DateTime<Utc>>) {
    let (ac, exp): (i64, Option<String>) = conn
        .query_row(
            "SELECT access_count, expires_at FROM memories WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("read row");
    let exp_dt = exp.map(|s| {
        DateTime::parse_from_rfc3339(&s)
            .expect("valid rfc3339")
            .with_timezone(&Utc)
    });
    (ac, exp_dt)
}

#[test]
fn g06_is_attributed_reader_rejects_anonymous_and_empty() {
    assert!(!is_attributed_reader(None));
    assert!(!is_attributed_reader(Some("")));
    assert!(!is_attributed_reader(Some("   ")));
    assert!(!is_attributed_reader(Some("anonymous")));
    assert!(!is_attributed_reader(Some("ANONYMOUS")));
    assert!(!is_attributed_reader(Some("anonymous:req-deadbeef")));
    assert!(!is_attributed_reader(Some("Anonymous:invalid")));
    assert!(is_attributed_reader(Some("ai:alice")));
    assert!(is_attributed_reader(Some("agent-1")));
}

#[test]
fn g06_single_agent_50_recalls_yields_boost_1_and_5_agents_yield_5() {
    let conn = fresh_db();
    let now = Utc::now();
    seed_memory(&conn, "m-single", Tier::Long, now, None);
    seed_memory(&conn, "m-multi", Tier::Long, now, None);
    seed_memory(&conn, "m-anon", Tier::Long, now, None);

    // 1. Single agent recalling 50 times (25 in batch 1, 25 in batch 2) -> boost = 1!
    for i in 0..25 {
        record_obs(&conn, &format!("s1-{i}"), "m-single", Some("ai:sybil"), now);
    }
    assert_eq!(
        db::fold_recall_accesses(&conn, SHORT_TTL_EXTEND_SECS, MID_TTL_EXTEND_SECS).unwrap(),
        1
    );
    assert_eq!(read_access_and_expiry(&conn, "m-single").0, 1);

    for i in 25..50 {
        record_obs(&conn, &format!("s2-{i}"), "m-single", Some("ai:sybil"), now);
    }
    assert_eq!(
        db::fold_recall_accesses(&conn, SHORT_TTL_EXTEND_SECS, MID_TTL_EXTEND_SECS).unwrap(),
        1
    );
    assert_eq!(
        read_access_and_expiry(&conn, "m-single").0,
        1,
        "1 agent recalling 50 times across multiple folds must yield access_count = 1"
    );

    // 2. 5 distinct authenticated agents -> boost = 5 (even with repeats).
    for agent in ["ai:a1", "ai:a2", "ai:a3"] {
        for r in 0..4 {
            record_obs(
                &conn,
                &format!("m1-{agent}-{r}"),
                "m-multi",
                Some(agent),
                now,
            );
        }
    }
    db::fold_recall_accesses(&conn, SHORT_TTL_EXTEND_SECS, MID_TTL_EXTEND_SECS).unwrap();
    assert_eq!(read_access_and_expiry(&conn, "m-multi").0, 3);

    // Next batch: 2 new agents + 1 repeat -> +2 = 5.
    for agent in ["ai:a3", "ai:a4", "ai:a5"] {
        record_obs(&conn, &format!("m2-{agent}"), "m-multi", Some(agent), now);
    }
    db::fold_recall_accesses(&conn, SHORT_TTL_EXTEND_SECS, MID_TTL_EXTEND_SECS).unwrap();
    assert_eq!(
        read_access_and_expiry(&conn, "m-multi").0,
        5,
        "5 distinct agents must yield access_count = 5"
    );

    // 3. Anonymous / header-less / ephemeral `anonymous:req-*` reads -> boost = 0!
    for (idx, anon) in [
        None,
        Some(""),
        Some("anonymous"),
        Some("anonymous:req-00000001"),
        Some("anonymous:req-00000002"),
        Some("anonymous:req-00000003"),
    ]
    .into_iter()
    .enumerate()
    {
        record_obs(&conn, &format!("anon-{idx}"), "m-anon", anon, now);
    }
    db::fold_recall_accesses(&conn, SHORT_TTL_EXTEND_SECS, MID_TTL_EXTEND_SECS).unwrap();
    assert_eq!(
        read_access_and_expiry(&conn, "m-anon").0,
        0,
        "anonymous/unattributed reads must never inflate access_count"
    );
}

#[test]
fn g06_single_agent_cannot_extend_short_or_mid_ttl_infinitely() {
    let conn = fresh_db();
    let now = DateTime::from_timestamp(Utc::now().timestamp(), 0).expect("ts");
    let created = now - Duration::hours(40);
    let init_short_exp = created + Duration::minutes(30);
    let init_mid_exp = created + Duration::hours(12);

    seed_memory(&conn, "m-short", Tier::Short, created, Some(init_short_exp));
    seed_memory(&conn, "m-mid", Tier::Mid, created, Some(init_mid_exp));
    seed_memory(
        &conn,
        "m-anon-ttl",
        Tier::Short,
        created,
        Some(init_short_exp),
    );

    // Anonymous read NEVER extends TTL.
    record_obs(
        &conn,
        "anon-ttl-1",
        "m-anon-ttl",
        Some("anonymous:req-12345678"),
        created + Duration::hours(5),
    );
    db::fold_recall_accesses(&conn, SHORT_TTL_EXTEND_SECS, MID_TTL_EXTEND_SECS).unwrap();
    assert_eq!(
        read_access_and_expiry(&conn, "m-anon-ttl").1.unwrap(),
        init_short_exp,
        "anonymous reads must never extend expires_at"
    );

    // Single agent recalling at created + 5h: short capped at created + 1h, mid capped at created + 1d.
    record_obs(
        &conn,
        "s-short-1",
        "m-short",
        Some("ai:solo"),
        created + Duration::hours(5),
    );
    record_obs(
        &conn,
        "s-mid-1",
        "m-mid",
        Some("ai:solo"),
        created + Duration::days(5),
    );
    db::fold_recall_accesses(&conn, SHORT_TTL_EXTEND_SECS, MID_TTL_EXTEND_SECS).unwrap();

    let (_, short_after_solo) = read_access_and_expiry(&conn, "m-short");
    let (_, mid_after_solo) = read_access_and_expiry(&conn, "m-mid");
    assert_eq!(
        short_after_solo.unwrap(),
        created + Duration::seconds(SHORT_TTL_EXTEND_SECS),
        "single agent cannot extend short TTL past created_at + short_extend"
    );
    assert_eq!(
        mid_after_solo.unwrap(),
        created + Duration::seconds(MID_TTL_EXTEND_SECS),
        "single agent cannot extend mid TTL past created_at + mid_extend"
    );

    // Second distinct agent recalling at created + 5h (short) / + 5d (mid):
    // unlocks multi-reader extension up to the hard ceiling (24h short, 14d mid).
    record_obs(
        &conn,
        "s-short-2",
        "m-short",
        Some("ai:peer2"),
        created + Duration::hours(5),
    );
    record_obs(
        &conn,
        "s-mid-2",
        "m-mid",
        Some("ai:peer2"),
        created + Duration::days(5),
    );
    db::fold_recall_accesses(&conn, SHORT_TTL_EXTEND_SECS, MID_TTL_EXTEND_SECS).unwrap();
    assert_eq!(
        read_access_and_expiry(&conn, "m-short").1.unwrap(),
        created + Duration::hours(6),
        "2 distinct readers extend short to t_max + 1h within 24h ceiling"
    );
    assert_eq!(
        read_access_and_expiry(&conn, "m-mid").1.unwrap(),
        created + Duration::days(6),
        "2 distinct readers extend mid to t_max + 1d within 14d ceiling"
    );

    // Even 3 distinct readers recalling far past the ceiling are capped at 24h / 14d.
    record_obs(
        &conn,
        "s-short-3",
        "m-short",
        Some("ai:peer3"),
        created + Duration::hours(30),
    );
    record_obs(
        &conn,
        "s-mid-3",
        "m-mid",
        Some("ai:peer3"),
        created + Duration::days(20),
    );
    db::fold_recall_accesses(&conn, SHORT_TTL_EXTEND_SECS, MID_TTL_EXTEND_SECS).unwrap();
    assert_eq!(
        read_access_and_expiry(&conn, "m-short").1.unwrap(),
        created + Duration::seconds(SHORT_TTL_MAX_LIFETIME_SECS),
        "short TTL hard-capped at SHORT_TTL_MAX_LIFETIME_SECS (24h)"
    );
    assert_eq!(
        read_access_and_expiry(&conn, "m-mid").1.unwrap(),
        created + Duration::seconds(MID_TTL_MAX_LIFETIME_SECS),
        "mid TTL hard-capped at MID_TTL_MAX_LIFETIME_SECS (14d)"
    );
}
