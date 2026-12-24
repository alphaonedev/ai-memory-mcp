// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests split out of `storage/links.rs` to keep the production file
//! under the 1,000-line QUAL-10 ceiling (`#10816` R2).

use super::*;

fn fresh_conn(tag: &str) -> (tempfile::TempDir, Connection) {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join(".local-runs")
        .join("w1-write-clock-10430");
    std::fs::create_dir_all(&root).ok();
    let dir = tempfile::Builder::new()
        .prefix(tag)
        .tempdir_in(&root)
        .expect("tempdir");
    let conn = crate::storage::connection::open(&dir.path().join("db.sqlite")).expect("open");
    for id in ["src-10430", "dst-10430"] {
        let mem = crate::models::Memory {
            id: id.into(),
            namespace: "global".into(),
            title: id.into(),
            content: "body".into(),
            created_at: "2026-07-14T00:00:00+00:00".into(),
            updated_at: "2026-07-14T00:00:00+00:00".into(),
            ..crate::models::Memory::default()
        };
        crate::storage::insert(&conn, &mem).expect("insert endpoint");
    }
    (dir, conn)
}

#[test]
fn signed_link_folds_leap_second_and_refuses_bad_clocks_10430() {
    let (_dir, conn) = fresh_conn("signed-");
    let overlong = "9".repeat(crate::models::write_clock::MAX_CLOCK_TEXT_BYTES + 1);
    for bad in [
        "not-a-timestamp",
        "10000-01-01T00:00:00Z",
        overlong.as_str(),
    ] {
        let err = create_link_signed_with_window(
            &conn,
            "src-10430",
            "dst-10430",
            "related_to",
            None,
            LinkClaimWindow {
                created_at: Some(bad),
                valid_from: None,
                valid_until: None,
            },
        )
        .expect_err("bad created_at must be refused");
        assert!(
            crate::models::write_clock::is_write_clock_refusal_detail(&err.to_string()),
            "unexpected error for {bad}: {err}"
        );
    }

    create_link_signed_with_window(
        &conn,
        "src-10430",
        "dst-10430",
        "related_to",
        None,
        LinkClaimWindow {
            created_at: Some("2016-12-31T23:59:60.123456789Z"),
            valid_from: Some("2016-12-31T23:59:60Z"),
            valid_until: Some("2027-01-01T02:00:00+02:00"),
        },
    )
    .expect("leap second link should fold cleanly");

    let (c, vf, vu): (String, String, Option<String>) = conn
        .query_row(
            "SELECT created_at, valid_from, valid_until FROM memory_links
             WHERE source_id = 'src-10430' AND target_id = 'dst-10430' AND relation = 'related_to'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("select link");
    assert_eq!(c, "2017-01-01T00:00:00.123456+00:00");
    assert_eq!(vf, "2017-01-01T00:00:00+00:00");
    assert_eq!(vu.as_deref(), Some("2027-01-01T00:00:00+00:00"));
}

#[test]
fn inbound_link_refuses_bad_clocks_and_keeps_valid_legacy_bytes_10430() {
    let (_dir, conn) = fresh_conn("inbound-");
    let base = crate::models::MemoryLink {
        source_id: "src-10430".into(),
        target_id: "dst-10430".into(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: "2026-07-14T00:00:00Z".into(),
        signature: None,
        observed_by: None,
        valid_from: Some("2026-07-14T00:00:00Z".into()),
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };

    let mut bad_vf = base.clone();
    bad_vf.valid_from = Some("not-a-date".into());
    assert!(create_link_inbound(&conn, &bad_vf, "unsigned").is_err());

    let mut bad_vu = base.clone();
    bad_vu.valid_until = Some("9".repeat(65));
    assert!(create_link_inbound(&conn, &bad_vu, "unsigned").is_err());

    let mut bad_ca = base.clone();
    bad_ca.created_at = "garbage".into();
    assert!(create_link_inbound(&conn, &bad_ca, "unsigned").is_err());

    // #3204: an absent (`""`) inbound created_at is substituted with
    // microsecond-truncated `WriteClock::now()` (not rejected).
    let mut empty_ca = base.clone();
    empty_ca.relation = crate::models::MemoryLinkRelation::DependsOn;
    empty_ca.created_at = String::new();
    empty_ca.valid_from = None;
    create_link_inbound(&conn, &empty_ca, "unsigned")
        .expect("empty inbound created_at substitutes microsecond-truncated WriteClock::now()");
    let (sub_c, sub_vf): (String, String) = conn
        .query_row(
            "SELECT created_at, valid_from FROM memory_links
             WHERE source_id = 'src-10430' AND target_id = 'dst-10430' AND relation = 'depends_on'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("select substituted inbound link");
    assert_eq!(sub_c, sub_vf);
    assert!(!sub_c.is_empty());

    create_link_inbound(&conn, &base, "unsigned").expect("valid legacy Z bytes allowed");
    let (c, vf): (String, String) = conn
        .query_row(
            "SELECT created_at, valid_from FROM memory_links
             WHERE source_id = 'src-10430' AND target_id = 'dst-10430' AND relation = 'related_to'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("select inbound link");
    assert_eq!(c, "2026-07-14T00:00:00Z");
    assert_eq!(vf, "2026-07-14T00:00:00Z");
}

#[test]
fn resolve_link_atomic_rolls_back_supersedes_edge_on_demotion_failure_10816() {
    let (_dir, conn) = fresh_conn("resolve-10816-");

    let winner = crate::models::Memory {
        id: "win-10816".into(),
        namespace: "global".into(),
        title: "winner".into(),
        content: "new truth".into(),
        tier: crate::models::Tier::Mid,
        created_at: "2026-07-14T00:00:00+00:00".into(),
        updated_at: "2026-07-14T00:00:00+00:00".into(),
        ..crate::models::Memory::default()
    };
    let loser = crate::models::Memory {
        id: "lose-10816".into(),
        namespace: "global".into(),
        title: "loser".into(),
        content: "old truth".into(),
        tier: crate::models::Tier::Mid,
        priority: 3,
        confidence: 0.9,
        created_at: "2026-07-14T00:00:00+00:00".into(),
        updated_at: "2026-07-14T00:00:00+00:00".into(),
        ..crate::models::Memory::default()
    };
    crate::storage::insert(&conn, &winner).expect("insert winner");
    crate::storage::insert(&conn, &loser).expect("insert loser");

    conn.execute_batch(
        "CREATE TRIGGER fail_loser_demote_10816
         BEFORE UPDATE ON memories
         WHEN NEW.id = 'lose-10816'
         BEGIN
             SELECT RAISE(ABORT, 'injected demotion failure');
         END;",
    )
    .expect("install fault trigger");

    let err = resolve_link_atomic(&conn, "win-10816", "lose-10816", 3600, 86400)
        .expect_err("demotion failure must fail resolve_link_atomic");
    assert!(
        err.to_string().contains("constraint violation"),
        "unexpected error: {err}"
    );

    let edge_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memory_links
             WHERE source_id = 'win-10816' AND target_id = 'lose-10816'
               AND relation = 'supersedes'",
            [],
            |r| r.get(0),
        )
        .expect("count edges");
    assert_eq!(
        edge_count, 0,
        "dangling supersedes edge must be rolled back"
    );

    let loser_after = crate::storage::get(&conn, "lose-10816")
        .expect("get loser")
        .expect("loser present");
    assert_eq!(loser_after.priority, 3);
    assert!((loser_after.confidence - 0.9).abs() < 1e-9);

    let winner_after = crate::storage::get(&conn, "win-10816")
        .expect("get winner")
        .expect("winner present");
    assert_eq!(winner_after.access_count, 0);

    conn.execute_batch("DROP TRIGGER fail_loser_demote_10816;")
        .expect("drop trigger");
    resolve_link_atomic(&conn, "win-10816", "lose-10816", 3600, 86400)
        .expect("atomic resolve succeeds");

    let edge_count_ok: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memory_links
             WHERE source_id = 'win-10816' AND target_id = 'lose-10816'
               AND relation = 'supersedes'",
            [],
            |r| r.get(0),
        )
        .expect("count edges after ok");
    assert_eq!(edge_count_ok, 1);

    let loser_demoted = crate::storage::get(&conn, "lose-10816")
        .expect("get loser")
        .expect("loser present");
    assert_eq!(loser_demoted.priority, 1);
    assert!((loser_demoted.confidence - 0.1).abs() < 1e-9);

    let winner_touched = crate::storage::get(&conn, "win-10816")
        .expect("get winner")
        .expect("winner present");
    assert_eq!(winner_touched.access_count, 1);
}

#[test]
fn test_resolve_touch_failure_propagates_10816() {
    let (_dir, conn) = fresh_conn("resolve-touch-10816-");

    let winner = crate::models::Memory {
        id: "win-touch-10816".into(),
        namespace: "global".into(),
        title: "winner".into(),
        content: "new truth".into(),
        tier: crate::models::Tier::Mid,
        created_at: "2026-07-14T00:00:00+00:00".into(),
        updated_at: "2026-07-14T00:00:00+00:00".into(),
        ..crate::models::Memory::default()
    };
    let loser = crate::models::Memory {
        id: "lose-touch-10816".into(),
        namespace: "global".into(),
        title: "loser".into(),
        content: "old truth".into(),
        tier: crate::models::Tier::Mid,
        priority: 3,
        confidence: 0.9,
        created_at: "2026-07-14T00:00:00+00:00".into(),
        updated_at: "2026-07-14T00:00:00+00:00".into(),
        ..crate::models::Memory::default()
    };
    crate::storage::insert(&conn, &winner).expect("insert winner");
    crate::storage::insert(&conn, &loser).expect("insert loser");

    conn.execute_batch(
        "CREATE TRIGGER fail_winner_touch_10816
         BEFORE UPDATE ON memories
         WHEN NEW.id = 'win-touch-10816'
         BEGIN
             SELECT RAISE(ABORT, 'injected touch failure');
         END;",
    )
    .expect("install touch fault trigger");

    assert!(
        resolve_link_atomic(&conn, "win-touch-10816", "lose-touch-10816", 3600, 86400).is_err()
    );

    let edge_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memory_links
             WHERE source_id = 'win-touch-10816' AND target_id = 'lose-touch-10816'
               AND relation = 'supersedes'",
            [],
            |r| r.get(0),
        )
        .expect("count edges");
    assert_eq!(
        edge_count, 0,
        "touch failure must roll back supersedes edge"
    );

    let loser_after = crate::storage::get(&conn, "lose-touch-10816")
        .expect("get loser")
        .expect("loser present");
    assert_eq!(loser_after.priority, 3);
    assert!((loser_after.confidence - 0.9).abs() < 1e-9);
}

#[test]
fn resolve_link_atomic_rolls_back_inside_outer_txn_10816() {
    let (_dir, conn) = fresh_conn("resolve-outer-10816-");
    let winner = crate::models::Memory {
        id: "win-outer-10816".into(),
        namespace: "global".into(),
        title: "winner".into(),
        content: "new truth".into(),
        tier: crate::models::Tier::Mid,
        created_at: "2026-07-14T00:00:00+00:00".into(),
        updated_at: "2026-07-14T00:00:00+00:00".into(),
        ..crate::models::Memory::default()
    };
    let loser = crate::models::Memory {
        id: "lose-outer-10816".into(),
        namespace: "global".into(),
        title: "loser".into(),
        content: "old truth".into(),
        tier: crate::models::Tier::Mid,
        priority: 3,
        confidence: 0.9,
        created_at: "2026-07-14T00:00:00+00:00".into(),
        updated_at: "2026-07-14T00:00:00+00:00".into(),
        ..crate::models::Memory::default()
    };
    crate::storage::insert(&conn, &winner).expect("insert winner");
    crate::storage::insert(&conn, &loser).expect("insert loser");

    conn.execute_batch(
        "CREATE TRIGGER fail_outer_demote_10816
         BEFORE UPDATE ON memories
         WHEN NEW.id = 'lose-outer-10816'
         BEGIN
             SELECT RAISE(ABORT, 'outer txn fault');
         END;",
    )
    .expect("install trigger");

    conn.execute_batch("BEGIN IMMEDIATE;").expect("outer begin");
    assert!(
        resolve_link_atomic(&conn, "win-outer-10816", "lose-outer-10816", 3600, 86400).is_err()
    );
    conn.execute_batch("COMMIT;").expect("outer commit");

    let edge_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memory_links
             WHERE source_id = 'win-outer-10816' AND target_id = 'lose-outer-10816'",
            [],
            |r| r.get(0),
        )
        .expect("count edges");
    assert_eq!(
        edge_count, 0,
        "savepoint must roll back dangling edge inside outer tx"
    );
}
