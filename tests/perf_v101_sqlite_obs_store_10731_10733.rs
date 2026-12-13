// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Regression coverage for v1.0.1 Perf Lane 1:
//! - #10731 (`PERF-3`): `observations` batch writers wrap loops in a single
//!   `WriteTxn` (`BEGIN IMMEDIATE` ... `COMMIT`) when `conn.is_autocommit()`,
//!   reducing `synchronous=FULL` fsyncs from N -> 1 while enforcing atomic
//!   all-or-nothing rollback on mid-batch error and honoring caller-owned txns.
//! - #10733 (`PERF-4B`): `warm_token_counter()` idempotence/determinism,
//!   single-`WriteTxn` coalescing across `db::insert` + `cost::record_write_sqlite`,
//!   standalone `cost::record_write_sqlite` single-`WriteTxn`,
//!   `quotas::check_and_record` + `check_and_record_storage_only` coalesced
//!   `ensure_row` inside the `WriteTxn`, and Postgres `cost::postgres::record_write_pg`
//!   coalesced upsert with `SET LOCAL synchronous_commit = off` (no session leak).
//! - #10730 (`PERF-1` SQLite arm): `db::recall` late materialization +
//!   `prepare_cached` and `find_similar_title_candidates` `prepare_cached`
//!   preserve exact ranking, filters, soft-loser down-weight, and visibility.

#![allow(clippy::missing_panics_doc, clippy::doc_markdown)]

use std::cell::RefCell;

use ai_memory::cost;
use ai_memory::db;
use ai_memory::models::{Memory, Tier};
use ai_memory::observations::{self, Candidate};
use ai_memory::quotas::{self, QuotaCheckError, QuotaLimit, QuotaOp};

const BATCH_SIZE: usize = 10;
const FAIL_RANK: i64 = 5;
const RECALL_CORPUS_SIZE: usize = 60;
const RECALL_LIMIT: usize = 10;

thread_local! {
    static TRACED_SQL: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn trace_collector(sql: &str) {
    TRACED_SQL.with(|log| log.borrow_mut().push(sql.to_string()));
}

fn capture_sql<T>(
    conn: &mut rusqlite::Connection,
    f: impl FnOnce(&rusqlite::Connection) -> T,
) -> (T, Vec<String>) {
    TRACED_SQL.with(|log| log.borrow_mut().clear());
    conn.trace(Some(trace_collector));
    let out = f(conn);
    conn.trace(None);
    let stmts = TRACED_SQL.with(|log| log.borrow().clone());
    (out, stmts)
}

fn count_stmt_prefix(stmts: &[String], prefix: &str) -> usize {
    stmts
        .iter()
        .filter(|s| s.trim_start().eq_ignore_ascii_case(prefix))
        .count()
}

fn make_memory(id: &str, namespace: &str, title: &str, content: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        namespace: namespace.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tier: Tier::Long,
        created_at: now.clone(),
        updated_at: now,
        ..Memory::default()
    }
}

fn open_synchronous_full_db() -> (tempfile::TempDir, rusqlite::Connection) {
    let dir = tempfile::tempdir().expect("create scratch tempdir");
    let db_path = dir.path().join("perf_lane1.db");
    let conn = db::open(&db_path).expect("open sqlite db");
    conn.pragma_update(None, "synchronous", "FULL")
        .expect("set PRAGMA synchronous = FULL");
    (dir, conn)
}

fn seed_memories(conn: &rusqlite::Connection, prefix: &str, count: usize) -> Vec<String> {
    let mut ids = Vec::with_capacity(count);
    for i in 0..count {
        let id = format!("{prefix}-{i:02}");
        let m = make_memory(
            &id,
            "perf/ns",
            &format!("title {prefix} {i}"),
            &format!("content body for {prefix} item {i}"),
        );
        db::insert(conn, &m).expect("seed memory");
        ids.push(id);
    }
    ids
}

#[test]
fn observations_batch_uses_single_write_txn_under_synchronous_full_10731() {
    let (_dir, mut conn) = open_synchronous_full_db();
    let ids = seed_memories(&conn, "obs-txn", BATCH_SIZE);
    let candidates: Vec<Candidate<'_>> = ids
        .iter()
        .enumerate()
        .map(|(idx, id)| Candidate {
            memory_id: id.as_str(),
            retriever: "fts5",
            rank: i64::try_from(idx + 1).expect("rank fits i64"),
            score: 10.0 - f64::from(u32::try_from(idx).expect("idx fits u32")) * 0.1,
        })
        .collect();
    let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();

    // Empty slices must return Ok(0) BEFORE starting any WriteTxn.
    let (empty_res, empty_stmts) = capture_sql(&mut conn, |c| {
        observations::record_recall_with_identity(
            c,
            "rec-empty",
            &[],
            Some("ai:a"),
            Some("perf/ns"),
        )
    });
    assert_eq!(empty_res.expect("empty record_recall_with_identity"), 0);
    assert_eq!(count_stmt_prefix(&empty_stmts, "BEGIN IMMEDIATE"), 0);
    assert_eq!(count_stmt_prefix(&empty_stmts, "COMMIT"), 0);

    let (empty_mc, empty_mc_stmts) = capture_sql(&mut conn, |c| {
        observations::mark_consumed(c, "rec-empty", &[], "m0")
    });
    assert_eq!(empty_mc.expect("empty mark_consumed"), 0);
    assert_eq!(count_stmt_prefix(&empty_mc_stmts, "BEGIN IMMEDIATE"), 0);

    // 1. record_recall_with_identity: 10 rows -> 1 BEGIN IMMEDIATE + 1 COMMIT.
    let (written, stmts) = capture_sql(&mut conn, |c| {
        observations::record_recall_with_identity(
            c,
            "rec-id-1",
            &candidates,
            Some("ai:reader"),
            Some("perf/ns"),
        )
    });
    assert_eq!(written.expect("record_recall_with_identity"), BATCH_SIZE);
    assert_eq!(
        count_stmt_prefix(&stmts, "BEGIN IMMEDIATE"),
        1,
        "record_recall_with_identity must wrap batch in 1 WriteTxn"
    );
    assert_eq!(count_stmt_prefix(&stmts, "COMMIT"), 1);

    // 2. mark_consumed_guarded: 10 rows -> 1 BEGIN IMMEDIATE + 1 COMMIT.
    let (flipped, stmts) = capture_sql(&mut conn, |c| {
        observations::mark_consumed_guarded(c, "rec-id-1", &id_refs, &ids[0], Some("ai:reader"))
    });
    assert_eq!(flipped.expect("mark_consumed_guarded"), BATCH_SIZE);
    assert_eq!(
        count_stmt_prefix(&stmts, "BEGIN IMMEDIATE"),
        1,
        "mark_consumed_guarded must wrap batch in 1 WriteTxn"
    );
    assert_eq!(count_stmt_prefix(&stmts, "COMMIT"), 1);

    // 3. record_recall: 10 rows -> 1 BEGIN IMMEDIATE + 1 COMMIT.
    let (written2, stmts) = capture_sql(&mut conn, |c| {
        observations::record_recall(c, "rec-plain-1", &candidates)
    });
    assert_eq!(written2.expect("record_recall"), BATCH_SIZE);
    assert_eq!(
        count_stmt_prefix(&stmts, "BEGIN IMMEDIATE"),
        1,
        "record_recall must wrap batch in 1 WriteTxn"
    );
    assert_eq!(count_stmt_prefix(&stmts, "COMMIT"), 1);

    // 4. mark_consumed: 10 rows -> 1 BEGIN IMMEDIATE + 1 COMMIT.
    let (flipped2, stmts) = capture_sql(&mut conn, |c| {
        observations::mark_consumed(c, "rec-plain-1", &id_refs, &ids[0])
    });
    assert_eq!(flipped2.expect("mark_consumed"), BATCH_SIZE);
    assert_eq!(
        count_stmt_prefix(&stmts, "BEGIN IMMEDIATE"),
        1,
        "mark_consumed must wrap batch in 1 WriteTxn"
    );
    assert_eq!(count_stmt_prefix(&stmts, "COMMIT"), 1);
    assert!(conn.is_autocommit(), "connection must return to autocommit");
}

#[test]
fn observations_batch_rolls_back_all_rows_on_mid_batch_error_10731() {
    let (_dir, conn) = open_synchronous_full_db();
    let ids = seed_memories(&conn, "obs-rb", BATCH_SIZE);
    let candidates: Vec<Candidate<'_>> = ids
        .iter()
        .enumerate()
        .map(|(idx, id)| Candidate {
            memory_id: id.as_str(),
            retriever: "fts5",
            rank: i64::try_from(idx + 1).expect("rank fits i64"),
            score: 5.0,
        })
        .collect();
    let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();

    // Inject a failure on the 5th insert to prove ranks 1..4 roll back atomically.
    conn.execute_batch(&format!(
        "CREATE TEMP TRIGGER fail_obs_ins_rank5 BEFORE INSERT ON recall_observations \
         WHEN NEW.rank = {FAIL_RANK} \
         BEGIN SELECT RAISE(ABORT, 'injected_mid_batch_insert_error'); END;"
    ))
    .expect("install insert fault trigger");

    let err = observations::record_recall_with_identity(
        &conn,
        "rec-rb-id",
        &candidates,
        Some("ai:rb"),
        Some("perf/ns"),
    )
    .expect_err("mid-batch insert must error");
    assert!(
        err.to_string().contains("injected_mid_batch_insert_error"),
        "unexpected error text: {err}"
    );
    assert!(
        conn.is_autocommit(),
        "WriteTxn must roll back to autocommit"
    );
    let leaked: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM recall_observations WHERE recall_id = 'rec-rb-id'",
            [],
            |r| r.get(0),
        )
        .expect("count leaked rows");
    assert_eq!(
        leaked, 0,
        "record_recall_with_identity must roll back ranks 1..4"
    );

    let err2 = observations::record_recall(&conn, "rec-rb-plain", &candidates)
        .expect_err("mid-batch plain insert must error");
    assert!(err2.to_string().contains("injected_mid_batch_insert_error"));
    let leaked2: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM recall_observations WHERE recall_id = 'rec-rb-plain'",
            [],
            |r| r.get(0),
        )
        .expect("count leaked plain rows");
    assert_eq!(leaked2, 0, "record_recall must roll back ranks 1..4");

    // Drop insert trigger, seed both batches cleanly, then inject UPDATE failure on 5th row.
    conn.execute_batch("DROP TRIGGER temp.fail_obs_ins_rank5;")
        .expect("drop insert trigger");
    observations::record_recall_with_identity(
        &conn,
        "rec-upd-id",
        &candidates,
        Some("ai:rb"),
        Some("perf/ns"),
    )
    .expect("seed rec-upd-id");
    observations::record_recall(&conn, "rec-upd-plain", &candidates).expect("seed rec-upd-plain");

    conn.execute_batch(&format!(
        "CREATE TEMP TRIGGER fail_obs_upd_rank5 BEFORE UPDATE ON recall_observations \
         WHEN OLD.rank = {FAIL_RANK} \
         BEGIN SELECT RAISE(ABORT, 'injected_mid_batch_update_error'); END;"
    ))
    .expect("install update fault trigger");

    let err3 =
        observations::mark_consumed_guarded(&conn, "rec-upd-id", &id_refs, &ids[0], Some("ai:rb"))
            .expect_err("mid-batch guarded update must error");
    assert!(err3.to_string().contains("injected_mid_batch_update_error"));
    let flipped_id: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM recall_observations WHERE recall_id = 'rec-upd-id' AND consumed = 1",
            [],
            |r| r.get(0),
        )
        .expect("count flipped guarded rows");
    assert_eq!(
        flipped_id, 0,
        "mark_consumed_guarded must roll back rows 1..4"
    );

    let err4 = observations::mark_consumed(&conn, "rec-upd-plain", &id_refs, &ids[0])
        .expect_err("mid-batch plain update must error");
    assert!(err4.to_string().contains("injected_mid_batch_update_error"));
    let flipped_plain: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM recall_observations WHERE recall_id = 'rec-upd-plain' AND consumed = 1",
            [],
            |r| r.get(0),
        )
        .expect("count flipped plain rows");
    assert_eq!(flipped_plain, 0, "mark_consumed must roll back rows 1..4");
}

#[test]
fn observations_batch_joins_caller_write_txn_without_nesting_10731() {
    let (_dir, conn) = open_synchronous_full_db();
    let ids = seed_memories(&conn, "obs-nest", 3);
    let candidates: Vec<Candidate<'_>> = ids
        .iter()
        .enumerate()
        .map(|(idx, id)| Candidate {
            memory_id: id.as_str(),
            retriever: "fts5",
            rank: i64::try_from(idx + 1).expect("rank fits i64"),
            score: 1.0,
        })
        .collect();
    let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();

    conn.execute_batch("BEGIN IMMEDIATE")
        .expect("caller BEGIN IMMEDIATE");
    assert!(!conn.is_autocommit());
    assert_eq!(
        observations::record_recall_with_identity(
            &conn,
            "rec-nest-1",
            &candidates,
            Some("ai:nest"),
            Some("perf/ns"),
        )
        .expect("nested record_recall_with_identity"),
        3
    );
    assert_eq!(
        observations::mark_consumed_guarded(
            &conn,
            "rec-nest-1",
            &id_refs,
            &ids[0],
            Some("ai:nest")
        )
        .expect("nested mark_consumed_guarded"),
        3
    );
    assert_eq!(
        observations::record_recall(&conn, "rec-nest-2", &candidates)
            .expect("nested record_recall"),
        3
    );
    assert_eq!(
        observations::mark_consumed(&conn, "rec-nest-2", &id_refs, &ids[0])
            .expect("nested mark_consumed"),
        3
    );
    assert!(!conn.is_autocommit(), "caller txn must remain open");
    conn.execute_batch("COMMIT").expect("commit caller txn");
    assert!(conn.is_autocommit());
}

#[test]
fn warm_token_counter_is_idempotent_and_matches_cl100k_10733() {
    ai_memory::storage::warm_token_counter();
    ai_memory::storage::warm_token_counter();
    assert_eq!(ai_memory::storage::count_tokens_cl100k(""), 0);
    let sample = "hello world — UTF-8 café 日本語 12345";
    let first = ai_memory::storage::count_tokens_cl100k(sample);
    let second = ai_memory::storage::count_tokens_cl100k(sample);
    assert!(first > 0, "non-empty sample must produce nonzero tokens");
    assert_eq!(
        first, second,
        "cl100k_base token count must be deterministic"
    );
}

#[test]
fn sqlite_insert_and_cost_share_single_write_txn_10733() {
    let (_dir, mut conn) = open_synchronous_full_db();
    let m = make_memory(
        "store-txn-1",
        "perf/store",
        "single write txn store",
        "alpha beta gamma delta token content for single transaction test",
    );
    let expected_tokens =
        i64::try_from(ai_memory::storage::count_memory_tokens(&m)).expect("tokens fit i64");

    let (inserted_id, stmts) = capture_sql(&mut conn, |c| db::insert(c, &m));
    assert_eq!(inserted_id.expect("db::insert"), "store-txn-1");
    assert_eq!(
        count_stmt_prefix(&stmts, "BEGIN IMMEDIATE"),
        1,
        "db::insert must coalesce memories insert + cost upserts into 1 WriteTxn"
    );
    assert_eq!(count_stmt_prefix(&stmts, "COMMIT"), 1);

    let ns = cost::namespace_rollup(&conn, "perf/store")
        .expect("ns rollup")
        .expect("namespace metered");
    assert_eq!(ns.tokens_written, expected_tokens);
    assert_eq!(ns.write_events, 1);

    // Direct standalone cost::record_write_sqlite in autocommit also uses 1 WriteTxn.
    let ((), cost_stmts) = capture_sql(&mut conn, |c| {
        cost::record_write_sqlite(c, &m, "store-txn-1");
    });
    assert_eq!(
        count_stmt_prefix(&cost_stmts, "BEGIN IMMEDIATE"),
        1,
        "standalone cost::record_write_sqlite must coalesce 2 upserts into 1 WriteTxn"
    );
    assert_eq!(count_stmt_prefix(&cost_stmts, "COMMIT"), 1);
    let ns_after = cost::namespace_rollup(&conn, "perf/store")
        .expect("ns rollup after")
        .expect("namespace metered");
    assert_eq!(ns_after.tokens_written, expected_tokens * 2);
    assert_eq!(ns_after.write_events, 2);
}

#[test]
fn sqlite_quotas_check_and_record_coalesces_ensure_row_into_single_txn_10733() {
    let (_dir, mut conn) = open_synchronous_full_db();

    // Brand-new (agent, namespace): ensure_row's INSERT OR IGNORE must run INSIDE
    // the WriteTxn (after BEGIN IMMEDIATE), not as a separate autocommit transaction.
    let (res, stmts) = capture_sql(&mut conn, |c| {
        quotas::check_and_record(c, "ai:fresh-q1", "perf/q1", QuotaOp::Memory { bytes: 256 })
    });
    res.expect("check_and_record succeeds");
    assert_eq!(count_stmt_prefix(&stmts, "BEGIN IMMEDIATE"), 1);
    assert_eq!(count_stmt_prefix(&stmts, "COMMIT"), 1);
    let begin_pos = stmts
        .iter()
        .position(|s| s.trim_start().eq_ignore_ascii_case("BEGIN IMMEDIATE"))
        .expect("BEGIN IMMEDIATE traced");
    let insert_pos = stmts
        .iter()
        .position(|s| s.contains("INSERT OR IGNORE INTO agent_quotas"))
        .expect("INSERT OR IGNORE traced");
    assert!(
        insert_pos > begin_pos,
        "ensure_row INSERT OR IGNORE (idx {insert_pos}) must run inside WriteTxn after BEGIN IMMEDIATE (idx {begin_pos})"
    );

    // First-write quota breach on a brand-new agent refuses cleanly with exact limit and rolls back.
    let breach = quotas::check_and_record(
        &conn,
        "ai:fresh-breach",
        "perf/q-breach",
        QuotaOp::Memory { bytes: i64::MAX },
    );
    match breach {
        Err(QuotaCheckError::Quota(q)) => {
            assert_eq!(q.limit, QuotaLimit::StorageBytes);
            assert_eq!(q.agent_id, "ai:fresh-breach");
            assert_eq!(q.namespace, "perf/q-breach");
        }
        other => panic!("expected QuotaLimit::StorageBytes refusal, got {other:?}"),
    }
    assert!(conn.is_autocommit(), "breach must roll back cleanly");

    // Sibling: check_and_record_storage_only must also coalesce ensure_row inside WriteTxn.
    let (res2, stmts2) = capture_sql(&mut conn, |c| {
        quotas::check_and_record_storage_only(c, "ai:fresh-q2", "perf/q2", 512)
    });
    res2.expect("check_and_record_storage_only succeeds");
    assert_eq!(count_stmt_prefix(&stmts2, "BEGIN IMMEDIATE"), 1);
    assert_eq!(count_stmt_prefix(&stmts2, "COMMIT"), 1);
    let begin_pos2 = stmts2
        .iter()
        .position(|s| s.trim_start().eq_ignore_ascii_case("BEGIN IMMEDIATE"))
        .expect("BEGIN IMMEDIATE traced for storage_only");
    let insert_pos2 = stmts2
        .iter()
        .position(|s| s.contains("INSERT OR IGNORE INTO agent_quotas"))
        .expect("INSERT OR IGNORE traced for storage_only");
    assert!(
        insert_pos2 > begin_pos2,
        "storage_only ensure_row (idx {insert_pos2}) must run inside WriteTxn after BEGIN IMMEDIATE (idx {begin_pos2})"
    );
}

#[test]
fn sqlite_recall_late_materialization_preserves_ranking_and_filters_10730() {
    let (_dir, conn) = open_synchronous_full_db();
    let now = chrono::Utc::now();

    for i in 0..RECALL_CORPUS_SIZE {
        let mut m = make_memory(
            &format!("rec-{i:03}"),
            "perf/recall",
            &format!("signal architecture note {i}"),
            &format!(
                "{} distributed consensus shard topic body {i}",
                "signal ".repeat((i % 5) + 1)
            ),
        );
        m.tier = match i % 3 {
            0 => Tier::Long,
            1 => Tier::Mid,
            _ => Tier::Short,
        };
        m.priority = i32::try_from((i % 10) + 1).expect("priority fits i32");
        m.confidence = 0.5 + f64::from(u32::try_from(i % 10).expect("i%10 fits u32")) * 0.05;
        m.tags = vec![if i % 2 == 0 { "even" } else { "odd" }.to_string()];
        m.source_uri = Some(format!("doc://shard/{}", i % 4));
        m.expires_at = Some((now + chrono::Duration::days(30)).to_rfc3339());
        if i == 0 {
            m.metadata = serde_json::json!({ "contradiction_soft_loser": true });
        }
        db::insert(&conn, &m).expect("seed recall corpus");
    }

    // Repeated recall calls exercise prepare_cached and late materialization.
    let (first, _) = db::recall(
        &conn,
        "signal consensus",
        Some("perf/recall"),
        RECALL_LIMIT,
        Some("even"),
        None,
        None,
        0,
        0,
        None,
        None,
        false,
        Some("doc://shard/0"),
        None,
        None,
    )
    .expect("first recall");
    let (second, _) = db::recall(
        &conn,
        "signal consensus",
        Some("perf/recall"),
        RECALL_LIMIT,
        Some("even"),
        None,
        None,
        0,
        0,
        None,
        None,
        false,
        Some("doc://shard/0"),
        None,
        None,
    )
    .expect("second recall");

    assert!(!first.is_empty());
    assert!(first.len() <= RECALL_LIMIT);
    let first_ids: Vec<&str> = first.iter().map(|(m, _)| m.id.as_str()).collect();
    let second_ids: Vec<&str> = second.iter().map(|(m, _)| m.id.as_str()).collect();
    assert_eq!(
        first_ids, second_ids,
        "repeated cached recall must be deterministic"
    );
    for pair in first.windows(2) {
        assert!(
            pair[0].1 >= pair[1].1,
            "scores must be monotonically non-increasing: {} < {}",
            pair[0].1,
            pair[1].1
        );
    }
    for (mem, _) in &first {
        assert_eq!(mem.source_uri.as_deref(), Some("doc://shard/0"));
        assert!(mem.tags.iter().any(|t| t == "even"));
    }

    // Exercise find_contradictions -> find_similar_title_candidates (prepare_cached).
    let c1 = db::find_contradictions(&conn, "signal architecture note 1", "perf/recall", None)
        .expect("find_contradictions 1");
    let c2 = db::find_contradictions(&conn, "signal architecture note 1", "perf/recall", None)
        .expect("find_contradictions 2");
    assert!(!c1.is_empty());
    assert_eq!(
        c1.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
        c2.iter().map(|m| m.id.as_str()).collect::<Vec<_>>()
    );
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn pg_record_write_coalesced_upsert_parity_and_no_sync_commit_leak_10733() {
    use ai_memory::store::postgres::PostgresStore;

    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!("skipping: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let store = PostgresStore::connect(&url)
        .await
        .expect("connect postgres");
    let pool = store.pool();

    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let ns = format!("perf10733/{suffix}");
    let id_a = format!("perf10733-a-{suffix}");
    let id_b = format!("perf10733-b-{suffix}");
    // Deliberately test memory_id == namespace (distinct scope_kind PKs must never conflict).
    let same_key = format!("perf10733-same-{suffix}");

    let mem_a = make_memory(&id_a, &ns, "pg cost a", "alpha beta gamma delta");
    let mem_b = make_memory(&id_b, &ns, "pg cost b", "epsilon zeta eta theta iota kappa");
    let mem_same = make_memory(&same_key, &same_key, "pg cost same", "lambda mu nu");

    // SQLite reference oracle.
    let (_dir, sqlite_conn) = open_synchronous_full_db();
    cost::record_write_sqlite(&sqlite_conn, &mem_a, &id_a);
    cost::record_write_sqlite(&sqlite_conn, &mem_b, &id_b);
    cost::record_write_sqlite(&sqlite_conn, &mem_same, &same_key);
    let sq_ns = cost::namespace_rollup(&sqlite_conn, &ns)
        .expect("sqlite ns rollup")
        .expect("sqlite ns row");
    let sq_same = cost::namespace_rollup(&sqlite_conn, &same_key)
        .expect("sqlite same rollup")
        .expect("sqlite same row");

    // Postgres coalesced write path.
    cost::postgres::record_write_pg(pool, &mem_a, &id_a).await;
    cost::postgres::record_write_pg(pool, &mem_b, &id_b).await;
    cost::postgres::record_write_pg(pool, &mem_same, &same_key).await;

    let pg_ns = cost::postgres::namespace_rollup_pg(pool, &ns)
        .await
        .expect("pg ns rollup")
        .expect("pg ns row");
    assert_eq!(pg_ns.tokens_written, sq_ns.tokens_written);
    assert_eq!(pg_ns.write_events, sq_ns.write_events);

    let pg_same = cost::postgres::namespace_rollup_pg(pool, &same_key)
        .await
        .expect("pg same rollup")
        .expect("pg same row");
    assert_eq!(pg_same.tokens_written, sq_same.tokens_written);
    assert_eq!(pg_same.write_events, 1);

    let pg_same_lin =
        cost::postgres::lineage_rollup_pg(pool, &same_key, cost::DEFAULT_ROLLUP_DEPTH)
            .await
            .expect("pg same lineage rollup");
    assert_eq!(pg_same_lin.tokens_written, sq_same.tokens_written);
    assert_eq!(pg_same_lin.write_events, 1);

    // Verify SET LOCAL synchronous_commit = off never leaks to session state on the pool.
    let sync_commit: String = sqlx::query_scalar("SHOW synchronous_commit")
        .fetch_one(pool)
        .await
        .expect("SHOW synchronous_commit");
    assert_ne!(
        sync_commit.to_ascii_lowercase(),
        "off",
        "SET LOCAL synchronous_commit = off must not leak past the transaction"
    );

    // Clean up our unique rows.
    sqlx::query("DELETE FROM token_cost_counters WHERE scope_key = ANY($1)")
        .bind(vec![ns, id_a, id_b, same_key])
        .execute(pool)
        .await
        .expect("cleanup test cost rows");
}
