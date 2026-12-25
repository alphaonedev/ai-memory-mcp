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

// consolidated: promoted inner attribute to parent module

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ai_memory::cost;
use ai_memory::db;
use ai_memory::models::{Memory, Tier};
use ai_memory::observations::{self, Candidate};
use ai_memory::quotas::{QuotaCheckError, QuotaLimit, QuotaOp};
use rusqlite::functions::FunctionFlags;

const BATCH_SIZE: usize = 10;
const FAIL_RANK: i64 = 5;
const RECALL_CORPUS_SIZE: usize = 60;
const RECALL_LIMIT: usize = 10;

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

fn open_synchronous_full_db() -> (tempfile::TempDir, std::path::PathBuf, rusqlite::Connection) {
    let dir = tempfile::tempdir().expect("create scratch tempdir");
    let db_path = dir.path().join("perf_lane1.db");
    let conn = db::open(&db_path).expect("open sqlite db");
    conn.pragma_update(None, "synchronous", "FULL")
        .expect("set PRAGMA synchronous = FULL");
    (dir, db_path, conn)
}

fn open_observer(db_path: &Path) -> rusqlite::Connection {
    db::open_armed(db_path).expect("open independent observer connection")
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
    let (_dir, db_path, conn) = open_synchronous_full_db();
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

    // Empty slices must return Ok(0) BEFORE attempting `WriteTxn::begin`.
    // Prove this deterministically by holding a write lock on a second connection
    // with `busy_timeout(0)` on `conn`: any `BEGIN IMMEDIATE` would return SQLITE_BUSY.
    let blocker = open_observer(&db_path);
    blocker
        .execute_batch("BEGIN IMMEDIATE")
        .expect("blocker acquires write lock");
    conn.busy_timeout(Duration::ZERO)
        .expect("set zero busy_timeout");
    assert_eq!(
        observations::record_recall_with_identity(
            &conn,
            "rec-empty",
            &[],
            Some("ai:a"),
            Some("perf/ns")
        )
        .expect("empty record_recall_with_identity must not begin txn"),
        0
    );
    assert_eq!(
        observations::record_recall(&conn, "rec-empty", &[])
            .expect("empty record_recall must not begin txn"),
        0
    );
    assert_eq!(
        observations::mark_consumed(&conn, "rec-empty", &[], "m0")
            .expect("empty mark_consumed must not begin txn"),
        0
    );
    assert_eq!(
        observations::mark_consumed_guarded(&conn, "rec-empty", &[], "m0", Some("ai:a"))
            .expect("empty mark_consumed_guarded must not begin txn"),
        0
    );
    blocker
        .execute_batch("ROLLBACK")
        .expect("release blocker lock");
    drop(blocker);
    conn.busy_timeout(Duration::from_secs(5))
        .expect("restore busy_timeout");

    // Register closure-capturing probes (zero statics) that query an independent
    // WAL reader connection mid-batch. If the loop ran in autocommit, row N+1's
    // trigger would observe rows 1..N already committed (> 0). Inside a single
    // WriteTxn, the observer MUST see 0 on every step until COMMIT.
    let observer = Arc::new(Mutex::new(open_observer(&db_path)));
    let ins_seen: Arc<Mutex<Vec<i64>>> = Arc::new(Mutex::new(Vec::new()));
    let upd_seen: Arc<Mutex<Vec<i64>>> = Arc::new(Mutex::new(Vec::new()));

    {
        let obs = Arc::clone(&observer);
        let log = Arc::clone(&ins_seen);
        conn.create_scalar_function("probe_obs_ins", 1, FunctionFlags::empty(), move |ctx| {
            let recall_id: String = ctx.get(0)?;
            let count: i64 = obs.lock().expect("lock observer").query_row(
                "SELECT COUNT(*) FROM recall_observations WHERE recall_id = ?1",
                [&recall_id],
                |r| r.get(0),
            )?;
            log.lock().expect("lock ins_seen").push(count);
            Ok(0_i64)
        })
        .expect("register probe_obs_ins");
    }
    {
        let obs = Arc::clone(&observer);
        let log = Arc::clone(&upd_seen);
        conn.create_scalar_function("probe_obs_upd", 1, FunctionFlags::empty(), move |ctx| {
            let recall_id: String = ctx.get(0)?;
            let count: i64 = obs.lock().expect("lock observer").query_row(
                "SELECT COUNT(*) FROM recall_observations WHERE recall_id = ?1 AND consumed = 1",
                [&recall_id],
                |r| r.get(0),
            )?;
            log.lock().expect("lock upd_seen").push(count);
            Ok(0_i64)
        })
        .expect("register probe_obs_upd");
    }
    conn.execute_batch(
        "CREATE TEMP TRIGGER tr_probe_obs_ins AFTER INSERT ON recall_observations \
         BEGIN SELECT probe_obs_ins(NEW.recall_id); END; \
         CREATE TEMP TRIGGER tr_probe_obs_upd AFTER UPDATE ON recall_observations \
         BEGIN SELECT probe_obs_upd(NEW.recall_id); END;",
    )
    .expect("install observation visibility triggers");

    // 1. record_recall_with_identity: 10 rows committed atomically in 1 WriteTxn.
    ins_seen.lock().expect("clear ins_seen").clear();
    let written = observations::record_recall_with_identity(
        &conn,
        "rec-id-1",
        &candidates,
        Some("ai:reader"),
        Some("perf/ns"),
    )
    .expect("record_recall_with_identity");
    assert_eq!(written, BATCH_SIZE);
    let mid_batch = ins_seen.lock().expect("read ins_seen").clone();
    assert_eq!(
        mid_batch,
        vec![0_i64; BATCH_SIZE],
        "record_recall_with_identity must hold all 10 inserts inside 1 uncommitted WriteTxn"
    );
    let committed: i64 = observer
        .lock()
        .expect("lock observer")
        .query_row(
            "SELECT COUNT(*) FROM recall_observations WHERE recall_id = 'rec-id-1'",
            [],
            |r| r.get(0),
        )
        .expect("count committed rec-id-1");
    assert_eq!(committed, i64::try_from(BATCH_SIZE).expect("fits i64"));

    // 2. mark_consumed_guarded: 10 updates committed atomically in 1 WriteTxn.
    upd_seen.lock().expect("clear upd_seen").clear();
    let flipped = observations::mark_consumed_guarded(
        &conn,
        "rec-id-1",
        &id_refs,
        &ids[0],
        Some("ai:reader"),
    )
    .expect("mark_consumed_guarded");
    assert_eq!(flipped, BATCH_SIZE);
    let mid_upd = upd_seen.lock().expect("read upd_seen").clone();
    assert_eq!(
        mid_upd,
        vec![0_i64; BATCH_SIZE],
        "mark_consumed_guarded must hold all 10 updates inside 1 uncommitted WriteTxn"
    );

    // 3. record_recall: 10 rows committed atomically in 1 WriteTxn.
    ins_seen.lock().expect("clear ins_seen").clear();
    let written2 =
        observations::record_recall(&conn, "rec-plain-1", &candidates).expect("record_recall");
    assert_eq!(written2, BATCH_SIZE);
    let mid_batch2 = ins_seen.lock().expect("read ins_seen").clone();
    assert_eq!(
        mid_batch2,
        vec![0_i64; BATCH_SIZE],
        "record_recall must hold all 10 inserts inside 1 uncommitted WriteTxn"
    );

    // 4. mark_consumed: 10 updates committed atomically in 1 WriteTxn.
    upd_seen.lock().expect("clear upd_seen").clear();
    let flipped2 = observations::mark_consumed(&conn, "rec-plain-1", &id_refs, &ids[0])
        .expect("mark_consumed");
    assert_eq!(flipped2, BATCH_SIZE);
    let mid_upd2 = upd_seen.lock().expect("read upd_seen").clone();
    assert_eq!(
        mid_upd2,
        vec![0_i64; BATCH_SIZE],
        "mark_consumed must hold all 10 updates inside 1 uncommitted WriteTxn"
    );
    assert!(conn.is_autocommit(), "connection must return to autocommit");
}

#[test]
fn observations_batch_rolls_back_all_rows_on_mid_batch_error_10731() {
    let (_dir, _db_path, conn) = open_synchronous_full_db();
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
    let (_dir, _db_path, conn) = open_synchronous_full_db();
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
    let (_dir, db_path, conn) = open_synchronous_full_db();
    let observer = Arc::new(Mutex::new(open_observer(&db_path)));
    let seen: Arc<Mutex<Vec<(i64, i64)>>> = Arc::new(Mutex::new(Vec::new()));

    {
        let obs = Arc::clone(&observer);
        let log = Arc::clone(&seen);
        conn.create_scalar_function("probe_store_vis", 0, FunctionFlags::empty(), move |_| {
            let guard = obs.lock().expect("lock observer");
            let mem_cnt: i64 = guard.query_row(
                "SELECT COUNT(*) FROM memories WHERE id = 'store-txn-1'",
                [],
                |r| r.get(0),
            )?;
            let cost_events: i64 = guard.query_row(
                "SELECT COALESCE(SUM(write_events), 0) FROM token_cost_counters \
                 WHERE scope_key IN ('perf/store', 'store-txn-1')",
                [],
                |r| r.get(0),
            )?;
            log.lock().expect("lock seen").push((mem_cnt, cost_events));
            Ok(0_i64)
        })
        .expect("register probe_store_vis");
    }
    conn.execute_batch(
        "CREATE TEMP TRIGGER tr_probe_cost_ins AFTER INSERT ON token_cost_counters \
         BEGIN SELECT probe_store_vis(); END; \
         CREATE TEMP TRIGGER tr_probe_cost_upd AFTER UPDATE ON token_cost_counters \
         BEGIN SELECT probe_store_vis(); END;",
    )
    .expect("install cost visibility triggers");

    let m = make_memory(
        "store-txn-1",
        "perf/store",
        "single write txn store",
        "alpha beta gamma delta token content for single transaction test",
    );
    let expected_tokens =
        i64::try_from(ai_memory::storage::count_memory_tokens(&m)).expect("tokens fit i64");

    // During `db::insert`, both `token_cost_counters` inserts must execute inside the
    // SAME uncommitted `WriteTxn` as `INSERT INTO memories` -> observer sees (0, 0) twice.
    let inserted_id = db::insert(&conn, &m).expect("db::insert");
    assert_eq!(inserted_id, "store-txn-1");
    let insert_obs = seen.lock().expect("read seen").clone();
    assert_eq!(
        insert_obs,
        vec![(0, 0), (0, 0)],
        "db::insert + 2 cost upserts must share 1 uncommitted WriteTxn"
    );

    let ns = cost::namespace_rollup(&conn, "perf/store")
        .expect("ns rollup")
        .expect("namespace metered");
    assert_eq!(ns.tokens_written, expected_tokens);
    assert_eq!(ns.write_events, 1);

    // Direct standalone `cost::record_write_sqlite` in autocommit must coalesce both
    // scope upserts into 1 WriteTxn -> observer sees total write_events == 2 (not 3)
    // during BOTH updates, then 4 after commit.
    seen.lock().expect("clear seen").clear();
    ai_memory::storage::cost_sqlite::record_write_sqlite(&conn, &m, "store-txn-1");
    let standalone_obs = seen.lock().expect("read seen").clone();
    assert_eq!(
        standalone_obs,
        vec![(1, 2), (1, 2)],
        "standalone cost::record_write_sqlite must coalesce both upserts into 1 WriteTxn"
    );
    let ns_after = cost::namespace_rollup(&conn, "perf/store")
        .expect("ns rollup after")
        .expect("namespace metered");
    assert_eq!(ns_after.tokens_written, expected_tokens * 2);
    assert_eq!(ns_after.write_events, 2);
}

#[test]
fn sqlite_quotas_check_and_record_coalesces_ensure_row_into_single_txn_10733() {
    let (_dir, db_path, conn) = open_synchronous_full_db();
    let observer = Arc::new(Mutex::new(open_observer(&db_path)));
    let seen: Arc<Mutex<Vec<i64>>> = Arc::new(Mutex::new(Vec::new()));

    {
        let obs = Arc::clone(&observer);
        let log = Arc::clone(&seen);
        conn.create_scalar_function("probe_quota_vis", 2, FunctionFlags::empty(), move |ctx| {
            let agent_id: String = ctx.get(0)?;
            let namespace: String = ctx.get(1)?;
            let count: i64 = obs.lock().expect("lock observer").query_row(
                "SELECT COUNT(*) FROM agent_quotas WHERE agent_id = ?1 AND namespace = ?2",
                [&agent_id, &namespace],
                |r| r.get(0),
            )?;
            log.lock().expect("lock seen").push(count);
            Ok(0_i64)
        })
        .expect("register probe_quota_vis");
    }
    conn.execute_batch(
        "CREATE TEMP TRIGGER tr_probe_quota_upd AFTER UPDATE ON agent_quotas \
         BEGIN SELECT probe_quota_vis(NEW.agent_id, NEW.namespace); END;",
    )
    .expect("install quota visibility trigger");

    // Brand-new (agent, namespace): ensure_row's INSERT OR IGNORE must run INSIDE
    // the WriteTxn, so during the subsequent UPDATE the independent observer still
    // sees 0 rows in `agent_quotas` (on base, ensure_row committed beforehand -> 1).
    ai_memory::storage::quotas_sqlite::check_and_record(
        &conn,
        "ai:fresh-q1",
        "perf/q1",
        QuotaOp::Memory { bytes: 256 },
    )
    .expect("check_and_record succeeds");
    assert_eq!(
        *seen.lock().expect("read seen"),
        vec![0_i64],
        "ensure_row INSERT OR IGNORE must stay uncommitted inside check_and_record's WriteTxn"
    );
    let committed_q1: i64 = observer
        .lock()
        .expect("lock observer")
        .query_row(
            "SELECT current_memories_today FROM agent_quotas \
             WHERE agent_id = 'ai:fresh-q1' AND namespace = 'perf/q1'",
            [],
            |r| r.get(0),
        )
        .expect("committed q1 row");
    assert_eq!(committed_q1, 1);

    // First-write quota breach on a brand-new agent refuses cleanly with exact limit and rolls back.
    let breach = ai_memory::storage::quotas_sqlite::check_and_record(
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
    seen.lock().expect("clear seen").clear();
    ai_memory::storage::quotas_sqlite::check_and_record_storage_only(
        &conn,
        "ai:fresh-q2",
        "perf/q2",
        512,
    )
    .expect("check_and_record_storage_only succeeds");
    assert_eq!(
        *seen.lock().expect("read seen"),
        vec![0_i64],
        "storage_only ensure_row must stay uncommitted inside its WriteTxn"
    );
    let committed_q2: i64 = observer
        .lock()
        .expect("lock observer")
        .query_row(
            "SELECT current_storage_bytes FROM agent_quotas \
             WHERE agent_id = 'ai:fresh-q2' AND namespace = 'perf/q2'",
            [],
            |r| r.get(0),
        )
        .expect("committed q2 row");
    assert_eq!(committed_q2, 512);
}

#[test]
fn sqlite_recall_late_materialization_preserves_ranking_and_filters_10730() {
    let (_dir, _db_path, conn) = open_synchronous_full_db();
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
    use sqlx::postgres::PgPoolOptions;

    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!("skipping: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    // Bootstrap schema via PostgresStore::connect, then use a single-connection
    // pool (`max_connections(1)`) so `SHOW synchronous_commit` runs deterministically
    // on the exact same PG backend connection that executed `record_write_pg`.
    let bootstrap = PostgresStore::connect(&url)
        .await
        .expect("bootstrap postgres schema");
    drop(bootstrap);

    // Pin session synchronous_commit = on so the post-tx leak assertion tests
    // SET LOCAL reversion hermetically even on ephemeral CI DBs with DB-level
    // synchronous_commit = off.
    let separator = if url.contains('?') { '&' } else { '?' };
    let sync_url = format!("{url}{separator}options=-c%20synchronous_commit%3Don");
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&sync_url)
        .await
        .expect("connect single-connection postgres pool");

    let backend_pid_before: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&pool)
        .await
        .expect("pg_backend_pid before");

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
    let (_dir, _db_path, sqlite_conn) = open_synchronous_full_db();
    ai_memory::storage::cost_sqlite::record_write_sqlite(&sqlite_conn, &mem_a, &id_a);
    ai_memory::storage::cost_sqlite::record_write_sqlite(&sqlite_conn, &mem_b, &id_b);
    ai_memory::storage::cost_sqlite::record_write_sqlite(&sqlite_conn, &mem_same, &same_key);
    let sq_ns = cost::namespace_rollup(&sqlite_conn, &ns)
        .expect("sqlite ns rollup")
        .expect("sqlite ns row");
    let sq_same = cost::namespace_rollup(&sqlite_conn, &same_key)
        .expect("sqlite same rollup")
        .expect("sqlite same row");

    // Postgres coalesced write path.
    cost::postgres::record_write_pg(&pool, &mem_a, &id_a).await;
    cost::postgres::record_write_pg(&pool, &mem_b, &id_b).await;
    cost::postgres::record_write_pg(&pool, &mem_same, &same_key).await;

    let pg_ns = cost::postgres::namespace_rollup_pg(&pool, &ns)
        .await
        .expect("pg ns rollup")
        .expect("pg ns row");
    assert_eq!(pg_ns.tokens_written, sq_ns.tokens_written);
    assert_eq!(pg_ns.write_events, sq_ns.write_events);

    let pg_same = cost::postgres::namespace_rollup_pg(&pool, &same_key)
        .await
        .expect("pg same rollup")
        .expect("pg same row");
    assert_eq!(pg_same.tokens_written, sq_same.tokens_written);
    assert_eq!(pg_same.write_events, 1);

    let pg_same_lin =
        cost::postgres::lineage_rollup_pg(&pool, &same_key, cost::DEFAULT_ROLLUP_DEPTH)
            .await
            .expect("pg same lineage rollup");
    assert_eq!(pg_same_lin.tokens_written, sq_same.tokens_written);
    assert_eq!(pg_same_lin.write_events, 1);

    // Verify SET LOCAL synchronous_commit = off never leaks to session state on the
    // exact same PG backend connection.
    let (backend_pid_after, sync_commit): (i32, String) =
        sqlx::query_as("SELECT pg_backend_pid(), current_setting('synchronous_commit')")
            .fetch_one(&pool)
            .await
            .expect("inspect backend pid and synchronous_commit");
    assert_eq!(
        backend_pid_after, backend_pid_before,
        "max_connections(1) pool must reuse the exact same PG backend session"
    );
    assert_ne!(
        sync_commit.to_ascii_lowercase(),
        "off",
        "SET LOCAL synchronous_commit = off must not leak past the transaction"
    );

    // Clean up our unique rows.
    sqlx::query("DELETE FROM token_cost_counters WHERE scope_key = ANY($1)")
        .bind(vec![ns, id_a, id_b, same_key])
        .execute(&pool)
        .await
        .expect("cleanup test cost rows");
    pool.close().await;
}
