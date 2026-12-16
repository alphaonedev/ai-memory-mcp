// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! PR-P1-8 regression tests for:
//! - `#9624`: bounded retention pruning of acknowledged (`replayed_at IS NOT NULL`)
//!   push-DLQ rows on both SQLite and PostgreSQL backends, wired into `replay_once`.
//! - `#9623`: conflict upsert onto a quarantined pending `(memory_id, peer_id)` row
//!   resets `attempt_count` when a new erasure or distinct payload is queued
//!   (`expand_erasure_sentinel`, `enqueue_push_failure`, and sibling
//!   `erasure_outbox::enqueue_erasure`), while a repeat of the same non-delete
//!   payload stays quarantined.

use std::sync::Arc;
use std::time::Duration;

use ai_memory::federation::erasure_outbox::{
    ALL_PEERS_SENTINEL_PEER_ID, deletion_body, enqueue_erasure, mark_federation_drainable,
};
use ai_memory::federation::push_dlq::{
    FederationDlqSink, MAX_REPLAY_ATTEMPTS, SentinelExpansion, SqliteDlqSink, replay_once,
};
use ai_memory::federation::{FederationConfig, PeerEndpoint};
use ai_memory::replication::QuorumPolicy;

fn ensure_local_runs_dir() -> std::path::PathBuf {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
    std::fs::create_dir_all(&dir).expect("create .local-runs");
    dir
}

fn fresh_dlq_db(
    tag: &str,
) -> (
    tempfile::TempDir,
    ai_memory::handlers::Db,
    std::path::PathBuf,
) {
    let tmp = tempfile::Builder::new()
        .prefix(&format!("p1-8-{tag}-"))
        .tempdir_in(ensure_local_runs_dir())
        .expect("create .local-runs tempdir");
    let db_path = tmp.path().join("dlq.db");
    let conn = ai_memory::storage::open(&db_path).expect("open sqlite");
    let ttl = ai_memory::config::ResolvedTtl::default();
    let handle = Arc::new(tokio::sync::Mutex::new((conn, db_path.clone(), ttl, true)));
    (tmp, handle, db_path)
}

fn minimal_fed_config(sink: Arc<dyn FederationDlqSink>) -> FederationConfig {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(500))
        .build()
        .expect("build client");
    FederationConfig {
        policy: QuorumPolicy::new(2, 1, Duration::from_millis(500), Duration::from_secs(30))
            .expect("quorum policy"),
        peers: vec![PeerEndpoint {
            id: "peer-a".to_string(),
            sync_push_url: "http://127.0.0.1:1/api/v1/sync/push".to_string(),
            outbound_scope: ai_memory::federation::outbound_scope::PeerOutboundScope::all_explicit(
            ),
        }],
        client,
        sender_agent_id: "node-leader".to_string(),
        api_key: None,
        signing_key: None,
        dlq_sink: Some(sink),
    }
}

/// #9624 (SQLite): `replay_once` prunes acknowledged (`replayed_at IS NOT NULL`)
/// rows older than the retention window while leaving recently replayed rows,
/// pending rows, and quarantined pending rows untouched.
#[tokio::test]
async fn sqlite_replay_once_prunes_old_replayed_dlq_rows_9624() {
    let (_tmp, db, db_path) = fresh_dlq_db("9624-sqlite");
    let sink = Arc::new(SqliteDlqSink::new(db).await.expect("sqlite dlq sink"));
    let old_replayed = (chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339();
    let recent_replayed = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
    let now = chrono::Utc::now().to_rfc3339();

    {
        let conn = ai_memory::storage::open(&db_path).expect("open");
        conn.execute(
            "INSERT INTO federation_push_dlq
                 (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at, replayed_at)
             VALUES (?1, 'peer-a', '{}', 1, 'old-ack', ?2, ?2)",
            rusqlite::params!["m-old-replayed", old_replayed],
        )
        .expect("seed old replayed");
        conn.execute(
            "INSERT INTO federation_push_dlq
                 (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at, replayed_at)
             VALUES (?1, 'peer-a', '{}', 1, 'recent-ack', ?2, ?2)",
            rusqlite::params!["m-recent-replayed", recent_replayed],
        )
        .expect("seed recent replayed");
        conn.execute(
            "INSERT INTO federation_push_dlq
                 (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at, replayed_at)
             VALUES (?1, 'peer-a', '{}', ?3, 'quarantined-pending', ?2, NULL)",
            rusqlite::params!["m-quarantined", now, MAX_REPLAY_ATTEMPTS],
        )
        .expect("seed quarantined pending");
    }

    let cfg = minimal_fed_config(sink.clone());
    replay_once(&cfg, sink.as_ref()).await;

    let conn = ai_memory::storage::open(&db_path).expect("reopen");
    let remaining: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT memory_id FROM federation_push_dlq ORDER BY memory_id")
            .expect("prepare");
        stmt.query_map([], |r| r.get(0))
            .expect("query")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect")
    };
    assert_eq!(
        remaining,
        vec!["m-quarantined".to_string(), "m-recent-replayed".to_string()],
        "#9624: old replayed row must be pruned while recent replayed and pending rows stay"
    );
}

/// #9623 (SQLite): expanding an erasure sentinel onto an existing quarantined
/// pending `(memory_id, peer_id)` row resets `attempt_count` so `take_pending_dlq_rows`
/// takes the erasure for replay.
#[tokio::test]
async fn sqlite_expand_erasure_sentinel_unquarantines_existing_row_9623() {
    let (_tmp, db, db_path) = fresh_dlq_db("9623-expand");
    let sink = SqliteDlqSink::new(db).await.expect("sqlite dlq sink");
    let now = chrono::Utc::now().to_rfc3339();
    let sentinel_id: i64;
    {
        let conn = ai_memory::storage::open(&db_path).expect("open");
        // Seed a quarantined store row for (m-q1, peer-a).
        conn.execute(
            "INSERT INTO federation_push_dlq
                 (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at)
             VALUES ('m-q1', 'peer-a', '{\"memories\":[{\"id\":\"m-q1\"}]}', ?1, 'permanent fail', ?2)",
            rusqlite::params![MAX_REPLAY_ATTEMPTS, now],
        )
        .expect("seed quarantined row");
        // Seed the erasure sentinel row for m-q1.
        conn.execute(
            "INSERT INTO federation_push_dlq
                 (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at)
             VALUES ('m-q1', ?1, '{\"deletions\":[\"m-q1\"]}', 1, 'queued erasure', ?2)",
            rusqlite::params![ALL_PEERS_SENTINEL_PEER_ID, now],
        )
        .expect("seed sentinel");
        sentinel_id = conn.last_insert_rowid();
    }

    let del_body = deletion_body("node-leader", "m-q1");
    let outcome = sink
        .expand_erasure_sentinel(
            sentinel_id,
            1,
            "m-q1",
            &["peer-a".to_string()],
            &del_body,
            "expanded erasure",
        )
        .await
        .expect("expand");
    assert_eq!(outcome, SentinelExpansion::Expanded(1));

    let taken = sink.take_pending_dlq_rows(10).await.expect("take");
    assert_eq!(
        taken.len(),
        1,
        "#9623: newly expanded erasure over a quarantined row must be eligible for take"
    );
    assert_eq!(taken[0].memory_id, "m-q1");
    assert_eq!(taken[0].peer_id, "peer-a");
    assert_eq!(taken[0].attempt_count, 0);
    assert_eq!(
        taken[0].payload_json["deletions"],
        serde_json::json!(["m-q1"])
    );
}

/// #9623 Round-2 CAS: expanding an erasure sentinel over an existing active
/// `attempt_count = 0` row flips `0 -> 1` so an in-flight worker's stale
/// `mark_dlq_row_replayed(id, 0)` CAS fails instead of retiring the new
/// deletion; and re-enqueuing a sentinel over an existing `attempt_count = 1`
/// sentinel flips `1 -> 2` so a stale `expand_erasure_sentinel(id, 1, ...)`
/// returns `SentinelExpansion::Contended`.
#[tokio::test]
async fn sqlite_expand_erasure_sentinel_over_attempt_zero_invalidates_cas_9623() {
    let (_tmp, db, db_path) = fresh_dlq_db("9623-expand-cas0");
    let sink = SqliteDlqSink::new(db).await.expect("sqlite dlq sink");
    let now = chrono::Utc::now().to_rfc3339();
    let existing_row_id: i64;
    let sentinel_id: i64;
    let outbox_sentinel_id: i64;
    {
        let conn = ai_memory::storage::open(&db_path).expect("open");
        mark_federation_drainable(&conn, 1).expect("mark drainable");
        // Seed an active per-peer row already at attempt_count = 0.
        conn.execute(
            "INSERT INTO federation_push_dlq
                 (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at)
             VALUES ('m-cas0', 'peer-a', '{\"memories\":[{\"id\":\"m-cas0\"}]}', 0, 'in-flight', ?1)",
            rusqlite::params![now],
        )
        .expect("seed attempt=0 row");
        existing_row_id = conn.last_insert_rowid();
        // Seed the erasure sentinel row for m-cas0.
        conn.execute(
            "INSERT INTO federation_push_dlq
                 (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at)
             VALUES ('m-cas0', ?1, '{\"deletions\":[\"m-cas0\"]}', 1, 'queued erasure', ?2)",
            rusqlite::params![ALL_PEERS_SENTINEL_PEER_ID, now],
        )
        .expect("seed sentinel");
        sentinel_id = conn.last_insert_rowid();

        // Also seed a sentinel via erasure_outbox (attempt_count = 1), then
        // re-enqueue to flip 1 -> 2 and prove stale CAS (expected = 1) contends.
        assert!(enqueue_erasure(&conn, "m-sent-cas", "team/a", "mcp:delete"));
        outbox_sentinel_id = conn
            .query_row(
                "SELECT id FROM federation_push_dlq
                 WHERE memory_id = 'm-sent-cas' AND peer_id = ?1 AND replayed_at IS NULL",
                rusqlite::params![ALL_PEERS_SENTINEL_PEER_ID],
                |r| r.get(0),
            )
            .expect("sentinel id");
        assert!(enqueue_erasure(&conn, "m-sent-cas", "team/a", "mcp:forget"));
    }

    let del_body = deletion_body("node-leader", "m-cas0");
    let outcome = sink
        .expand_erasure_sentinel(
            sentinel_id,
            1,
            "m-cas0",
            &["peer-a".to_string()],
            &del_body,
            "expanded erasure",
        )
        .await
        .expect("expand");
    assert_eq!(outcome, SentinelExpansion::Expanded(1));

    // Stale worker holding expected_attempt_count = 0 MUST fail its CAS.
    let stale_mark = sink
        .mark_dlq_row_replayed(existing_row_id, 0)
        .await
        .expect("stale mark");
    assert!(
        !stale_mark,
        "#9623 CAS: expand_erasure_sentinel over attempt_count=0 must flip to 1 so mark(id, 0) fails"
    );

    let taken = sink.take_pending_dlq_rows(10).await.expect("take");
    let cas_row = taken
        .iter()
        .find(|r| r.id == existing_row_id)
        .expect("expanded row must remain pending");
    assert_eq!(cas_row.attempt_count, 1);
    assert_eq!(
        cas_row.payload_json["deletions"],
        serde_json::json!(["m-cas0"])
    );

    // Current attempt_count = 1 clears cleanly.
    let fresh_mark = sink
        .mark_dlq_row_replayed(existing_row_id, 1)
        .await
        .expect("fresh mark");
    assert!(fresh_mark, "mark with current attempt_count=1 must succeed");

    // Stale expansion of m-sent-cas with expected_attempt_count = 1 MUST contend.
    let sent_del_body = deletion_body("node-leader", "m-sent-cas");
    let stale_expand = sink
        .expand_erasure_sentinel(
            outbox_sentinel_id,
            1,
            "m-sent-cas",
            &["peer-a".to_string()],
            &sent_del_body,
            "stale expand",
        )
        .await
        .expect("stale expand");
    assert_eq!(
        stale_expand,
        SentinelExpansion::Contended,
        "#9623 CAS: re-enqueued erasure_outbox sentinel must flip 1 -> 2 so stale expected=1 contends"
    );
}

/// #9623 (SQLite): `enqueue_push_failure` un-quarantines a quarantined pending
/// row when the new payload is a delete or differs from the stored payload,
/// keeps a repeated identical non-delete payload quarantined, and preserves
/// optimistic-concurrency CAS (`mark_dlq_row_replayed`) on active rows.
#[tokio::test]
async fn sqlite_enqueue_push_failure_resets_quarantine_for_new_or_delete_payload_9623() {
    let (_tmp, db, db_path) = fresh_dlq_db("9623-enqueue");
    let sink = SqliteDlqSink::new(db).await.expect("sqlite dlq sink");
    let now = chrono::Utc::now().to_rfc3339();
    let original_payload = serde_json::json!({"memories": [{"id": "m-q2", "content": "v1"}]});
    let updated_payload = serde_json::json!({"memories": [{"id": "m-q2", "content": "v2"}]});
    let delete_payload = deletion_body("node-leader", "m-q3");

    {
        let conn = ai_memory::storage::open(&db_path).expect("open");
        conn.execute(
            "INSERT INTO federation_push_dlq
                 (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at)
             VALUES ('m-q2', 'peer-a', ?1, ?2, 'poisoned', ?3)",
            rusqlite::params![original_payload.to_string(), MAX_REPLAY_ATTEMPTS, now],
        )
        .expect("seed m-q2");
        conn.execute(
            "INSERT INTO federation_push_dlq
                 (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at)
             VALUES ('m-q3', 'peer-a', ?1, ?2, 'poisoned', ?3)",
            rusqlite::params![original_payload.to_string(), MAX_REPLAY_ATTEMPTS, now],
        )
        .expect("seed m-q3");
    }

    // 1. Re-enqueuing the EXACT same non-delete payload must keep quarantine.
    sink.enqueue_push_failure("m-q2", "peer-a", &original_payload, "same failure")
        .await
        .expect("enqueue same");
    let taken = sink
        .take_pending_dlq_rows(10)
        .await
        .expect("take after same");
    assert!(
        taken.is_empty(),
        "#9623: repeating the identical non-delete payload must stay quarantined"
    );

    // 2. Enqueuing a DIFFERENT payload onto m-q2 must un-quarantine it.
    sink.enqueue_push_failure("m-q2", "peer-a", &updated_payload, "new payload failure")
        .await
        .expect("enqueue different");

    // 3. Enqueuing a DELETE payload onto quarantined m-q3 must un-quarantine it.
    sink.enqueue_push_failure("m-q3", "peer-a", &delete_payload, "delete failure")
        .await
        .expect("enqueue delete");

    let mut taken = sink
        .take_pending_dlq_rows(10)
        .await
        .expect("take after new");
    taken.sort_by(|a, b| a.memory_id.cmp(&b.memory_id));
    assert_eq!(
        taken.len(),
        2,
        "#9623: both m-q2 (new payload) and m-q3 (delete) must be taken"
    );
    assert_eq!(taken[0].memory_id, "m-q2");
    assert!(taken[0].attempt_count < MAX_REPLAY_ATTEMPTS);
    assert_eq!(taken[1].memory_id, "m-q3");
    assert!(taken[1].attempt_count < MAX_REPLAY_ATTEMPTS);

    // 4. Optimistic-concurrency CAS on active row: concurrent enqueue with a
    // newer payload must change attempt_count so stale mark returns false.
    let active_id = taken[0].id;
    let observed_attempt = taken[0].attempt_count;
    let v3_payload = serde_json::json!({"memories": [{"id": "m-q2", "content": "v3"}]});
    sink.enqueue_push_failure("m-q2", "peer-a", &v3_payload, "v3 failure")
        .await
        .expect("enqueue v3");
    let marked = sink
        .mark_dlq_row_replayed(active_id, observed_attempt)
        .await
        .expect("mark");
    assert!(
        !marked,
        "optimistic-concurrency CAS must fail when a newer payload was enqueued mid-tick"
    );
}

/// #9623 sibling (`ai_memory::federation::erasure_outbox`): re-enqueuing an erasure
/// sentinel onto an existing quarantined sentinel row resets `attempt_count`
/// so the newly requested erasure is taken by `take_pending_dlq_rows`.
#[tokio::test]
async fn erasure_outbox_re_enqueue_unquarantines_sentinel_9623() {
    let (_tmp, db, db_path) = fresh_dlq_db("9623-outbox");
    let sink = SqliteDlqSink::new(db).await.expect("sqlite dlq sink");
    let old_ts = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
    {
        let conn = ai_memory::storage::open(&db_path).expect("open");
        mark_federation_drainable(&conn, 1).expect("mark drainable");
        conn.execute(
            "INSERT INTO federation_push_dlq
                 (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at)
             VALUES ('m-sent-q', ?1, '{\"deletions\":[\"m-sent-q\"]}', ?2, 'quarantined sentinel', ?3)",
            rusqlite::params![ALL_PEERS_SENTINEL_PEER_ID, MAX_REPLAY_ATTEMPTS, old_ts],
        )
        .expect("seed quarantined sentinel");
        assert!(
            enqueue_erasure(&conn, "m-sent-q", "team/a", "mcp:memory_forget"),
            "enqueue_erasure should succeed"
        );
    }

    let taken = sink.take_pending_dlq_rows(10).await.expect("take");
    assert_eq!(
        taken.len(),
        1,
        "#9623 sibling: re-enqueued erasure sentinel must be un-quarantined and eligible for take"
    );
    assert_eq!(taken[0].memory_id, "m-sent-q");
    assert_eq!(taken[0].peer_id, ALL_PEERS_SENTINEL_PEER_ID);
    assert_eq!(taken[0].attempt_count, 1);
}

/// #9624 & #9623 (PostgreSQL parity): verifies `PostgresDlqSink::prune_replayed_dlq_rows`,
/// `expand_erasure_sentinel` un-quarantine, and `enqueue_push_failure` un-quarantine
/// against the minted PostgreSQL test database (`AI_MEMORY_TEST_POSTGRES_URL`).
#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn postgres_dlq_retention_and_quarantine_parity_9624_9623() {
    let Some(pg_url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.is_empty())
    else {
        eprintln!(
            "postgres_dlq_retention_and_quarantine_parity_9624_9623: AI_MEMORY_TEST_POSTGRES_URL unset; skipped"
        );
        return;
    };
    let store = Arc::new(
        ai_memory::store::postgres::PostgresStore::connect(&pg_url)
            .await
            .expect("connect postgres"),
    );
    let pool = store.pool();
    let sink = ai_memory::federation::push_dlq::PostgresDlqSink::new(store.clone());

    let run = uuid::Uuid::new_v4().simple().to_string();
    let peer = format!("peer-pg-{run}");
    let m_old = format!("pg-old-{run}");
    let m_recent = format!("pg-recent-{run}");
    let m_quar = format!("pg-quar-{run}");
    let m_exp = format!("pg-exp-{run}");
    let m_exp_cas0 = format!("pg-exp-cas0-{run}");
    let m_enq = format!("pg-enq-{run}");
    let m_del = format!("pg-del-{run}");

    // --- #9624: prune_replayed_dlq_rows ---
    let old_ts = chrono::Utc::now() - chrono::Duration::days(30);
    let recent_ts = chrono::Utc::now() - chrono::Duration::hours(1);
    sqlx::query(
        "INSERT INTO federation_push_dlq
             (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at, replayed_at)
         VALUES ($1, $2, '{}'::jsonb, 1, 'old-ack', $3, $3)",
    )
    .bind(&m_old)
    .bind(&peer)
    .bind(old_ts)
    .execute(pool)
    .await
    .expect("seed pg old");
    sqlx::query(
        "INSERT INTO federation_push_dlq
             (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at, replayed_at)
         VALUES ($1, $2, '{}'::jsonb, 1, 'recent-ack', $3, $3)",
    )
    .bind(&m_recent)
    .bind(&peer)
    .bind(recent_ts)
    .execute(pool)
    .await
    .expect("seed pg recent");
    sqlx::query(
        "INSERT INTO federation_push_dlq
             (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at, replayed_at)
         VALUES ($1, $2, '{}'::jsonb, $3, 'quarantined', now(), NULL)",
    )
    .bind(&m_quar)
    .bind(&peer)
    .bind(MAX_REPLAY_ATTEMPTS)
    .execute(pool)
    .await
    .expect("seed pg quarantined");

    let cutoff = chrono::Utc::now()
        - chrono::Duration::seconds(ai_memory::federation::push_dlq::REPLAYED_DLQ_RETENTION_SECS);
    let pruned = sink
        .prune_replayed_dlq_rows(cutoff)
        .await
        .expect("pg prune");
    assert!(
        pruned >= 1,
        "#9624 PG: expected at least 1 pruned row, got {pruned}"
    );

    let remaining: Vec<(String,)> = sqlx::query_as(
        "SELECT memory_id FROM federation_push_dlq WHERE peer_id = $1 ORDER BY memory_id",
    )
    .bind(&peer)
    .fetch_all(pool)
    .await
    .expect("query remaining");
    let remaining_ids: Vec<String> = remaining.into_iter().map(|(id,)| id).collect();
    assert!(
        !remaining_ids.contains(&m_old)
            && remaining_ids.contains(&m_recent)
            && remaining_ids.contains(&m_quar),
        "#9624 PG: old row must be pruned while recent & pending stay; got {remaining_ids:?}"
    );

    // --- #9623: expand_erasure_sentinel un-quarantines existing row ---
    sqlx::query(
        "INSERT INTO federation_push_dlq
             (memory_id, peer_id, payload_json, attempt_count, last_error)
         VALUES ($1, $2, '{\"memories\":[{\"id\":\"x\"}]}'::jsonb, $3, 'poisoned')",
    )
    .bind(&m_exp)
    .bind(&peer)
    .bind(MAX_REPLAY_ATTEMPTS)
    .execute(pool)
    .await
    .expect("seed pg quarantined target");
    let (sentinel_id,): (i64,) = sqlx::query_as(
        "INSERT INTO federation_push_dlq
             (memory_id, peer_id, payload_json, attempt_count, last_error)
         VALUES ($1, $2, '{\"deletions\":[\"x\"]}'::jsonb, 1, 'queued')
         RETURNING id",
    )
    .bind(&m_exp)
    .bind(ALL_PEERS_SENTINEL_PEER_ID)
    .fetch_one(pool)
    .await
    .expect("seed pg sentinel");

    let del_body = deletion_body("node-leader", &m_exp);
    let exp_outcome = sink
        .expand_erasure_sentinel(
            sentinel_id,
            1,
            &m_exp,
            std::slice::from_ref(&peer),
            &del_body,
            "expanded",
        )
        .await
        .expect("pg expand");
    assert_eq!(exp_outcome, SentinelExpansion::Expanded(1));
    let taken = sink.take_pending_dlq_rows(100).await.expect("pg take");
    assert!(
        taken
            .iter()
            .any(|r| r.memory_id == m_exp && r.peer_id == peer && r.attempt_count == 0),
        "#9623 PG: expanded erasure over quarantined row must be eligible for take"
    );

    // --- #9623 Round-2 CAS (PG): expand_erasure_sentinel over attempt_count = 0 flips 0 -> 1 ---
    let (existing_cas0_id,): (i64,) = sqlx::query_as(
        "INSERT INTO federation_push_dlq
             (memory_id, peer_id, payload_json, attempt_count, last_error)
         VALUES ($1, $2, '{\"memories\":[{\"id\":\"cas0\"}]}'::jsonb, 0, 'in-flight')
         RETURNING id",
    )
    .bind(&m_exp_cas0)
    .bind(&peer)
    .fetch_one(pool)
    .await
    .expect("seed pg attempt=0 row");
    let (cas0_sentinel_id,): (i64,) = sqlx::query_as(
        "INSERT INTO federation_push_dlq
             (memory_id, peer_id, payload_json, attempt_count, last_error)
         VALUES ($1, $2, '{\"deletions\":[\"cas0\"]}'::jsonb, 1, 'queued')
         RETURNING id",
    )
    .bind(&m_exp_cas0)
    .bind(ALL_PEERS_SENTINEL_PEER_ID)
    .fetch_one(pool)
    .await
    .expect("seed pg cas0 sentinel");

    let cas0_del_body = deletion_body("node-leader", &m_exp_cas0);
    let cas0_outcome = sink
        .expand_erasure_sentinel(
            cas0_sentinel_id,
            1,
            &m_exp_cas0,
            std::slice::from_ref(&peer),
            &cas0_del_body,
            "expanded cas0",
        )
        .await
        .expect("pg expand cas0");
    assert_eq!(cas0_outcome, SentinelExpansion::Expanded(1));
    assert!(
        !sink
            .mark_dlq_row_replayed(existing_cas0_id, 0)
            .await
            .expect("pg stale mark"),
        "#9623 PG CAS: expand_erasure_sentinel over attempt_count=0 must flip to 1 so mark(id, 0) fails"
    );
    let taken_cas0 = sink.take_pending_dlq_rows(100).await.expect("pg take cas0");
    assert!(
        taken_cas0.iter().any(|r| {
            r.id == existing_cas0_id
                && r.attempt_count == 1
                && r.payload_json["deletions"] == serde_json::json!([&m_exp_cas0])
        }),
        "#9623 PG CAS: row must stay pending at attempt_count=1 with deletion payload"
    );
    assert!(
        sink.mark_dlq_row_replayed(existing_cas0_id, 1)
            .await
            .expect("pg fresh mark"),
        "#9623 PG CAS: mark(id, 1) must clear once current attempt_count is acknowledged"
    );

    // --- #9623: enqueue_push_failure un-quarantines new/delete, keeps same ---
    let orig = serde_json::json!({"memories": [{"id": m_enq, "content": "v1"}]});
    let changed = serde_json::json!({"memories": [{"id": m_enq, "content": "v2"}]});
    let del_payload = deletion_body("node-leader", &m_del);
    for m_id in [&m_enq, &m_del] {
        sqlx::query(
            "INSERT INTO federation_push_dlq
                 (memory_id, peer_id, payload_json, attempt_count, last_error)
             VALUES ($1, $2, $3::jsonb, $4, 'poisoned')",
        )
        .bind(m_id)
        .bind(&peer)
        .bind(orig.to_string())
        .bind(MAX_REPLAY_ATTEMPTS)
        .execute(pool)
        .await
        .expect("seed pg quarantined enqueue target");
    }

    // Identical non-delete payload stays quarantined.
    sink.enqueue_push_failure(&m_enq, &peer, &orig, "same")
        .await
        .expect("pg enqueue same");
    let taken = sink.take_pending_dlq_rows(100).await.expect("pg take same");
    assert!(
        !taken
            .iter()
            .any(|r| r.memory_id == m_enq && r.peer_id == peer),
        "#9623 PG: identical non-delete payload must remain quarantined"
    );

    // Distinct payload + delete payload both un-quarantine.
    sink.enqueue_push_failure(&m_enq, &peer, &changed, "changed")
        .await
        .expect("pg enqueue changed");
    sink.enqueue_push_failure(&m_del, &peer, &del_payload, "delete")
        .await
        .expect("pg enqueue delete");
    let taken = sink
        .take_pending_dlq_rows(100)
        .await
        .expect("pg take after");
    assert!(
        taken.iter().any(|r| r.memory_id == m_enq
            && r.peer_id == peer
            && r.attempt_count < MAX_REPLAY_ATTEMPTS),
        "#9623 PG: distinct payload must un-quarantine"
    );
    assert!(
        taken.iter().any(|r| r.memory_id == m_del
            && r.peer_id == peer
            && r.attempt_count < MAX_REPLAY_ATTEMPTS),
        "#9623 PG: delete payload must un-quarantine"
    );
}
