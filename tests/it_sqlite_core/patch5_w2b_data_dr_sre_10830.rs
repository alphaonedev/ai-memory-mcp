// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Patch 5 (`#10830`) Wave 2B — SQLite, Deferred Audit, DR, GC & SRE Observability
//! regression tests (`DATA-P1-1`, `DATA-P1-5`, `STD1-P1-6`, `DR-P1-1/2/4`, `SRE-P1-1/2`).

use std::sync::Arc;
use std::time::Duration;

use ai_memory::cli::CliOutput;
use ai_memory::cli::backup::{BackupArgs, RestoreArgs, run_backup, run_restore};
use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::db;
use ai_memory::governance::agent_action::{AgentAction, Decision};
use ai_memory::governance::deferred_audit::{
    AppendOutcome, DeferredAuditEvent, DeferredAuditJournal, DeferredAuditMetrics,
    DeferredAuditQueue, DeferredAuditSink, SqliteSignedEventsSink, deferred_audit_journal_path,
    deferred_audit_spool_path, spawn_supervised_drainer,
};
use ai_memory::handlers::identity_binding::{EnrolledAgentKeys, api_key_sha256_hex};
use ai_memory::handlers::monitoring::{METRICS_PATH, MonitoringConfig, STATUS_PATH};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::models::{EditSource, Memory, Tier};
use ai_memory::runtime_context::{PgPoolObserverFn, PgPoolSnapshot, RuntimeContext};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use serde_json::json;
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt as _;

fn make_memory(id: &str, ns: &str, title: &str, content: &str, tier: Tier) -> Memory {
    let now = Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["w2b".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({"agent_id": "ai:w2b-tester"}),
        version: 1,
        ..Memory::default()
    }
}

/// `DATA-P1-1`: `update_with_archive_on_supersede` MUST refuse renaming to an
/// existing `(title, namespace)` instead of silently merging/clobbering a live
/// sibling, and rolling back so the source row stays live (not archived).
#[test]
fn data_p1_1_supersede_refuses_title_collision_without_archiving_or_clobbering() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("supersede.db");
    let conn = db::open(&db_path).expect("open db");

    let mem_a = make_memory("mem-a", "team/w2b", "title-alpha", "content-a", Tier::Mid);
    let mem_b = make_memory("mem-b", "team/w2b", "title-beta", "content-b", Tier::Mid);
    db::insert(&conn, &mem_a).expect("insert A");
    db::insert(&conn, &mem_b).expect("insert B");

    let err = db::update_with_archive_on_supersede(
        &conn,
        "mem-a",
        Some("title-beta"),
        Some("updated-a"),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        EditSource::Agent,
    )
    .expect_err("renaming to an existing sibling (title, namespace) must refuse");

    assert!(
        err.downcast_ref::<db::ConflictError>().is_some(),
        "expected typed ConflictError, got: {err:#}"
    );

    // Source A must remain live and NOT archived (transaction rolled back).
    let live_a = db::get(&conn, "mem-a")
        .expect("get A")
        .expect("mem-a must still be live");
    assert_eq!(live_a.title, "title-alpha");
    assert_eq!(live_a.content, "content-a");

    let archived_a: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM archived_memories WHERE id = 'mem-a'",
            [],
            |r| r.get(0),
        )
        .expect("count archived");
    assert_eq!(
        archived_a, 0,
        "rolled-back supersede must not archive mem-a"
    );

    // Sibling B must be completely untouched.
    let live_b = db::get(&conn, "mem-b")
        .expect("get B")
        .expect("mem-b must still be live");
    assert_eq!(live_b.title, "title-beta");
    assert_eq!(live_b.content, "content-b");
}

/// `DATA-P1-5`:
/// 1. `SQLITE_BUSY` retains the crash-spool artifact and returns `Err` instead
///    of shunting the refusal into non-replaying `signed_events_dlq`.
/// 2. `spawn_supervised_drainer` dispatches sink calls via `spawn_blocking`
///    (off the async worker thread).
/// 3. `DeferredAuditJournal::truncate` acquires the cross-process spool lock.
#[tokio::test]
async fn data_p1_5_busy_retains_spool_spawn_blocking_and_truncate_locks_spool() {
    struct ThreadCheckSink {
        caller_tid: std::thread::ThreadId,
        ran_off_worker: Arc<std::sync::atomic::AtomicBool>,
    }
    impl DeferredAuditSink for ThreadCheckSink {
        fn append(&mut self, _event: &DeferredAuditEvent) -> anyhow::Result<AppendOutcome> {
            let on_different_thread = std::thread::current().id() != self.caller_tid;
            self.ran_off_worker
                .store(on_different_thread, std::sync::atomic::Ordering::SeqCst);
            Ok(AppendOutcome::Appended)
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("private tempdir for spool ancestor check");
    }
    let db_path = dir.path().join("deferred.db");
    let conn = db::open(&db_path).expect("open db");
    conn.pragma_update(None, "busy_timeout", 50)
        .expect("busy_timeout");

    let journal_path = deferred_audit_journal_path(&db_path);
    let journal = Arc::new(DeferredAuditJournal::open(&journal_path).expect("open journal"));
    let mut event = DeferredAuditEvent::from_refusal(
        "ai:busy-agent",
        &AgentAction::Bash {
            command: "rm -rf /forbidden".to_string(),
            cwd: None,
        },
        &Decision::Refuse {
            reason: "policy denied".to_string(),
            rule_id: "rule-w2b".to_string(),
        },
    )
    .expect("blocking event");
    event.occurrence_id = Some(uuid::Uuid::new_v4().to_string());
    journal.append(&event).expect("journal append");

    // Hold a BEGIN EXCLUSIVE lock on `conn` so the sink hits SQLITE_BUSY.
    conn.execute_batch("BEGIN EXCLUSIVE;")
        .expect("begin exclusive");
    let mut sink = SqliteSignedEventsSink::with_metrics_and_opener(
        db_path.clone(),
        DeferredAuditMetrics::default(),
        |p| {
            let c = db::open(p)?;
            c.pragma_update(None, "busy_timeout", 25)?;
            Ok(c)
        },
    )
    .with_journal(Arc::clone(&journal));
    let busy_err = sink
        .append(&event)
        .expect_err("SQLITE_BUSY must return Err rather than shunting to DLQ");
    let msg = format!("{busy_err:#}");
    assert!(
        msg.to_ascii_lowercase().contains("locked")
            || msg.to_ascii_lowercase().contains("busy")
            || msg.contains("database is locked"),
        "expected SQLITE_BUSY/LOCKED error, got: {msg}"
    );

    // Release exclusive lock; verify DLQ is empty and spool STILL holds the occurrence.
    conn.execute_batch("ROLLBACK;").expect("rollback");
    let dlq_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM signed_events_dlq", [], |r| r.get(0))
        .expect("dlq count");
    assert_eq!(dlq_count, 0, "transient SQLITE_BUSY must never land in DLQ");
    let replayed = journal.replay().expect("replay spool");
    assert_eq!(
        replayed.len(),
        1,
        "spool artifact must be retained after SQLITE_BUSY"
    );

    // Retry once lock is clear -> appends to `signed_events` and acknowledges spool.
    let outcome = sink.append_retry(&event).expect("retry after lock clears");
    assert_eq!(outcome, AppendOutcome::Appended);
    assert!(
        journal.replay().expect("replay after ack").is_empty(),
        "spool must be empty after successful retry"
    );

    // 2. Prove `spawn_supervised_drainer` runs sink off the current_thread worker.
    let worker_tid = std::thread::current().id();

    let ran_off_worker = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag_clone = Arc::clone(&ran_off_worker);
    let (queue, receiver) = DeferredAuditQueue::new();
    let handle = spawn_supervised_drainer(
        receiver,
        move || ThreadCheckSink {
            caller_tid: worker_tid,
            ran_off_worker: Arc::clone(&flag_clone),
        },
        queue.metrics(),
        1,
    );
    assert!(queue.submit(event.clone()), "queue submit must succeed");
    drop(queue);
    handle.await.expect("join").expect("drain ok");
    assert!(
        ran_off_worker.load(std::sync::atomic::Ordering::SeqCst),
        "drainer MUST execute blocking sink inside tokio::task::spawn_blocking"
    );

    // 3. Prove `DeferredAuditJournal::truncate` blocks on the cross-process spool lock.
    let spool_lock_path = deferred_audit_spool_path(&db_path).join(".lock");
    let ext_lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&spool_lock_path)
        .expect("open spool .lock");
    fs2::FileExt::lock_exclusive(&ext_lock).expect("lock spool externally");

    let j_clone = Arc::clone(&journal);
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_clone = Arc::clone(&done);
    let trunc_thread = std::thread::spawn(move || {
        j_clone.truncate().expect("truncate after lock release");
        done_clone.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    std::thread::sleep(Duration::from_millis(60));
    assert!(
        !done.load(std::sync::atomic::Ordering::SeqCst),
        "truncate() MUST wait for exclusive spool lock"
    );
    fs2::FileExt::unlock(&ext_lock).expect("unlock spool");
    trunc_thread.join().expect("join truncate thread");
    assert!(done.load(std::sync::atomic::Ordering::SeqCst));
}

/// `STD1-P1-6` (SQLite): `db::gc` and `db::size_gc` MUST fail closed (skip
/// eviction) when `fold_recall_accesses` fails, and fold before evaluating
/// `size_gc` victims.
#[test]
fn std1_p1_6_sqlite_gc_and_size_gc_fail_closed_on_fold_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("gc-fold.db");
    let conn = db::open(&db_path).expect("open db");

    // Seed an already-expired short-tier memory.
    let mut mem = make_memory(
        "mem-expired",
        "ns/gc",
        "expired-hot",
        "important payload",
        Tier::Short,
    );
    mem.expires_at = Some((Utc::now() - chrono::Duration::seconds(10)).to_rfc3339());
    db::insert(&conn, &mem).expect("insert");

    // Corrupt `recall_observations` schema (table still exists, missing `folded`
    // column) so `fold_recall_accesses` fails with a real SQLite error.
    conn.execute_batch(
        "DROP TABLE recall_observations; CREATE TABLE recall_observations (broken INTEGER);",
    )
    .expect("corrupt recall_observations");

    let gc_err = db::gc(&conn, false).expect_err("gc must fail closed when fold fails");
    assert!(
        format!("{gc_err:#}").contains("recall-access fold failed"),
        "unexpected gc error: {gc_err:#}"
    );
    assert!(
        db::get(&conn, "mem-expired").expect("get").is_some(),
        "gc must NOT evict any row when fold fails"
    );

    let size_err = db::size_gc(&conn, "ns/gc", 1, false)
        .expect_err("size_gc must fail closed when fold fails");
    assert!(
        format!("{size_err:#}").contains("recall-access fold failed"),
        "unexpected size_gc error: {size_err:#}"
    );
    assert!(
        db::get(&conn, "mem-expired").expect("get").is_some(),
        "size_gc must NOT evict any row when fold fails"
    );

    // Maintenance tick must also skip eviction without panicking when fold fails.
    ai_memory::daemon_runtime::sqlite_gc_tick(&conn, &ResolvedTtl::default(), false, None);
    assert!(
        db::get(&conn, "mem-expired").expect("get").is_some(),
        "sqlite_gc_tick must NOT evict when fold fails"
    );
}

/// `DR-P1-2` + `DR-P1-4`:
/// 1. `restore` moves `<db>.deferred-audit.journal` and `.spool/` aside into
///    the rollback set before publishing so dead-timeline refusals never replay.
/// 2. `restore` runs `fts_integrity_check` on the staged SQLite snapshot and
///    refuses snapshots with a corrupted `memories_fts` index without touching
///    the live DB.
#[test]
fn dr_p1_2_moves_deferred_audit_aside_and_dr_p1_4_refuses_corrupt_fts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let live_db = dir.path().join("live.db");
    let backup_dir = dir.path().join("backups");
    {
        let conn = db::open(&live_db).expect("open live");
        let mem = make_memory(
            "mem-1",
            "ns/dr",
            "healthy-title",
            "healthy body",
            Tier::Long,
        );
        db::insert(&conn, &mem).expect("insert");
    }

    // Take a clean backup.
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    run_backup(
        &live_db,
        &BackupArgs {
            to: backup_dir.clone(),
            keep: 0,
            store_url: None,
        },
        false,
        &mut out,
    )
    .expect("run_backup");

    let snap_path = std::fs::read_dir(&backup_dir)
        .expect("read backup dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "db"))
        .expect("snapshot .db");

    // DR-P1-4 (byte-identity check): running `open_staged_for_fts_integrity_check`
    // + `fts_integrity_check` against a staged snapshot MUST leave its bytes
    // SHA-256 bit-for-bit identical (zero WAL header / page-1 mutation).
    {
        use sha2::{Digest as _, Sha256};

        let staged_copy = dir.path().join("staged-byte-identity.db");
        std::fs::copy(&snap_path, &staged_copy).expect("copy staged snap");
        let before_sha = Sha256::digest(std::fs::read(&staged_copy).expect("read before"));
        {
            let conn = db::open_staged_for_fts_integrity_check(&staged_copy)
                .expect("open_staged_for_fts_integrity_check");
            db::fts_integrity_check(&conn).expect("fts_integrity_check passes on healthy snap");
        }
        let after_sha = Sha256::digest(std::fs::read(&staged_copy).expect("read after"));
        assert_eq!(
            before_sha.as_slice(),
            after_sha.as_slice(),
            "DR-P1-4: staged FTS integrity check MUST leave snapshot bytes SHA-256 identical"
        );
    }

    // DR-P1-4: corrupt `memories_fts` in a copy of the snapshot so PRAGMA
    // integrity_check passes while FTS5 integrity-check FAILS.
    let bad_snap = dir.path().join("corrupt-fts.db");
    std::fs::copy(&snap_path, &bad_snap).expect("copy snap");
    {
        let c = db::open(&bad_snap).expect("open bad snap");
        // Drop triggers and delete FTS shadow content so memories and memories_fts diverge.
        c.execute_batch(
            "DROP TRIGGER IF EXISTS memories_ad;
             DELETE FROM memories_fts_docsize;",
        )
        .expect("corrupt fts shadow table");
    }
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    let fts_err = run_restore(
        &live_db,
        &RestoreArgs {
            from: bad_snap,
            snapshot: None,
            latest: false,
            skip_verify: true,
            allow_unsigned_manifest: false,
            store_url: None,
            yes: true,
        },
        false,
        &mut out,
    )
    .expect_err("restore must refuse snapshot with corrupted memories_fts");
    let fts_msg = format!("{fts_err:#}");
    assert!(
        fts_msg.contains("FTS5 integrity check"),
        "expected FTS5 integrity check refusal, got: {fts_msg}"
    );

    // DR-P1-2: plant `<live_db>.deferred-audit.journal` and `.spool/` beside live_db,
    // restore the clean snapshot, and verify BOTH were moved into the rollback set.
    let journal_path = deferred_audit_journal_path(&live_db);
    let spool_path = deferred_audit_spool_path(&live_db);
    std::fs::write(&journal_path, b"dead-timeline-journal").expect("write journal");
    std::fs::create_dir_all(&spool_path).expect("create spool");
    std::fs::write(
        spool_path.join("00000000000000000001-dead.event"),
        b"dead-spool",
    )
    .expect("write spool event");

    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    run_restore(
        &live_db,
        &RestoreArgs {
            from: snap_path,
            snapshot: None,
            latest: false,
            skip_verify: true,
            allow_unsigned_manifest: false,
            store_url: None,
            yes: true,
        },
        false,
        &mut out,
    )
    .expect("clean restore succeeds");

    assert!(
        !journal_path.exists(),
        "deferred-audit journal must be moved away from restored DB"
    );
    assert!(
        !spool_path.exists(),
        "deferred-audit spool dir must be moved away from restored DB"
    );
    let moved_journal = std::fs::read_dir(dir.path())
        .expect("read dir")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .any(|n| n.contains(".pre-restore-") && n.ends_with(".deferred-audit.journal"));
    let moved_spool = std::fs::read_dir(dir.path())
        .expect("read dir")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .any(|n| n.contains(".pre-restore-") && n.ends_with(".deferred-audit.journal.spool"));
    assert!(moved_journal, "journal must be preserved in rollback set");
    assert!(moved_spool, "spool dir must be preserved in rollback set");
}

/// `DR-P1-1`: `stage_private_file` keeps `NoFollowStage` unpublished until
/// `sync_and_publish`, cleaning up on drop without ever exposing partial files.
#[cfg(feature = "sal")]
#[test]
fn dr_p1_1_staged_private_file_unpublished_until_sync_and_publish() {
    use ai_memory::store::native_backup::stage_private_file;

    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("dump.pgdata");

    // Drop without publishing -> destination must never appear.
    {
        let mut staged = stage_private_file(&dest).expect("stage");
        staged.write_all(b"partial-in-flight").expect("write");
        assert!(
            !dest.exists(),
            "destination must NOT exist while dump is still staged"
        );
    }
    assert!(
        !dest.exists(),
        "destination must remain absent when staged dump is dropped"
    );

    // Sync and publish -> destination appears atomically with exact bytes.
    let mut staged = stage_private_file(&dest).expect("stage 2");
    staged.write_all(b"complete-dump-bytes").expect("write 2");
    let _published = staged.sync_and_publish().expect("sync_and_publish");
    assert_eq!(std::fs::read(&dest).expect("read"), b"complete-dump-bytes");
}

/// `SRE-P1-2`: per-route HTTP RED metrics (`MatchedPath`), `http_timeouts_total`,
/// `PgPoolCollector`, and honest `monitoring::status` (`healthy` vs `degraded`).
#[tokio::test]
async fn sre_p1_2_http_red_metrics_pg_pool_collector_and_honest_monitoring_status() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("sre.db");
    let conn = db::open(&db_path).expect("open db");
    let db_handle: Db = Arc::new(Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn ai_memory::store::MemoryStore> = Arc::new(
        ai_memory::store::sqlite::SqliteStore::open(db_path.clone()).expect("open sqlite store"),
    );

    let monitor_key = "MONITOR_SECRET_W2B";
    let monitor_id = "ai:monitor-w2b";
    let enrolled = Arc::new(
        EnrolledAgentKeys::from_map(
            [(api_key_sha256_hex(monitor_key), monitor_id.to_owned())]
                .into_iter()
                .collect(),
        )
        .with_monitoring(
            MonitoringConfig {
                agent_ids: vec![monitor_id.to_owned()],
                peer_ids: Vec::new(),
            },
            true,
        ),
    );
    let app = AppState {
        db: db_handle,
        resolved_ttl: Arc::new(ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: Duration::from_secs(30),
        replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(Vec::new()),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::clone(&enrolled),
        http_identity_mode: ai_memory::config::HttpIdentityMode::Off,
    };
    let auth = ApiKeyState {
        key: Some("SHARED_KEY_W2B".to_owned()),
        enrolled_agent_keys: Arc::clone(&enrolled),
        identity_mode: ai_memory::config::HttpIdentityMode::Off,
        ..Default::default()
    };
    let router = ai_memory::build_router_with_timeout(auth, app, Duration::from_secs(5));

    // Hit parameterized route `/api/v1/memories/{id}` with a concrete ID.
    let concrete_id = "secret-unique-id-99999";
    let req = Request::builder()
        .uri(format!("/api/v1/memories/{concrete_id}"))
        .method("GET")
        .header(ai_memory::HEADER_API_KEY, "SHARED_KEY_W2B")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Prometheus `/metrics` must record the bounded MatchedPath template, NEVER the concrete ID.
    let rendered = ai_memory::metrics::render();
    assert!(
        rendered.contains(
            "ai_memory_http_requests_total{method=\"GET\",route=\"/api/v1/memories/{id}\",status=\"404\"}"
        ),
        "missing MatchedPath RED counter in /metrics:\n{rendered}"
    );
    assert!(
        rendered.contains(
            "ai_memory_http_request_duration_seconds_count{method=\"GET\",route=\"/api/v1/memories/{id}\"}"
        ),
        "missing MatchedPath RED histogram in /metrics:\n{rendered}"
    );
    assert!(
        !rendered.contains(concrete_id),
        "raw concrete ID must NEVER leak into Prometheus route label"
    );

    // Timeout counter increments and renders on `/api/v1/monitoring/metrics`.
    let before_to = ai_memory::metrics::registry().http_timeouts_total.get();
    ai_memory::metrics::record_http_timeout();
    assert_eq!(
        ai_memory::metrics::registry().http_timeouts_total.get(),
        before_to + 1
    );

    // PgPoolCollector emits gauges when an observer is registered, and omits them after drop.
    let observer: Arc<PgPoolObserverFn> = Arc::new(|| PgPoolSnapshot {
        total: 6,
        idle: 2,
        max_connections: 16,
    });
    RuntimeContext::global().register_pg_pool_observer(&observer);
    let mon_metrics_req = Request::builder()
        .uri(METRICS_PATH)
        .method("GET")
        .header(ai_memory::HEADER_API_KEY, monitor_key)
        .body(Body::empty())
        .unwrap();
    let mon_resp = router.clone().oneshot(mon_metrics_req).await.unwrap();
    assert_eq!(mon_resp.status(), StatusCode::OK);
    let mon_body = String::from_utf8(
        axum::body::to_bytes(mon_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        mon_body.contains("ai_memory_pg_pool_connections_total 6"),
        "{mon_body}"
    );
    assert!(
        mon_body.contains("ai_memory_pg_pool_connections_idle 2"),
        "{mon_body}"
    );
    assert!(
        mon_body.contains("ai_memory_pg_pool_connections_active 4"),
        "{mon_body}"
    );
    assert!(
        mon_body.contains("ai_memory_pg_pool_max_connections 16"),
        "{mon_body}"
    );
    assert!(
        mon_body.contains("ai_memory_http_timeouts_total"),
        "{mon_body}"
    );
    drop(observer);
    assert!(
        !ai_memory::metrics::render().contains("ai_memory_pg_pool_connections_total"),
        "PgPoolCollector must omit series once PostgresStore/observer drops"
    );

    // Monitoring status: healthy when clean, degraded when a real degraded signal is active.
    let status_req = Request::builder()
        .uri(STATUS_PATH)
        .method("GET")
        .header(ai_memory::HEADER_API_KEY, monitor_key)
        .body(Body::empty())
        .unwrap();
    let s_resp = router.clone().oneshot(status_req).await.unwrap();
    assert_eq!(s_resp.status(), StatusCode::OK);
    let s_val: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(s_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        s_val["status"], "healthy",
        "clean status must be healthy: {s_val}"
    );

    // Flip swarm_guard_state to tripped (2) -> status MUST report "degraded".
    let prev_swarm = ai_memory::metrics::registry().swarm_guard_state.get();
    ai_memory::metrics::registry().swarm_guard_state.set(2);
    let deg_req = Request::builder()
        .uri(STATUS_PATH)
        .method("GET")
        .header(ai_memory::HEADER_API_KEY, monitor_key)
        .body(Body::empty())
        .unwrap();
    let d_resp = router.oneshot(deg_req).await.unwrap();
    ai_memory::metrics::registry()
        .swarm_guard_state
        .set(prev_swarm);
    assert_eq!(d_resp.status(), StatusCode::OK);
    let d_val: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(d_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        d_val["status"], "degraded",
        "active swarm guard must degrade status: {d_val}"
    );
    let reasons = d_val["reasons"].as_array().expect("reasons array");
    assert!(
        reasons.iter().any(|r| r == "swarm_guard_active"),
        "reasons must name swarm_guard_active: {d_val}"
    );
}
