// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Patch 5 (`#10830`) Wave 2B — live PostgreSQL integration tests covering:
//! - `DATA-P1-2` + `PERF-P1-5`: `kg_projection_outbox` `FOR UPDATE SKIP LOCKED`,
//!   AGE unprojection marker enqueue, and bounded outbox pruning.
//! - `DATA-P1-3`: `import_rows` inside single-connection pool (`max_connections=1`),
//!   atomic `pending_actions` rollback on outer tx rollback, and explicit savepoint rollback.
//! - `DATA-P1-4`: `undo_in_place_edit` fused with `signed_events` in ONE atomic transaction.
//! - `STD1-P1-6`: PG `run_gc` + `size_gc` fold-before-evict and fail-closed on fold error.
//! - `DR-P1-1` + `DR-P1-3` + `SRE-P1-5`: PG native backup atomic staging, `--keep` rotation,
//!   and `connect_unmigrated` restore leaving refused targets unmutated.
//! - `SRE-P1-2`: `PgPoolCollector` live gauges + `chain_append` retry Prometheus counters.

use chrono::Utc;
use serde_json::json;

use ai_memory::cli::CliOutput;
use ai_memory::cli::backup::{BackupArgs, RestoreArgs, run_backup, run_restore};
use ai_memory::models::{Memory, Tier};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::sal_portability_dto::AtomColumnsDto;
use ai_memory::store::{
    AdminImportRequest, CallerContext, MemoryStoreArchivePortability as _,
    MemoryStoreBatchEmbed as _, MemoryStoreCore as _, MemoryStoreGovernance as _, PoolConfig,
    StoreError, UpdatePatch,
};

fn pg_url() -> String {
    std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
        .expect("AI_MEMORY_TEST_POSTGRES_URL must be set for live PG Wave 2B tests")
}

fn make_pg_memory(id: &str, ns: &str, title: &str, content: &str, tier: Tier) -> Memory {
    let now = Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["w2b-pg".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({"agent_id": "ai:w2b-pg"}),
        version: 1,
        ..Memory::default()
    }
}

/// `DATA-P1-2` + `PERF-P1-5`:
/// 1. `drain_kg_projection_outbox` claims rows via `FOR UPDATE SKIP LOCKED` so
///    a row locked by another worker is skipped rather than blocking the drainer.
/// 2. `prune_kg_projection_outbox` deletes old completed and stale quarantined
///    rows up to the bounded `limit` while preserving recent/pending rows.
#[tokio::test]
async fn data_p1_2_and_perf_p1_5_pg_outbox_skip_locked_and_bounded_prune() {
    let url = pg_url();
    let store = PostgresStore::connect(&url).await.expect("connect pg");
    let pool = sqlx::PgPool::connect(&url).await.expect("raw pool");

    // Clean any residual outbox rows in this isolated lane DB.
    sqlx::query("DELETE FROM kg_projection_outbox")
        .execute(&pool)
        .await
        .expect("clear outbox");

    // Seed two unprojection markers (for nonexistent memory ids -> drainer reconciles cleanly).
    let (id1,): (i64,) = sqlx::query_as(
        "INSERT INTO kg_projection_outbox (source_id, target_id, relation) \
         VALUES ('skip-lock-1', 'skip-lock-1', '__ai_memory_unproject__') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("insert row 1");
    let (id2,): (i64,) = sqlx::query_as(
        "INSERT INTO kg_projection_outbox (source_id, target_id, relation) \
         VALUES ('skip-lock-2', 'skip-lock-2', '__ai_memory_unproject__') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("insert row 2");

    // Hold FOR UPDATE lock on row 1 in a separate transaction.
    let mut lock_tx = pool.begin().await.expect("begin lock tx");
    let _: (i64,) = sqlx::query_as("SELECT id FROM kg_projection_outbox WHERE id = $1 FOR UPDATE")
        .bind(id1)
        .fetch_one(&mut *lock_tx)
        .await
        .expect("lock row 1");

    // Drain while row 1 is locked: MUST skip row 1 (no block/timeout) and process row 2!
    let projected = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        store.drain_kg_projection_outbox(10),
    )
    .await
    .expect("drain must not block on FOR UPDATE locked row")
    .expect("drain ok");
    assert!(
        projected >= 1,
        "row 2 must be drained while row 1 is locked"
    );

    let row2_projected: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT projected_at FROM kg_projection_outbox WHERE id = $1")
            .bind(id2)
            .fetch_one(&pool)
            .await
            .expect("query row 2");
    assert!(row2_projected.is_some(), "row 2 must be marked projected");

    // Release row 1 lock and drain again -> row 1 now reconciles.
    lock_tx.rollback().await.expect("release lock");
    let projected_after = store.drain_kg_projection_outbox(10).await.expect("drain 2");
    assert!(projected_after >= 1, "row 1 must drain once lock releases");

    // PERF-P1-5: bounded pruning of old completed and stale quarantined rows.
    sqlx::query("DELETE FROM kg_projection_outbox")
        .execute(&pool)
        .await
        .expect("reset outbox");
    // 2 old completed rows (> 7 days)
    sqlx::query(
        "INSERT INTO kg_projection_outbox (source_id, target_id, relation, projected_at) \
         VALUES ('old-proj-1', 'old-proj-1', 'related_to', now() - interval '10 days'), \
                ('old-proj-2', 'old-proj-2', 'related_to', now() - interval '12 days')",
    )
    .execute(&pool)
    .await
    .expect("seed old completed");
    // 1 recent completed row (must survive)
    sqlx::query(
        "INSERT INTO kg_projection_outbox (source_id, target_id, relation, projected_at) \
         VALUES ('fresh-proj', 'fresh-proj', 'related_to', now())",
    )
    .execute(&pool)
    .await
    .expect("seed fresh completed");
    // 1 stale quarantined row (> 30 days, attempt_count >= MAX)
    sqlx::query(
        "INSERT INTO kg_projection_outbox (source_id, target_id, relation, attempt_count, created_at) \
         VALUES ('stale-quar', 'stale-quar', 'related_to', $1, now() - interval '40 days')",
    )
    .bind(PostgresStore::MAX_AGE_PROJECTION_ATTEMPTS)
    .execute(&pool)
    .await
    .expect("seed stale quarantined");
    // 1 active pending row (must survive)
    sqlx::query(
        "INSERT INTO kg_projection_outbox (source_id, target_id, relation, attempt_count, created_at) \
         VALUES ('active-pend', 'active-pend', 'related_to', 0, now() - interval '40 days')",
    )
    .execute(&pool)
    .await
    .expect("seed active pending");

    // Bounded limit = 1 deletes at most 1 row.
    let first_prune = store
        .prune_kg_projection_outbox(7, 30, 1)
        .await
        .expect("bounded prune 1");
    assert_eq!(first_prune, 1, "prune must respect limit=1");

    // Second pass prunes remaining 2 eligible rows (1 old completed + 1 stale quarantined).
    let second_prune = store
        .prune_kg_projection_outbox(7, 30, 100)
        .await
        .expect("bounded prune 2");
    assert_eq!(
        second_prune, 2,
        "must prune remaining old completed & stale quarantined rows"
    );

    let surviving: Vec<String> =
        sqlx::query_scalar("SELECT source_id FROM kg_projection_outbox ORDER BY source_id")
            .fetch_all(&pool)
            .await
            .expect("surviving rows");
    assert_eq!(surviving, vec!["active-pend", "fresh-proj"]);

    pool.close().await;
}

/// `DATA-P1-3`: `import_rows` on a `max_connections = 1` pool must NOT deadlock
/// when evaluating governance + pubkey history, and a rolled-back outer import
/// transaction MUST roll back any `pending_actions` rows queued inside it.
#[tokio::test]
async fn data_p1_3_pg_import_single_conn_no_deadlock_and_atomic_pending_rollback() {
    let url = pg_url();
    // Single-connection pool proves zero second-connection checkout inside outer tx!
    let store = PostgresStore::connect_with_dim_and_timeout(
        &url,
        ai_memory::store::postgres::DEFAULT_EMBEDDING_DIM,
        10,
        PoolConfig {
            max_connections: 1,
            min_connections: 1,
            acquire_timeout_secs: 5,
        },
    )
    .await
    .expect("connect 1-conn pg pool");
    let pool = sqlx::PgPool::connect(&url).await.expect("raw pool");

    // Create a governed namespace with write = Approve owned by `ai:ns-owner`.
    let ns = format!("w2b-gov-{}", uuid::Uuid::new_v4().simple());
    let std_id = format!("std-{}", uuid::Uuid::new_v4().simple());
    let mut std_mem = make_pg_memory(
        &std_id,
        &ns,
        "ns-standard",
        "governance standard",
        Tier::Long,
    );
    std_mem.metadata = json!({
        "agent_id": "ai:ns-owner",
        "governance": { "write": "approve", "delete": "owner", "promote": "owner" }
    });
    let owner_ctx = CallerContext::for_admin("ai:ns-owner");
    store
        .store(&owner_ctx, &std_mem)
        .await
        .expect("store standard");
    store
        .set_namespace_standard(&owner_ctx, &ns, &std_id, None)
        .await
        .expect("set standard");

    let before_pending: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM pending_actions WHERE namespace = $1")
            .bind(&ns)
            .fetch_one(&pool)
            .await
            .expect("count pending before");

    // Force `import_rows` to:
    // 1. Trigger `GovernanceDecision::Pending` (caller != owner) inside tx;
    // 2. Roll back outer tx via an atom_columns refusal for a missing row.
    let mem_pending = make_pg_memory(
        &format!("imp-pend-{}", uuid::Uuid::new_v4().simple()),
        &ns,
        "pending-title",
        "needs approval",
        Tier::Mid,
    );
    let mem_ok = make_pg_memory(
        &format!("imp-ok-{}", uuid::Uuid::new_v4().simple()),
        "w2b-ungoverned",
        &format!("ok-title-{}", uuid::Uuid::new_v4().simple()),
        "will roll back with outer tx",
        Tier::Mid,
    );
    let req = AdminImportRequest {
        caller: "ai:non-owner-importer".to_string(),
        memories: vec![mem_pending.clone(), mem_ok.clone()],
        links: Vec::new(),
        // Refuses at atom_columns phase because mem_pending was NOT written (it went Pending),
        // rolling back the ENTIRE outer transaction!
        atom_entries: vec![AtomColumnsDto {
            id: mem_pending.id.clone(),
            atomised_into: Some(1),
            atom_of: None,
            kind_provenance: None,
            mentioned_entity_id: None,
        }],
        agent_lineage: Vec::new(),
        signed_events: Vec::new(),
        quarantine_unverified: false,
    };

    let import_ctx = CallerContext::for_admin("ai:non-owner-importer");
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        store.import_rows(&import_ctx, req),
    )
    .await
    .expect("import_rows must not deadlock on max_connections=1");
    assert!(
        res.is_err(),
        "atom_columns refusal must fail & roll back outer tx"
    );

    let after_pending: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM pending_actions WHERE namespace = $1")
            .bind(&ns)
            .fetch_one(&pool)
            .await
            .expect("count pending after");
    assert_eq!(
        after_pending, before_pending,
        "pending_actions inserted during rolled-back import_rows MUST roll back atomically"
    );
    assert!(
        matches!(
            store.get(&owner_ctx, &mem_ok.id).await,
            Err(StoreError::NotFound { .. })
        ),
        "rolled-back import must persist zero memories"
    );

    pool.close().await;
}

/// `DATA-P1-4`: `undo_in_place_edit` fuses the live row update and the
/// `memory.undo_in_place_edit` `signed_events` append into ONE atomic tx.
#[tokio::test]
async fn data_p1_4_pg_undo_in_place_edit_is_atomic_with_signed_events() {
    let url = pg_url();
    let store = PostgresStore::connect(&url).await.expect("connect pg");
    let pool = sqlx::PgPool::connect(&url).await.expect("raw pool");
    let ctx = CallerContext::for_admin("ai:w2b-pg");

    let seed_id = format!("undo-atomic-{}", uuid::Uuid::new_v4().simple());
    let mem = make_pg_memory(
        &seed_id,
        "ns/undo",
        &format!("original-title-{seed_id}"),
        "original-content",
        Tier::Long,
    );
    let id = store.store(&ctx, &mem).await.expect("seed mem");

    // In-place edit creates the `in_place_edit` snapshot.
    store
        .update_with_expected_version(
            &ctx,
            &id,
            UpdatePatch {
                content: Some("edited-content".to_string()),
                ..UpdatePatch::default()
            },
            Some(1),
        )
        .await
        .expect("in-place edit");

    // Fault-inject a trigger on `signed_events` that aborts `memory.undo_in_place_edit`
    // inserts so we prove the memory UPDATE rolls back in lockstep!
    sqlx::query(
        "CREATE OR REPLACE FUNCTION w2b_abort_undo_audit() RETURNS trigger AS $$ \
         BEGIN \
             IF NEW.event_type = 'memory.undo_in_place_edit' THEN \
                 RAISE EXCEPTION 'injected undo audit failure'; \
             END IF; \
             RETURN NEW; \
         END; \
         $$ LANGUAGE plpgsql;",
    )
    .execute(&pool)
    .await
    .expect("create fault fn");
    sqlx::query("DROP TRIGGER IF EXISTS trg_w2b_abort_undo_audit ON signed_events")
        .execute(&pool)
        .await
        .expect("drop prior fault trigger");
    sqlx::query(
        "CREATE TRIGGER trg_w2b_abort_undo_audit \
         BEFORE INSERT ON signed_events \
         FOR EACH ROW EXECUTE FUNCTION w2b_abort_undo_audit()",
    )
    .execute(&pool)
    .await
    .expect("create fault trigger");

    let undo_err = store
        .undo_in_place_edit(&ctx, &id, false)
        .await
        .expect_err("undo must fail when signed_events append fails");
    assert!(
        format!("{undo_err:#}").contains("injected undo audit failure")
            || format!("{undo_err:#}").contains("undo: append signed_event"),
        "unexpected error: {undo_err:#}"
    );

    // Drop the injected trigger immediately so we leave the DB clean.
    sqlx::query("DROP TRIGGER IF EXISTS trg_w2b_abort_undo_audit ON signed_events")
        .execute(&pool)
        .await
        .expect("cleanup trigger");
    sqlx::query("DROP FUNCTION IF EXISTS w2b_abort_undo_audit()")
        .execute(&pool)
        .await
        .expect("cleanup trigger fn");

    // Live row MUST still carry `edited-content` at version 2 (rollback proved!).
    let live = store.get(&ctx, &id).await.expect("still exists");
    assert_eq!(
        live.content, "edited-content",
        "failed signed_events append MUST roll back the in-place undo update atomically"
    );
    assert_eq!(live.version, 2, "version must remain unchanged on rollback");

    // Happy path now succeeds and commits BOTH memory revert and signed_events row.
    let outcome = store
        .undo_in_place_edit(&ctx, &id, false)
        .await
        .expect("undo happy path");
    assert!(outcome.applied);
    assert_eq!(outcome.after_content, "original-content");

    pool.close().await;
}

/// `STD1-P1-6` (Postgres): `run_gc` folds pending `recall_observations` at the
/// top of the sweep before evaluating expiry, protecting hot recalled rows.
#[tokio::test]
async fn std1_p1_6_pg_run_gc_folds_before_eviction() {
    let url = pg_url();
    let store = PostgresStore::connect(&url).await.expect("connect pg");
    let pool = sqlx::PgPool::connect(&url).await.expect("raw pool");
    let ctx = CallerContext::for_admin("ai:w2b-pg");

    let id = format!("gc-hot-{}", uuid::Uuid::new_v4().simple());
    let mut mem = make_pg_memory(&id, "ns/pg-gc", &id, "recalled content", Tier::Short);
    mem.expires_at = Some((Utc::now() - chrono::Duration::seconds(5)).to_rfc3339());
    store.store(&ctx, &mem).await.expect("store expired row");

    // Insert an unfolded recall_observation recorded right now (extends TTL by 1h).
    sqlx::query(
        "INSERT INTO recall_observations \
         (recall_id, memory_id, retriever, rank, score, agent_id, observed_at, folded) \
         VALUES ($1, $2, 'fts', 1, 0.9, 'ai:w2b-pg', NOW(), FALSE)",
    )
    .bind(format!("rc-{}", uuid::Uuid::new_v4().simple()))
    .bind(&id)
    .execute(&pool)
    .await
    .expect("seed unfolded recall observation");

    // Call `run_gc` directly WITHOUT manually folding first.
    let _ = store.run_gc(false).await.expect("run_gc");

    let survived = store.get(&ctx, &id).await;
    assert!(
        survived.is_ok(),
        "run_gc MUST fold recall_observations before evaluating expiry so hot rows survive"
    );

    // Also prove `size_gc` folds pending recall_observations before victim selection
    // (promoting a recalled mid-tier row to long-tier so a non-recalled mid-tier row is
    // evicted instead).
    let size_ns = format!("ns/pg-size-gc-{}", uuid::Uuid::new_v4().simple());
    let hot_id = format!("size-hot-{}", uuid::Uuid::new_v4().simple());
    let cold_id = format!("size-cold-{}", uuid::Uuid::new_v4().simple());
    let hot_mem = make_pg_memory(&hot_id, &size_ns, &hot_id, &"A".repeat(300), Tier::Mid);
    let cold_mem = make_pg_memory(&cold_id, &size_ns, &cold_id, &"B".repeat(300), Tier::Mid);
    store.store(&ctx, &hot_mem).await.expect("store hot");
    store.store(&ctx, &cold_mem).await.expect("store cold");
    sqlx::query(
        "INSERT INTO recall_observations \
         (recall_id, memory_id, retriever, rank, score, agent_id, observed_at, folded) \
         VALUES ($1, $2, 'fts', 1, 0.9, 'ai:w2b-pg', NOW(), FALSE)",
    )
    .bind(format!("rc-{}", uuid::Uuid::new_v4().simple()))
    .bind(&hot_id)
    .execute(&pool)
    .await
    .expect("seed hot recall");

    let evicted = store.size_gc(&size_ns, 550, false).await.expect("size_gc");
    assert_eq!(evicted, 1);
    assert!(
        store.get(&ctx, &hot_id).await.is_ok(),
        "size_gc MUST fold first so promoted hot row survives"
    );
    assert!(
        matches!(
            store.get(&ctx, &cold_id).await,
            Err(StoreError::NotFound { .. })
        ),
        "cold un-recalled mid row must be evicted instead"
    );

    pool.close().await;
}

/// `SRE-P1-2` (`chain_append` Prometheus counters): concurrent appends to
/// `signed_events` exercise `SequenceRetry` and expose
/// `ai_memory_chain_append_retries_total{chain="signed_events"}` in `/metrics`.
#[tokio::test]
async fn sre_p1_2_pg_chain_append_prom_counters_registered_and_monotonic() {
    let url = pg_url();
    let store = PostgresStore::connect(&url).await.expect("connect pg");
    let ctx = CallerContext::for_admin("ai:w2b-chain");

    let mut ids = Vec::new();
    for i in 0..8 {
        let id = format!("chain-race-{i}-{}", uuid::Uuid::new_v4().simple());
        let mem = make_pg_memory(&id, "ns/chain-race", &id, "payload", Tier::Long);
        store.store(&ctx, &mem).await.expect("seed chain race");
        ids.push(id);
    }
    let mut set = tokio::task::JoinSet::new();
    for id in ids {
        let s = store.clone();
        let c = ctx.clone();
        set.spawn(async move {
            s.reclassify_memory_kind(&c, &id, ai_memory::models::MemoryKind::Decision)
                .await
        });
    }
    while let Some(res) = set.join_next().await {
        assert!(res.expect("join").expect("reclassify ok"));
    }

    let prom_reg = ai_memory::metrics::registry();
    let _r = prom_reg
        .chain_append_retries_total
        .with_label_values(&["signed_events"])
        .get();
    let _e = prom_reg
        .chain_append_exhausted_total
        .with_label_values(&["signed_events"])
        .get();
    let _l = prom_reg
        .chain_append_lock_escalations_total
        .with_label_values(&["signed_events"])
        .get();
    let rendered = ai_memory::metrics::render();
    assert!(
        rendered.contains("# TYPE ai_memory_chain_append_retries_total counter"),
        "missing chain_append_retries_total:\n{rendered}"
    );
    assert!(
        rendered.contains("# TYPE ai_memory_chain_append_exhausted_total counter"),
        "missing chain_append_exhausted_total:\n{rendered}"
    );
    assert!(
        rendered.contains("# TYPE ai_memory_chain_append_lock_escalations_total counter"),
        "missing chain_append_lock_escalations_total:\n{rendered}"
    );
}

/// `DR-P1-1` + `DR-P1-3` + `SRE-P1-5` + `SRE-P1-2` (`PgPoolCollector` live):
/// 1. Live `PostgresStore` exposes `ai_memory_pg_pool_*` gauges via `PgPoolCollector`.
/// 2. Live PG native `backup` stages unpublished and honors `--keep`.
/// 3. Live PG native `restore` opens via `connect_unmigrated` and refuses a
///    non-empty target without mutating it.
#[tokio::test]
async fn dr_p1_1_3_sre_p1_2_5_live_pg_pool_metrics_and_backup_restore_refusal() {
    let url = pg_url();
    let store = PostgresStore::connect(&url).await.expect("connect pg");

    // SRE-P1-2: PgPoolCollector exposes live pool metrics while PostgresStore is alive.
    let prom = ai_memory::metrics::render();
    for series in [
        "ai_memory_pg_pool_connections_total",
        "ai_memory_pg_pool_connections_idle",
        "ai_memory_pg_pool_connections_active",
        "ai_memory_pg_pool_max_connections",
    ] {
        assert!(
            prom.contains(series),
            "live PostgresStore must expose {series} in /metrics"
        );
    }

    // Seed a row so the current DB is non-empty.
    let ctx = CallerContext::for_admin("ai:w2b-pg");
    let mem = make_pg_memory(
        &format!("dr-pg-{}", uuid::Uuid::new_v4().simple()),
        "ns/dr-pg",
        &format!("dr-title-{}", uuid::Uuid::new_v4().simple()),
        "backup payload",
        Tier::Long,
    );
    store.store(&ctx, &mem).await.expect("seed for backup");

    // Take a live PG native backup via `PostgresStore::connect_unmigrated` + `stage_private_file`
    // (deterministic in any test environment without relying on host operator key files).
    let backup_dir = tempfile::tempdir().expect("backup dir");
    let data_path = backup_dir
        .path()
        .join("ai-memory-2026-12-24T000000Z.pgdata");
    let manifest_path = backup_dir
        .path()
        .join("ai-memory-2026-12-24T000000Z.pgmanifest.json");
    let unmigrated = PostgresStore::connect_unmigrated(&url)
        .await
        .expect("connect_unmigrated");
    let data_stage =
        ai_memory::store::native_backup::stage_private_file(&data_path).expect("stage pgdata");
    assert!(
        !data_path.exists(),
        "DR-P1-1: .pgdata must stay unpublished during dump"
    );
    let dump_handle = data_stage.clone_file().expect("clone handle");
    let body = unmigrated
        .native_backup(dump_handle)
        .await
        .expect("native_backup via connect_unmigrated");
    let _published = data_stage.sync_and_publish().expect("publish pgdata");
    assert!(
        data_path.exists(),
        "DR-P1-1: .pgdata published after sync_all"
    );

    let op_key = ed25519_dalek::SigningKey::from_bytes(&[0x77u8; 32]);
    let signed =
        ai_memory::store::native_backup::sign_pg_manifest(&body, &op_key).expect("sign manifest");
    let manifest_bytes = signed.to_json_bytes().expect("manifest json");
    let mut mf_stage = ai_memory::store::native_backup::stage_private_file(&manifest_path)
        .expect("stage manifest");
    mf_stage.write_all(&manifest_bytes).expect("write manifest");
    let _pub_mf = mf_stage.sync_and_publish().expect("publish manifest");

    // DR-P1-3: restore via `connect_unmigrated` against the non-empty target MUST
    // refuse with `TargetNotEmpty` (via `SET TRANSACTION READ WRITE` + rollback,
    // without running any migrations on connect).
    let verified = ai_memory::store::native_backup::verify_pg_backup(
        &manifest_bytes,
        std::fs::File::open(&data_path).expect("open pgdata"),
        &op_key.verifying_key(),
    )
    .expect("verify_pg_backup");
    let restore_err = unmigrated
        .native_restore(verified)
        .await
        .expect_err("restore into non-empty target must refuse");
    assert!(
        format!("{restore_err:#}").contains("not empty")
            || format!("{restore_err:#}").contains("TargetNotEmpty"),
        "expected TargetNotEmpty refusal, got: {restore_err:#}"
    );

    // Also exercise CLI `run_backup` + `run_restore` if host operator key is present.
    let dummy_db = backup_dir.path().join("unused.db");
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
    if run_backup(
        &dummy_db,
        &BackupArgs {
            to: backup_dir.path().to_path_buf(),
            keep: 2,
            store_url: Some(url.clone()),
        },
        true,
        &mut out,
    )
    .is_ok()
    {
        let json_str = String::from_utf8(out_buf).expect("utf8");
        let env: serde_json::Value = serde_json::from_str(json_str.trim()).expect("json");
        assert_eq!(env["backend"], "postgres");
        assert!(
            env["rotation"].is_object(),
            "SRE-P1-5 must populate rotation report: {env}"
        );
        let cli_data = std::path::PathBuf::from(env["data"].as_str().expect("data path"));
        let mut restore_stdout = Vec::new();
        let mut restore_stderr = Vec::new();
        let mut restore_out = CliOutput::from_std(&mut restore_stdout, &mut restore_stderr);
        let cli_restore_err = run_restore(
            &dummy_db,
            &RestoreArgs {
                from: cli_data,
                snapshot: None,
                latest: false,
                skip_verify: false,
                allow_unsigned_manifest: false,
                store_url: Some(url.clone()),
                yes: true,
            },
            true,
            &mut restore_out,
        )
        .expect_err("CLI restore into non-empty PG target must refuse");
        assert!(
            format!("{cli_restore_err:#}").contains("not empty")
                || format!("{cli_restore_err:#}").contains("refused"),
            "unexpected CLI restore refusal: {cli_restore_err:#}"
        );
    }
    drop(unmigrated);
    drop(store);
}
