// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Patch 5 (`v1.0.5`, `#10830`) Wave 2A live PostgreSQL integration proofs.
//!
//! Runs against an ephemeral PostgreSQL+AGE+pgvector database supplied via
//! `AI_MEMORY_TEST_POSTGRES_URL` (CI v2 `ci-v2-pg` isolation). Covers:
//! - `SEC-P1-4` (PG `emit_swarm_guard_trip` -> `signed_events` + `record_stop`)
//! - `SEC-P1-5` + `PERF-P1-1` (PG `freeze_reads` SAL read funnel)
//! - `SEC-P1-7` (PG `Quarantined` + contamination -> `dequarantine` -> `Contaminated`)
//! - `STD5-P1-1` (PG core-table check, rollback check, governance posture audit,
//!   native PG deferred-audit drainer, and PG shutdown witness flush)
//! - `SRE-P1-3` (live PG `probe_live_pg_data_tier` + Check #25)
//! - `SRE-P1-4` (`PostgresStore::close()` clean pool close)

#![cfg(feature = "sal-postgres")]

#[path = "common/mod.rs"]
#[allow(unused_imports)]
mod common;

use std::sync::Arc;
use std::time::Duration;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::enterprise_federation_posture::pg_data_tier::check_data_tier;
use ai_memory::governance::agent_action::{AgentAction, Decision};
use ai_memory::governance::deferred_audit::DeferredAuditEvent;
use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
use ai_memory::handlers::record_stop_http::{init_app_record_stop_flag, refuse_if_reads_frozen};
use ai_memory::handlers::{AppState, Db, StorageBackend};
use ai_memory::models::{LifecycleState, Memory, MemoryKind};
use ai_memory::store::postgres::{PostgresStore, RECORD_STOP_REFRESH_TTL_MS};
use ai_memory::store::record_stop::SCOPE_RECORD_AND_READ_PLANE;
use ai_memory::store::{
    CallerContext, Filter, MemoryStore, MemoryStoreCore, MemoryStoreIdentity, MemoryStoreSafety,
    StoreError,
};
use ai_memory::swarm_guard::{TripReason, TripSnapshot};
use tokio::sync::{Mutex, RwLock};

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn make_memory(id: &str, ns: &str, title: &str, content: &str, agent_id: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        namespace: ns.to_string(),
        memory_kind: MemoryKind::Observation,
        title: title.to_string(),
        content: content.to_string(),
        metadata: serde_json::json!({ "agent_id": agent_id }),
        created_at: now.clone(),
        updated_at: now,
        ..Memory::default()
    }
}

#[tokio::test]
async fn pg_sec_p1_4_swarm_guard_emits_signed_event_and_engages_record_stop() {
    let _env_lock = ENV_LOCK.lock().await;
    let Some(env) = common::postgres_env::PostgresTestEnv::new("p5_w2a_sec_p1_4").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url()).await.expect("connect pg");

    let snap = TripSnapshot {
        namespace: "ns/pg-sg".to_string(),
        reason: TripReason::WriteBurst {
            count: 50,
            limit: 20,
        },
        root_id: Some("root-pg-1".to_string()),
        triggered_at_secs: 1_700_000_000,
        cooldown_until_secs: 1_700_000_300,
        auto_record_stop: true,
    };

    store
        .emit_swarm_guard_trip(&snap)
        .await
        .expect("emit_swarm_guard_trip on PG must succeed");

    let ctx = CallerContext::for_agent("agent-pg-sg");
    let mem = make_memory(
        "mem-pg-sg-blocked",
        "ns/pg-sg",
        "blocked",
        "should be blocked by record_stop",
        "agent-pg-sg",
    );
    let err = store
        .store(&ctx, &mem)
        .await
        .expect_err("write after auto_record_stop MUST be refused");
    assert!(
        matches!(err, StoreError::Stopped { .. }),
        "expected Stopped, got {err:?}"
    );

    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signed_events WHERE event_type = 'swarm.circuit_breaker.tripped'",
    )
    .fetch_one(store.pool())
    .await
    .expect("count swarm_guard events");
    assert!(
        count >= 1,
        "expected >= 1 swarm.circuit_breaker.tripped row in PG signed_events"
    );

    store.close().await;
}

#[tokio::test]
async fn pg_sec_p1_5_freeze_reads_blocks_sal_reads_and_recovers_on_lift() {
    let _env_lock = ENV_LOCK.lock().await;
    let Some(env) = common::postgres_env::PostgresTestEnv::new("p5_w2a_sec_p1_5").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url()).await.expect("connect pg");
    let ctx = CallerContext::for_agent("agent-pg-rf");

    let mem = make_memory(
        "mem-pg-rf-1",
        "ns/pg-rf",
        "rf title",
        "readable before freeze",
        "agent-pg-rf",
    );
    let stored_id = store.store(&ctx, &mem).await.expect("store");
    let _ = store.get(&ctx, &stored_id).await.expect("get ok");

    // Engage record_stop with freeze_reads via SCOPE_RECORD_AND_READ_PLANE!
    store
        .record_stop(&ctx, true, "operator-pg", SCOPE_RECORD_AND_READ_PLANE)
        .await
        .expect("engage freeze_reads");

    // Reads MUST now fail with StoreError::Stopped!
    let get_err = store
        .get(&ctx, &stored_id)
        .await
        .expect_err("PG get MUST fail when freeze_reads=true");
    assert!(matches!(get_err, StoreError::Stopped { .. }));

    let list_err = store
        .list(&ctx, &Filter::default())
        .await
        .expect_err("PG list MUST fail when freeze_reads=true");
    assert!(matches!(list_err, StoreError::Stopped { .. }));

    // Blocking #4 regression: PG `get_links_for_anchor` MUST also enforce freeze_reads!
    let anchor_err = store
        .get_links_for_anchor(&stored_id)
        .await
        .expect_err("PG get_links_for_anchor MUST fail when freeze_reads=true");
    assert!(matches!(anchor_err, StoreError::Stopped { .. }));

    // Blocking #1 regression: multi-replica PG read-freeze lift propagation!
    // Replica B caches frozen state; lifting on Replica A MUST propagate to
    // Replica B's `refuse_if_reads_frozen` after `RECORD_STOP_REFRESH_TTL_MS`
    // (never permanently deadlocking Replica B in 503).
    let replica_b = PostgresStore::connect(env.url())
        .await
        .expect("connect pg replica B");
    let tmp = tempfile::tempdir().expect("tempdir");
    let sidecar_path = tmp.path().join("pg_replica_b.db");
    let sidecar_conn =
        ai_memory::db::open_sidecar_skip_rollback_check(&sidecar_path).expect("open sidecar");
    let sidecar_db: Db = Arc::new(Mutex::new((
        sidecar_conn,
        sidecar_path,
        ResolvedTtl::default(),
        true,
    )));
    let enrolled = Arc::new(EnrolledAgentKeys::empty());
    let replica_b_store: Arc<dyn MemoryStore> = Arc::new(replica_b.clone());
    let replica_b_app = AppState {
        db: sidecar_db,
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
        storage_backend: StorageBackend::Postgres,
        store: replica_b_store,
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
        admin_agent_ids: Arc::new(vec!["admin-pg".to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: enrolled,
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    init_app_record_stop_flag(&replica_b_app);
    assert!(
        refuse_if_reads_frozen(&replica_b_app).await.is_some(),
        "Replica B MUST observe freeze_reads=true engaged by Replica A"
    );

    // Lift freeze on Replica A -> after refresh TTL, Replica B MUST unfreeze!
    store
        .record_stop(&ctx, false, "operator-pg", SCOPE_RECORD_AND_READ_PLANE)
        .await
        .expect("lift record_stop");
    tokio::time::sleep(Duration::from_millis(RECORD_STOP_REFRESH_TTL_MS + 150)).await;
    assert!(
        refuse_if_reads_frozen(&replica_b_app).await.is_none(),
        "Replica B MUST observe lift from Replica A (no permanent 503 deadlock)"
    );
    let _ = store.get(&ctx, &stored_id).await.expect("get after lift");
    let _ = store
        .get_links_for_anchor(&stored_id)
        .await
        .expect("get_links_for_anchor after lift");

    replica_b.close().await;
    store.close().await;
}

#[tokio::test]
async fn pg_sec_p1_7_quarantined_contaminated_transitions_to_contaminated_on_dequarantine() {
    let _env_lock = ENV_LOCK.lock().await;
    let Some(env) = common::postgres_env::PostgresTestEnv::new("p5_w2a_sec_p1_7").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url()).await.expect("connect pg");
    let ctx = CallerContext::for_agent("agent-pg-taint");

    let mut mem = make_memory(
        "mem-pg-taint-1",
        "ns/pg-taint",
        "pg taint",
        "quarantined + tainted payload",
        "agent-pg-taint",
    );
    mem.lifecycle_state = LifecycleState::Quarantined;
    ai_memory::federation::inbound_taint::mark_memory_contaminated(&mut mem, "root-pg-poison");
    assert_eq!(mem.lifecycle_state, LifecycleState::Quarantined);
    let stored_id = store.store(&ctx, &mem).await.expect("store memory");
    sqlx::query(
        "UPDATE memories SET lifecycle_state = 'quarantined', \
         metadata = jsonb_set(metadata, '{attest_level}', '\"agent_attested\"'::jsonb, true) \
         WHERE id = $1",
    )
    .bind(&stored_id)
    .execute(store.pool())
    .await
    .expect("set quarantined + agent_attested");

    let mut verified_in = mem.clone();
    verified_in.metadata["attest_level"] = serde_json::json!("agent_attested");
    let changed = store
        .dequarantine_verified(&stored_id, &verified_in)
        .await
        .expect("dequarantine_verified pg");
    assert!(changed);

    let state: String = sqlx::query_scalar("SELECT lifecycle_state FROM memories WHERE id = $1")
        .bind(&stored_id)
        .fetch_one(store.pool())
        .await
        .expect("read lifecycle_state");
    assert_eq!(
        state,
        LifecycleState::Contaminated.as_str(),
        "PG dequarantine of a contaminated row MUST transition Quarantined -> Contaminated"
    );

    // Also test operator_dequarantine path on a second Quarantined + contaminated row!
    let mut mem2 = make_memory(
        "mem-pg-taint-2",
        "ns/pg-taint",
        "pg taint op",
        "quarantined + tainted operator release",
        "agent-pg-taint",
    );
    mem2.lifecycle_state = LifecycleState::Quarantined;
    ai_memory::federation::inbound_taint::mark_memory_contaminated(&mut mem2, "root-pg-poison-2");
    let stored_id_2 = store.store(&ctx, &mem2).await.expect("store memory 2");
    sqlx::query("UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = $1")
        .bind(&stored_id_2)
        .execute(store.pool())
        .await
        .expect("set quarantined 2");
    let op_changed = store
        .operator_dequarantine(&ctx, &stored_id_2)
        .await
        .expect("operator_dequarantine pg");
    assert!(op_changed);
    let state2: String = sqlx::query_scalar("SELECT lifecycle_state FROM memories WHERE id = $1")
        .bind(&stored_id_2)
        .fetch_one(store.pool())
        .await
        .expect("read lifecycle_state 2");
    assert_eq!(
        state2,
        LifecycleState::Contaminated.as_str(),
        "PG operator_dequarantine of a contaminated row MUST transition Quarantined -> Contaminated"
    );

    store.close().await;
}

#[tokio::test]
async fn pg_std5_p1_1_and_sre_p1_3_p1_4_startup_checks_drainer_witness_and_close() {
    let _env_lock = ENV_LOCK.lock().await;
    let Some(env) = common::postgres_env::PostgresTestEnv::new("p5_w2a_std5_p1_1").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url()).await.expect("connect pg");

    // 1. Core tables check passes on freshly migrated PG DB.
    store
        .enforce_core_tables_if_required()
        .await
        .expect("core tables check must pass on migrated PG DB");

    // 2. Rollback check runs cleanly against PG signed_events.
    store
        .enforce_rollback_check_at_open()
        .await
        .expect("rollback check must succeed in default mode");

    // 3. Governance rules posture audit passes on clean table.
    store
        .audit_governance_rules_posture(false)
        .await
        .expect("governance rules posture audit must succeed");

    // 4. Native PG deferred-audit drainer writes governance.refusal into PG signed_events.
    let (queue, shutdown) = store.install_deferred_audit_drainer();
    let action = AgentAction::Bash {
        command: "rm -rf /forbidden".to_string(),
        cwd: None,
    };
    let decision = Decision::Refuse {
        rule_id: "rule-pg-1".to_string(),
        reason: "denied by test".to_string(),
    };
    let event =
        DeferredAuditEvent::from_refusal("agent-pg-da", &action, &decision).expect("refusal event");
    assert!(queue.submit(event));
    drop(queue);
    let drained = shutdown
        .close_and_flush(Duration::from_secs(5))
        .await
        .expect("flush pg deferred audit");
    assert!(drained, "pg deferred-audit drainer must drain cleanly");

    let refusal_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signed_events WHERE event_type = 'governance.refusal'",
    )
    .fetch_one(store.pool())
    .await
    .expect("count governance.refusal rows");
    assert_eq!(
        refusal_count, 1,
        "PG deferred-audit drainer MUST persist governance.refusal row in PG signed_events"
    );

    // 5. Shutdown witness flush runs cleanly (no-op when no witness key enrolled).
    store
        .force_emit_audit_head_witness()
        .await
        .expect("PG force_emit_audit_head_witness must succeed");

    // 6. SRE-P1-3: live PG data-tier probe against real TLS PG URL.
    // Ephemeral CI databases set `ALTER DATABASE ... SET synchronous_commit = off`
    // for speed, so explicitly probe with `synchronous_commit=on` (pass path)
    // AND `synchronous_commit=off` (refusal path) to verify both halves of Check #25.
    let base_url = env.url().to_string();
    let sep = if base_url.contains('?') { '&' } else { '?' };
    let dsn_sync_on = format!("{base_url}{sep}options=-c%20synchronous_commit%3Don");
    let dsn_sync_off = format!("{base_url}{sep}options=-c%20synchronous_commit%3Doff");
    let dsn_for_probe_on = dsn_sync_on.clone();
    let live_obs_on = tokio::task::spawn_blocking(move || {
        ai_memory::daemon_runtime::enterprise_posture::probe_live_pg_data_tier(&dsn_for_probe_on)
    })
    .await
    .expect("probe task join");
    assert!(
        live_obs_on.probe_error.is_none(),
        "live PG probe failed: {:?}",
        live_obs_on.probe_error
    );
    assert!(live_obs_on.vector_version.is_some());
    assert!(live_obs_on.age_version.is_some());
    let chk_on = check_data_tier(Some(&dsn_sync_on), Some(&live_obs_on));
    if dsn_sync_on.contains("sslmode=verify-full") && dsn_sync_on.contains("sslrootcert=") {
        assert!(
            chk_on.pass,
            "live PG Check #25 must pass with verify-full + sslrootcert + synchronous_commit=on; actual={}",
            chk_on.actual
        );
    }
    let dsn_for_probe_off = dsn_sync_off.clone();
    let live_obs_off = tokio::task::spawn_blocking(move || {
        ai_memory::daemon_runtime::enterprise_posture::probe_live_pg_data_tier(&dsn_for_probe_off)
    })
    .await
    .expect("probe task join");
    assert!(live_obs_off.probe_error.is_none());
    let chk_off = check_data_tier(Some(&dsn_sync_off), Some(&live_obs_off));
    assert!(
        !chk_off.pass,
        "live PG Check #25 must fail when synchronous_commit=off; actual={}",
        chk_off.actual
    );

    // 7. SRE-P1-4: PostgresStore::close() cleanly closes the pool.
    store.close().await;
    assert!(
        store.pool().is_closed(),
        "PostgresStore::close() MUST close the underlying PgPool"
    );
}

/// Blocking #6 regression (`STD5-P1-1`): after a PG store writes a witness
/// anchor into `head-anchor.log` under `AI_MEMORY_REQUIRE_ROLLBACK_CHECK=1`,
/// opening an empty local SQLite sidecar via `open_sidecar_skip_rollback_check`
/// AND reconnecting `PostgresStore::connect` against intact PG both succeed,
/// while an actual PG rollback (head sequence below anchor high-water) refuses!
#[tokio::test]
async fn pg_std5_p1_1_empty_sqlite_sidecar_does_not_brick_pg_restart_while_pg_rollback_refuses() {
    let _env_lock = ENV_LOCK.lock().await;

    let Some(env) = common::postgres_env::PostgresTestEnv::new("p5_w2a_pg_rollback_sidecar").await
    else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let witness_dir = tmp.path().join("witness-keys");
    std::fs::create_dir_all(&witness_dir).expect("mkdir witness-keys");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&witness_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    let witness_kp = ai_memory::identity::keypair::generate("audit-witness").expect("keygen");
    ai_memory::identity::keypair::save(&witness_kp, &witness_dir).expect("save witness key");

    let witness_str = witness_dir.to_str().expect("utf8 witness dir").to_string();
    let env_guard = common::MultiEnvVarGuard::apply(&[
        (
            ai_memory::governance::audit::WITNESS_KEY_DIR_ENV,
            Some(witness_str.as_str()),
        ),
        ("AI_MEMORY_REQUIRE_ROLLBACK_CHECK", None),
    ]);

    // Boot PG store, append 2 signed events via deferred-audit drainer, and
    // force-emit the dual-chain witness anchor into `head-anchor.log`.
    let store = PostgresStore::connect(env.url())
        .await
        .expect("connect pg initial");
    let (queue, shutdown) = store.install_deferred_audit_drainer();
    for idx in 1..=2 {
        let action = AgentAction::Bash {
            command: format!("echo rollback-test-{idx}"),
            cwd: None,
        };
        let decision = Decision::Refuse {
            rule_id: format!("rule-rb-{idx}"),
            reason: "rollback witness seed".to_string(),
        };
        let ev = DeferredAuditEvent::from_refusal("agent-rb", &action, &decision).expect("ev");
        assert!(queue.submit(ev));
    }
    drop(queue);
    assert!(
        shutdown
            .close_and_flush(Duration::from_secs(5))
            .await
            .expect("flush")
    );
    store
        .force_emit_audit_head_witness()
        .await
        .expect("emit PG witness anchor");

    // Now arm `AI_MEMORY_REQUIRE_ROLLBACK_CHECK=1` (as `asi-hard` does!).
    drop(env_guard);
    let _env_guard = common::MultiEnvVarGuard::apply(&[
        (
            ai_memory::governance::audit::WITNESS_KEY_DIR_ENV,
            Some(witness_str.as_str()),
        ),
        ("AI_MEMORY_REQUIRE_ROLLBACK_CHECK", Some("1")),
    ]);

    // 1. Empty local SQLite sidecar opened via `open_sidecar_skip_rollback_check`
    //    MUST succeed (never bricking `asi-hard` PG daemon restart!).
    let empty_sidecar = tmp.path().join("empty_sidecar.db");
    let _sidecar_conn = ai_memory::db::open_sidecar_skip_rollback_check(&empty_sidecar).expect(
        "empty SQLite sidecar MUST open cleanly on PG daemon under REQUIRE_ROLLBACK_CHECK=1",
    );

    // 2. Reconnecting `PostgresStore::connect` against the INTACT PG DB MUST succeed!
    let reconnected = PostgresStore::connect(env.url())
        .await
        .expect("intact PG DB MUST pass open-time rollback check on restart");
    reconnected.close().await;

    // 3. Simulate an actual PG rollback (delete the head signed_events row) ->
    //    `enforce_rollback_check_at_open` MUST REFUSE with IntegrityFailed!
    sqlx::query(
        "DELETE FROM signed_events WHERE sequence = (SELECT MAX(sequence) FROM signed_events)",
    )
    .execute(store.pool())
    .await
    .expect("simulate PG rollback");
    let rollback_err = store
        .enforce_rollback_check_at_open()
        .await
        .expect_err("rolled-back PG signed_events MUST be refused under REQUIRE_ROLLBACK_CHECK=1");
    assert!(
        matches!(rollback_err, StoreError::IntegrityFailed { .. }),
        "expected IntegrityFailed on PG rollback, got {rollback_err:?}"
    );

    store.close().await;
}
