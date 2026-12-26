// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Live-PG coverage booster (`#10832`) exercising PostgreSQL code paths across:
//! 1. `ai_memory_federation::rewind_intent_ledger` (PG ledger + advisory locks + SAL PG pullers)
//! 2. `daemon_runtime::enterprise_posture::pg_probe` (`probe_live_pg_data_tier` + `probe_pg_row_attest_active`)
//! 3. `ai_memory_http::swarm_rewind_http` (`StorageBackend::Postgres` -> `rewind_via_store`, `resolve_target_store`, `raw_exists`, `record_outbound_rewind_intent_pg`)
//! 4. `cli::backup::pg_native` (in-process live PG `run_backup` + `run_restore` in both text and JSON modes!)

use std::sync::Arc;
use std::time::Duration;

use crate::pg_barrier::ScratchDb;
use ai_memory::cli::CliOutput;
use ai_memory::cli::backup::{BackupArgs, RestoreArgs, run_backup, run_restore};
use ai_memory::config::{FeatureTier, HttpIdentityMode, ResolvedScoring, ResolvedTtl};
use ai_memory::daemon_runtime::enterprise_posture::probe_live_pg_data_tier;
use ai_memory::federation::FederationConfig;
use ai_memory::federation::peer_attestation::{PeerAttestationConfig, PeerScope};
use ai_memory::federation::rewind_intent::{
    CONTROL_KIND_REWIND_INTENT, FleetRecordStopAction, SignedFleetRecordStop, SignedRewindIntent,
    apply_pulled_fleet_control_store, recent_fleet_record_stops_store, recent_rewind_intents_store,
    record_outbound_fleet_record_stop_store, record_outbound_rewind_intent_store,
};
use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::identity::row_attest_anchor::TrustAnchor;
use ai_memory::models::{Checkpoint, CheckpointState, ConditionType, Memory, MemoryKind, Tier};
use ai_memory::replication::QuorumPolicy;
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{
    CallerContext, MemoryStore, MemoryStoreCoordination, MemoryStoreCore, MemoryStoreFederation,
};
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const PG_URL_ENV: &str = "AI_MEMORY_TEST_POSTGRES_URL";
const ADMIN: &str = "ai:pg-cov-admin";
const API_KEY: &str = "pg-cov-api-key";

fn pg_url() -> Option<String> {
    match std::env::var(PG_URL_ENV) {
        Ok(u) if !u.trim().is_empty() => Some(u),
        _ => {
            eprintln!("SKIP pg_cov_booster_10832: {PG_URL_ENV} unset");
            None
        }
    }
}

fn make_mem(id: &str, ns: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: format!("title-{id}"),
        content: format!("body-{id}"),
        memory_kind: MemoryKind::Observation,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"agent_id": ADMIN}),
        ..Memory::default()
    }
}

#[tokio::test]
async fn pg_rewind_intent_ledger_and_sal_puller_cover_all_pg_branches() {
    let op_key = SigningKey::from_bytes(&[31_u8; 32]);
    let op_pub_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(op_key.verifying_key().to_bytes());
    let _env = crate::common::MultiEnvVarGuard::apply(&[(
        "AI_MEMORY_OPERATOR_PUBKEY",
        Some(op_pub_b64.as_str()),
    )]);
    let Some(url) = pg_url() else {
        return;
    };
    let bogus_key = SigningKey::from_bytes(&[88_u8; 32]);

    let scratch = ScratchDb::create(&url, "pg_ledger_10832")
        .await
        .expect("create scratch db");
    let store = PostgresStore::connect(&scratch.url())
        .await
        .expect("connect pg");
    let pool = store.pool().clone();

    // Drop fleet_control_ledger if migrated so we exercise missing-table (42P01) zero-DDL paths!
    sqlx::query("DROP TABLE IF EXISTS fleet_control_ledger")
        .execute(&pool)
        .await
        .expect("drop ledger");

    assert!(
        !store
            .fleet_control_is_applied(CONTROL_KIND_REWIND_INTENT, "missing-pg")
            .await
            .expect("missing table ok(false)")
    );
    assert_eq!(recent_rewind_intents_store(&store, None).await, Vec::new());
    assert_eq!(
        recent_rewind_intents_store(&store, Some("2026-01-01T00:00:00Z")).await,
        Vec::new()
    );
    assert_eq!(
        recent_fleet_record_stops_store(&store, None).await,
        Vec::new()
    );
    assert_eq!(
        recent_fleet_record_stops_store(&store, Some("2026-01-01T00:00:00Z")).await,
        Vec::new()
    );

    // Lazy DDL via fleet_control_record_applied + duplicate returns false.
    let now = chrono::Utc::now().to_rfc3339();
    assert!(
        store
            .fleet_control_record_applied(
                CONTROL_KIND_REWIND_INTENT,
                "pg-int-1",
                &now,
                Some("pg/ok"),
                "{}",
            )
            .await
            .expect("lazy applied")
    );
    assert!(
        store
            .fleet_control_is_applied(CONTROL_KIND_REWIND_INTENT, "pg-int-1")
            .await
            .unwrap()
    );
    assert!(
        !store
            .fleet_control_record_applied(
                CONTROL_KIND_REWIND_INTENT,
                "pg-int-1",
                &now,
                Some("pg/ok"),
                "{}",
            )
            .await
            .expect("dup applied")
    );

    // Drop again to exercise lazy DDL inside record_outbound_rewind_intent_store too!
    sqlx::query("DROP TABLE IF EXISTS fleet_control_ledger")
        .execute(&pool)
        .await
        .expect("drop ledger 2");

    let intent_out = SignedRewindIntent::sign(
        &op_key,
        "pg-node".to_string(),
        "pg-root-out".to_string(),
        4,
        false,
        "pg-out".to_string(),
        "operator".to_string(),
    );
    let stop_out = SignedFleetRecordStop::sign(
        &op_key,
        "pg-node".to_string(),
        FleetRecordStopAction::Engage,
        false,
        "pg-stop".to_string(),
        "operator".to_string(),
    );
    record_outbound_rewind_intent_store(&store, &intent_out, Some("pg/ok"))
        .await
        .expect("lazy outbound intent");
    record_outbound_fleet_record_stop_store(&store, &stop_out)
        .await
        .expect("outbound stop");

    let past = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
    let future = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    assert_eq!(recent_rewind_intents_store(&store, None).await.len(), 1);
    assert_eq!(recent_rewind_intents_store(&store, Some("")).await.len(), 1);
    assert_eq!(
        recent_rewind_intents_store(&store, Some(&past)).await.len(),
        1
    );
    assert_eq!(
        recent_rewind_intents_store(&store, Some(&future)).await,
        Vec::new()
    );
    assert_eq!(recent_fleet_record_stops_store(&store, None).await.len(), 1);
    assert_eq!(
        recent_fleet_record_stops_store(&store, Some(&past))
            .await
            .len(),
        1
    );
    assert_eq!(
        recent_fleet_record_stops_store(&store, Some(&future)).await,
        Vec::new()
    );

    // Advisory lock acquire + release.
    let lock = store
        .fleet_control_acquire_lock(CONTROL_KIND_REWIND_INTENT, "lock-id")
        .await
        .expect("acquire advisory lock")
        .expect("pg returns Some(FleetControlLock)");
    lock.release().await;

    // SAL PostgresStore puller (`apply_pulled_fleet_control_store`).
    let probe_ctx = CallerContext::for_admin_checked(ADMIN.to_string(), true);
    let ok_root = make_mem("pg-sal-root-ok", "pg/allowed");
    let denied_root = make_mem("pg-sal-root-secret", "pg/secret");
    store
        .store(&probe_ctx, &ok_root)
        .await
        .expect("store ok root");
    store
        .store(&probe_ctx, &denied_root)
        .await
        .expect("store denied root");

    let mut attest_cfg = PeerAttestationConfig::default();
    attest_cfg.peers.insert(
        "peer-pg".to_string(),
        PeerScope {
            allowed_sender_agent_ids: vec!["peer-pg".to_string()],
            allowed_namespaces: vec!["pg/allowed".to_string()],
        },
    );

    let sqlite_conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("mem sqlite");
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        sqlite_conn,
        std::path::PathBuf::from(":memory:"),
        ResolvedTtl::default(),
        true,
    )));

    let lift_stop = SignedFleetRecordStop::sign(
        &op_key,
        "pg-n1".to_string(),
        FleetRecordStopAction::Lift,
        false,
        "lift".to_string(),
        "operator".to_string(),
    );
    let engage_stop = SignedFleetRecordStop::sign(
        &op_key,
        "pg-n1".to_string(),
        FleetRecordStopAction::Engage,
        true,
        "engage".to_string(),
        "operator".to_string(),
    );
    let bad_stop = SignedFleetRecordStop::sign(
        &bogus_key,
        "pg-n0".to_string(),
        FleetRecordStopAction::Engage,
        false,
        "bad".to_string(),
        "operator".to_string(),
    );
    let ok_intent = SignedRewindIntent::sign(
        &op_key,
        "pg-n1".to_string(),
        ok_root.id.clone(),
        3,
        false,
        "ok".to_string(),
        "operator".to_string(),
    );
    let denied_intent = SignedRewindIntent::sign(
        &op_key,
        "pg-n1".to_string(),
        denied_root.id.clone(),
        3,
        false,
        "denied".to_string(),
        "operator".to_string(),
    );
    let missing_intent = SignedRewindIntent::sign(
        &op_key,
        "pg-n1".to_string(),
        "pg-missing-root".to_string(),
        3,
        false,
        "missing".to_string(),
        "operator".to_string(),
    );
    let bad_intent = SignedRewindIntent::sign(
        &bogus_key,
        "pg-n0".to_string(),
        ok_root.id.clone(),
        3,
        false,
        "bad".to_string(),
        "operator".to_string(),
    );

    let store_dyn: &dyn MemoryStore = &store;
    let (stops_applied, intents_applied) = apply_pulled_fleet_control_store(
        store_dyn,
        &db,
        &probe_ctx,
        &[bad_stop, lift_stop.clone(), engage_stop.clone()],
        &[bad_intent, missing_intent, denied_intent, ok_intent.clone()],
        "peer-pg",
        &attest_cfg,
        true,
    )
    .await;
    assert_eq!(stops_applied, 2);
    assert_eq!(intents_applied, 1);

    // Replaying yields 0 (durable PG dedup).
    let (s2, i2) = apply_pulled_fleet_control_store(
        store_dyn,
        &db,
        &probe_ctx,
        &[lift_stop, engage_stop],
        &[ok_intent],
        "peer-pg",
        &attest_cfg,
        true,
    )
    .await;
    assert_eq!((s2, i2), (0, 0));

    pool.close().await;
    drop(store);
    drop(scratch);
}

struct RemoveOnDrop(Vec<std::path::PathBuf>);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[tokio::test]
async fn pg_probe_swarm_rewind_http_and_pg_native_backup_restore_cover_live_pg() {
    let Some(url) = pg_url() else {
        return;
    };

    // Use the sanctioned process-wide 0700 key-dir sandbox (#9730) holding
    // BOTH the operator key (for pg_native) and an agent key (for
    // row_attestation arming in pg_probe), and remove our files on drop.
    let key_dir_path = crate::key_dir_sandbox::pin();
    let op_key = SigningKey::from_bytes(&[19_u8; 32]);
    let op_pub_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(op_key.verifying_key().to_bytes());
    let _env = crate::common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_OPERATOR_PUBKEY", Some(op_pub_b64.as_str())),
        ("AI_MEMORY_STORE_URL", None),
        ("AI_MEMORY_STORE_URL_FILE", None),
    ]);

    let op_priv_path = key_dir_path.join("operator.key");
    let op_pub_path = key_dir_path.join("operator.key.pub");
    let attest_key = SigningKey::from_bytes(&[23_u8; 32]);
    let attest_agent = "pg-probe-agent";
    let attest_pub_path = key_dir_path.join(format!("{attest_agent}.pub"));
    let _cleanup = RemoveOnDrop(vec![
        op_priv_path.clone(),
        op_pub_path.clone(),
        attest_pub_path.clone(),
    ]);
    std::fs::write(&op_priv_path, op_key.to_bytes()).expect("write operator.key");
    std::fs::write(&op_pub_path, &op_pub_b64).expect("write operator.key.pub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&op_priv_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod operator.key");
    }
    std::fs::write(&attest_pub_path, attest_key.verifying_key().to_bytes())
        .expect("write attest pub");

    // ------------------------------------------------------------------
    // 1. `pg_probe.rs`: unreachable DSN, migrated unarmed DB, AND fully armed DB!
    // ------------------------------------------------------------------
    let bad_obs = probe_live_pg_data_tier("postgres://u:p@127.0.0.1:1/db?sslmode=verify-full");
    assert!(bad_obs.probe_error.is_some());

    let scratch_src = ScratchDb::create(&url, "pg_src_10832")
        .await
        .expect("create src scratch");
    let store = Arc::new(
        PostgresStore::connect(&scratch_src.url())
            .await
            .expect("connect src pg"),
    );

    // Migrated DB before arming: row_attestations table exists, no self triggers -> Some(false).
    let obs_unarmed = probe_live_pg_data_tier(&scratch_src.url());
    assert!(obs_unarmed.probe_error.is_none(), "{obs_unarmed:?}");
    assert_eq!(obs_unarmed.row_attest_active, Some(false));

    // Seed a memory + checkpoint so we test swarm_rewind_http AND pg_native backup/restore.
    let admin_ctx = CallerContext::for_admin_checked(ADMIN.to_string(), true);
    let root = make_mem("pg-rw-root", "pg/rw");
    store.store(&admin_ctx, &root).await.expect("store pg root");

    // ------------------------------------------------------------------
    // 2. `pg_native.rs`: in-process live PG `run_backup` (text & JSON) +
    //    `run_restore` (text & JSON) into fresh empty ScratchDbs!
    // ------------------------------------------------------------------
    let backup_dir_json = tempfile::tempdir().expect("backup dir json");
    let backup_dir_text = tempfile::tempdir().expect("backup dir text");
    let dummy_db_path = backup_dir_json.path().join("unused.db");
    let src_url = scratch_src.url();

    // JSON backup.
    let mut out_j = Vec::new();
    let mut err_j = Vec::new();
    {
        let mut cli_out = CliOutput {
            stdout: &mut out_j,
            stderr: &mut err_j,
        };
        run_backup(
            &dummy_db_path,
            &BackupArgs {
                to: backup_dir_json.path().to_path_buf(),
                keep: 48,
                store_url: Some(src_url.clone()),
            },
            true,
            &mut cli_out,
        )
        .expect("pg run_backup json");
    }
    let backup_json: Value = serde_json::from_slice(&out_j).expect("parse pg backup json envelope");
    assert_eq!(backup_json["backend"], json!("postgres"));
    let data_path_json = std::path::PathBuf::from(backup_json["data"].as_str().expect("data path"));

    // Text backup.
    let mut out_t = Vec::new();
    let mut err_t = Vec::new();
    {
        let mut cli_out = CliOutput {
            stdout: &mut out_t,
            stderr: &mut err_t,
        };
        run_backup(
            &dummy_db_path,
            &BackupArgs {
                to: backup_dir_text.path().to_path_buf(),
                keep: 48,
                store_url: Some(src_url),
            },
            false,
            &mut cli_out,
        )
        .expect("pg run_backup text");
    }
    assert!(
        String::from_utf8(out_t)
            .expect("utf8")
            .contains("Durable : yes")
    );

    // Restore JSON into fresh empty ScratchDb #1.
    let scratch_dst_json = ScratchDb::create(&url, "pg_rst_json_10832")
        .await
        .expect("create dst json scratch");
    let mut r_out_j = Vec::new();
    let mut r_err_j = Vec::new();
    {
        let mut cli_out = CliOutput {
            stdout: &mut r_out_j,
            stderr: &mut r_err_j,
        };
        run_restore(
            &dummy_db_path,
            &RestoreArgs {
                from: data_path_json.clone(),
                snapshot: None,
                latest: false,
                skip_verify: false,
                allow_unsigned_manifest: false,
                store_url: Some(scratch_dst_json.url()),
                yes: true,
            },
            true,
            &mut cli_out,
        )
        .expect("pg run_restore json");
    }
    let restore_json: Value = serde_json::from_slice(&r_out_j).expect("restore json");
    assert_eq!(restore_json["backend"], json!("postgres"));
    drop(scratch_dst_json);

    // Restore Text into fresh empty ScratchDb #2.
    let scratch_dst_text = ScratchDb::create(&url, "pg_rst_text_10832")
        .await
        .expect("create dst text scratch");
    let mut r_out_t = Vec::new();
    let mut r_err_t = Vec::new();
    {
        let mut cli_out = CliOutput {
            stdout: &mut r_out_t,
            stderr: &mut r_err_t,
        };
        run_restore(
            &dummy_db_path,
            &RestoreArgs {
                from: data_path_json,
                snapshot: None,
                latest: false,
                skip_verify: false,
                allow_unsigned_manifest: false,
                store_url: Some(scratch_dst_text.url()),
                yes: true,
            },
            false,
            &mut cli_out,
        )
        .expect("pg run_restore text");
    }
    assert!(
        String::from_utf8(r_out_t)
            .expect("utf8")
            .contains("Restored")
    );
    drop(scratch_dst_text);

    // ------------------------------------------------------------------
    // 3. `swarm_rewind_http.rs` on `StorageBackend::Postgres`:
    //    target not found, checkpoint no root, checkpoint missing root,
    //    checkpoint valid root (dry_run), and propagate: true on PG!
    // ------------------------------------------------------------------
    let insert_cp = |id: &str, meta: Value| Checkpoint {
        id: id.to_string(),
        namespace: "pg/rw".to_string(),
        title: id.to_string(),
        condition_type: ConditionType::Approval,
        condition: json!({}),
        state: CheckpointState::Pending,
        created_by: ADMIN.to_string(),
        resolved_by: None,
        resolution: None,
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: chrono::Utc::now().timestamp(),
        deadline_at: None,
        resolved_at: None,
        metadata: meta,
    };
    store
        .checkpoint_create(&admin_ctx, &insert_cp("pg-cp-no-root", json!({})))
        .await
        .expect("cp no root");
    store
        .checkpoint_create(
            &admin_ctx,
            &insert_cp("pg-cp-missing", json!({"memory_id": "pg-no-such-root"})),
        )
        .await
        .expect("cp missing");
    store
        .checkpoint_create(
            &admin_ctx,
            &insert_cp("pg-cp-ok", json!({"memory_id": root.id})),
        )
        .await
        .expect("cp ok");

    let fed_cfg = FederationConfig {
        policy: QuorumPolicy::new(1, 1, Duration::from_secs(1), Duration::from_secs(5))
            .expect("quorum"),
        peers: Vec::new(),
        client: reqwest::Client::new(),
        sender_agent_id: "ai:pg-origin-cov".to_string(),
        api_key: None,
        signing_key: Some(Arc::new(op_key.clone())),
        dlq_sink: None,
    };
    let sqlite_conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("mem sqlite");
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        sqlite_conn,
        std::path::PathBuf::from(":memory:"),
        ResolvedTtl::default(),
        true,
    )));
    let store_arc: Arc<dyn MemoryStore> = store.clone();
    let app_state = AppState {
        db,
        resolved_ttl: Arc::new(ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(Some(fed_cfg)),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::full()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Postgres,
        store: store_arc,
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
        admin_agent_ids: Arc::new(vec![ADMIN.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
        http_identity_mode: HttpIdentityMode::default(),
    };
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let router = ai_memory::build_router(
        ApiKeyState {
            key: Some(API_KEY.to_string()),
            ..Default::default()
        },
        app_state,
    );

    let post = |body: Value| {
        let r = router.clone();
        async move {
            let req = Request::builder()
                .method("POST")
                .uri("/api/v1/memory_swarm_rewind")
                .header(ai_memory::HEADER_API_KEY, API_KEY)
                .header("x-agent-id", ADMIN)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).expect("json")))
                .expect("req");
            let resp = r.oneshot(req).await.expect("oneshot");
            let st = resp.status();
            let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("bytes");
            (
                st,
                serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
            )
        }
    };

    for bad_to in ["pg-unknown-target", "pg-cp-no-root", "pg-cp-missing"] {
        let (st, resp) = post(json!({"to": bad_to})).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_to}: {resp}");
    }

    let (st_cp, resp_cp) = post(json!({"to": "pg-cp-ok", "dry_run": true})).await;
    assert_eq!(st_cp, StatusCode::OK, "pg cp dry_run: {resp_cp}");

    let (st_prop, resp_prop) = post(json!({
        "to": root.id,
        "propagate": true,
        "reason": "pg-fleet-rewind"
    }))
    .await;
    assert_eq!(st_prop, StatusCode::OK, "pg propagate: {resp_prop}");
    assert_eq!(resp_prop["propagated"], json!(true));
    assert_ne!(
        recent_rewind_intents_store(store.as_ref(), None).await,
        Vec::new()
    );

    // ------------------------------------------------------------------
    // 4. Arm row attestations on `scratch_src` -> probe_live_pg_data_tier
    //    walks the ENTIRE `probe_pg_row_attest_active` function (self triggers,
    //    cutover signature verify, active_triggers, tables_for_postgres -> Some(true))!
    // ------------------------------------------------------------------
    let anchor = match TrustAnchor::load_dir(key_dir_path) {
        ai_memory::identity::row_attest_anchor::AnchorLoad::Anchored(a) => a,
        ai_memory::identity::row_attest_anchor::AnchorLoad::Unanchored(why) => {
            panic!("expected anchored key dir: {why:?}")
        }
    };
    store
        .arm_row_attestations(attest_agent, &attest_key, &anchor)
        .await
        .expect("arm pg row attestations");

    let obs_armed = probe_live_pg_data_tier(&scratch_src.url());
    assert!(obs_armed.probe_error.is_none(), "{obs_armed:?}");
    assert_eq!(
        obs_armed.row_attest_active,
        Some(true),
        "armed PG store must report row_attest_active=Some(true): {obs_armed:?}"
    );

    store.pool().close().await;
    drop(store);
    drop(scratch_src);
}
