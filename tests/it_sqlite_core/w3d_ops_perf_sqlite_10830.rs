// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` Patch 5 Wave 3D — SQLite, Security, DR, Perf, Distributed & SRE
//! regression test suite covering:
//! - `DATA-P2-9`: atomic SQLite `create_link_inbound` + `record_stop` gating on
//!   `create_link_inbound`, `conserve_contradiction`, `reverse_conserve_contradiction`.
//! - `DATA-P2-12`: non-mutating `open_unmigrated` preserves `DELETE` journal mode.
//! - `DATA-P2-13`: `SqliteStore::from_shared_db` shares one writer connection/mutex.
//! - `DATA-P2-15`: rolled-back `PendingAuditAnchor::discard()` does not advance
//!   `LAST_WITNESSED_SEQ`; `emit_after_commit()` advances it.
//! - `STD1-P2-1`: `ai-memory sync` snapshots colliding live content into
//!   `archived_memories` and routes through `merge_inbound_authorized`.
//! - `STD1-P2-2`: `sweep_transcript_lifecycle` honors `record_stop` and refuses
//!   deleting transcripts referenced by live memories via atomic re-check.
//! - `DR-P2-1`: `open_regular_nofollow` refuses symlinks; `read_regular_nofollow_capped`
//!   refuses oversized payloads.
//! - `DR-P2-3`: post-restore first open clamps pre-crash unexpired SQLite `leases`.
//! - `PERF-P2-1`: `SwarmGuard::record_recall_batch_at` + `AuthFailurePolicy::on_success`
//!   fast-path and clean reset.
//! - `PERF/DIST-P2-2`: `db_read_op` async semaphore + `QueryEmbedCache` singleflight
//!   coalescing.
//! - `DIST/SRE-P2-3`: atomic `OutboundCredentialHolder::store_pair`/`current_pair`
//!   + `ReloadableTrustBundle` live issuer rotation & revocation.
//! - `PERF/DIST-P2-4`: `MAX_UNSTARTED_DELIVERIES` bound + SQLite SAL
//!   `record_subscription_dlq` / `list_subscription_dlq`.
//! - `SRE-P2-5`: `reload_http_llm` transient-error preservation,
//!   `reload_pre_event_enforce_gate` hot-swap, and systemd `ExecReload` unit line.
//! - `SRE-P2-6`: cooperative `CancellationToken` stops maintenance loops promptly.

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ai_memory::cli::{CliOutput, sync as cli_sync};
use ai_memory::config::{AppConfig, FeatureTier, ResolvedTtl, TranscriptsConfig};
use ai_memory::daemon_runtime::{TlsReloadTarget, reload_tls_config_target};
use ai_memory::db;
use ai_memory::embeddings::Embed;
use ai_memory::federation::identity::credential::{
    CRED_VERSION, FederationCredential, SignedCredential,
};
use ai_memory::federation::identity::outbound::OutboundCredentialHolder;
use ai_memory::federation::identity::renewal::{RenewalOutcome, apply_refresh_pair};
use ai_memory::federation::identity::trust_bundle::{ReloadableTrustBundle, TrustBundle};
use ai_memory::governance::audit::{
    PendingAuditAnchor, WATERMARK_INTERVAL, witness_interval_reached,
};
use ai_memory::handlers::auth_backoff::{AuthDecision, AuthFailurePolicy, FREE_FAILURES};
use ai_memory::handlers::read_pool::{db_read_op, evict_pool_for};
use ai_memory::hooks::{HookEnforceMode, HookEvent};
use ai_memory::llm::OllamaClient;
use ai_memory::mcp::governance_gates::{consult_pre_event_gate, reload_pre_event_enforce_gate};
use ai_memory::models::{
    Checkpoint, CheckpointState, ConditionType, ConfidenceSource, LifecycleState, Memory,
    MemoryKind, MemoryLink, MemoryLinkRelation, Tier,
};
use ai_memory::reload::{
    LlmBuildOutcome, LlmClientBuilder, Swappable, SwappableLlm, reload_http_llm_with_config,
};
use ai_memory::runtime_context::CancellationToken;
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{CallerContext, MemoryStoreCoordination, MemoryStoreCore};
use ai_memory::subscriptions::MAX_UNSTARTED_DELIVERIES;
use ai_memory::swarm_guard::{SwarmGuard, SwarmGuardConfig};
use ai_memory::transcripts::sweep_transcript_lifecycle;
use ai_memory_security::models::fs_durability::{
    BACKUP_METADATA_MAX_BYTES, open_regular_nofollow, read_regular_nofollow_capped,
    read_regular_nofollow_string_capped,
};
use ed25519_dalek::SigningKey;
use serde_json::json;
use tempfile::TempDir;

fn scratch_dir(tag: &str) -> TempDir {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(tag);
    std::fs::create_dir_all(&base).expect("create scratch parent");
    tempfile::tempdir_in(&base).expect("create tempdir")
}

fn sample_memory(id: &str, ns: &str, content: &str, ts: &str) -> Memory {
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: format!("title-{id}"),
        content: content.to_string(),
        tags: vec!["w3d".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "cli".to_string(),
        access_count: 0,
        created_at: ts.to_string(),
        updated_at: ts.to_string(),
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({ "agent_id": "agent-w3d", "scope": "collective" }),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: LifecycleState::Open,
        cid: None,
        valid_from: None,
        valid_until: None,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

fn sample_link(source_id: &str, target_id: &str) -> MemoryLink {
    MemoryLink {
        source_id: source_id.to_string(),
        target_id: target_id.to_string(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: "2026-06-01T00:02:00Z".to_string(),
        signature: None,
        valid_from: None,
        valid_until: None,
        observed_by: Some("agent-w3d".to_string()),
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

#[test]
fn data_p2_9_sqlite_create_link_inbound_and_contradiction_record_stop() {
    let dir = scratch_dir("w3d_data_p2_9");
    let db_path = dir.path().join("w3d.db");
    let conn = db::open(&db_path).expect("open db");

    let m1 = sample_memory("w3d-m1", "ns-w3d", "claim alpha", "2026-06-01T00:00:00Z");
    let m2 = sample_memory("w3d-m2", "ns-w3d", "claim beta", "2026-06-01T00:01:00Z");
    db::insert(&conn, &m1).expect("insert m1");
    db::insert(&conn, &m2).expect("insert m2");

    let bad_link = sample_link("w3d-m1", "w3d-missing");
    assert!(
        db::create_link_inbound(&conn, &bad_link, "unsigned").is_err(),
        "missing target must fail atomically"
    );
    let link_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM memory_links", [], |r| r.get(0))
        .expect("count links");
    assert_eq!(link_count, 0);

    db::record_stop::actuate_sqlite(&conn, true, "operator", "global").expect("engage record_stop");
    let good_link = sample_link("w3d-m1", "w3d-m2");
    assert!(
        db::create_link_inbound(&conn, &good_link, "unsigned").is_err(),
        "DATA-P2-9: create_link_inbound must refuse under record_stop"
    );
    assert!(
        db::conserve_contradiction(&conn, &m1, "w3d-m2", None).is_err(),
        "DATA-P2-9: conserve_contradiction must refuse under record_stop"
    );
    assert!(
        db::reverse_conserve_contradiction(&conn, "w3d-m1", "w3d-m2", "w3d test").is_err(),
        "DATA-P2-9: reverse_conserve_contradiction must refuse under record_stop"
    );
}

#[test]
fn data_p2_12_open_unmigrated_preserves_delete_journal_mode() {
    let dir = scratch_dir("w3d_data_p2_12");
    let db_path = dir.path().join("legacy_delete.db");
    {
        let raw = ai_memory::storage::connection::open_unarmed_for_test(&db_path);
        let mode: String = raw
            .pragma_update_and_check(None, "journal_mode", "DELETE", |r| r.get(0))
            .expect("set DELETE");
        assert_eq!(mode.to_ascii_lowercase(), "delete");
        raw.execute("CREATE TABLE probe (id INTEGER PRIMARY KEY)", [])
            .expect("create probe");
    }

    let conn = db::open_unmigrated(&db_path).expect("open_unmigrated");
    let mode_after: String = conn
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .expect("query journal_mode");
    assert_eq!(
        mode_after.to_ascii_lowercase(),
        "delete",
        "DATA-P2-12: open_unmigrated must NOT flip journal_mode to WAL"
    );
}

#[tokio::test]
async fn data_p2_13_sqlite_store_from_shared_db_uses_single_writer() {
    let dir = scratch_dir("w3d_data_p2_13");
    let db_path = dir.path().join("shared_writer.db");
    let conn = db::open(&db_path).expect("open db");
    let shared = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));

    let store = SqliteStore::from_shared_db(Arc::clone(&shared))
        .await
        .expect("from_shared_db");
    let ctx = CallerContext::for_admin("w3d-test");
    let m = sample_memory(
        "w3d-shared-1",
        "ns-shared",
        "written via SAL shared handle",
        "2026-06-01T00:00:00Z",
    );
    store.store(&ctx, &m).await.expect("store via SAL");

    let guard = shared.lock().await;
    let fetched = db::get(&guard.0, "w3d-shared-1")
        .expect("db::get")
        .expect("row must exist on shared connection");
    assert_eq!(fetched.content, "written via SAL shared handle");
}

#[test]
fn data_p2_15_discarded_pending_anchor_does_not_burn_witness_slot() {
    let seq = 900_000_000_i64 + WATERMARK_INTERVAL;
    assert!(
        witness_interval_reached(seq),
        "high sequence must initially be due"
    );
    let cp = Checkpoint {
        id: "cp-w3d-rollback".to_string(),
        namespace: "system".to_string(),
        title: "audit-head-witness".to_string(),
        condition_type: ConditionType::AuditHeadWitness,
        condition: serde_json::Value::Null,
        state: CheckpointState::Resolved,
        created_by: "witness".to_string(),
        resolved_by: Some("witness".to_string()),
        resolution: Some("{}".to_string()),
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: 1_700_000_000,
        deadline_at: None,
        resolved_at: Some(1_700_000_000),
        metadata: serde_json::Value::Null,
    };

    PendingAuditAnchor::none()
        .with_head_anchor_for_seq(cp.clone(), seq, false)
        .discard();
    assert!(
        witness_interval_reached(seq),
        "DATA-P2-15: discarded pending anchor must not burn witness slot"
    );

    PendingAuditAnchor::none()
        .with_head_anchor_for_seq(cp, seq, false)
        .emit_after_commit();
    assert!(
        !witness_interval_reached(seq),
        "DATA-P2-15: committed pending anchor must advance witness slot"
    );
}

#[test]
fn std1_p2_1_sync_snapshots_colliding_live_row_before_overwrite() {
    let dir = scratch_dir("w3d_std1_p2_1");
    let local_path = dir.path().join("local.db");
    let remote_path = dir.path().join("remote.db");
    let collide_id = uuid::Uuid::new_v4().to_string();

    {
        let local = db::open(&local_path).expect("open local");
        let older = sample_memory(
            &collide_id,
            "ns-sync",
            "original live content",
            "2026-06-01T00:00:00Z",
        );
        db::insert(&local, &older).expect("insert local");
    }
    {
        let remote = db::open(&remote_path).expect("open remote");
        let newer = sample_memory(
            &collide_id,
            "ns-sync",
            "newer remote content",
            "2026-06-01T01:00:00Z",
        );
        ai_memory::validate::validate_memory(&newer).expect("newer must pass validate_memory");
        db::insert(&remote, &newer).expect("insert remote");
        let exported = db::export_all(&remote).expect("export_all");
        assert!(!exported.is_empty(), "remote export must not be empty");
    }

    let args = cli_sync::SyncArgs {
        remote_db: remote_path.clone(),
        direction: "pull".to_string(),
        trust_source: true,
        dry_run: false,
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let rc =
        cli_sync::run(&local_path, &args, true, Some("agent-w3d"), &mut out).expect("sync run");
    assert_eq!(rc, 0);

    let local = db::open(&local_path).expect("reopen local");
    let live = db::get(&local, &collide_id)
        .expect("get live")
        .expect("live exists");
    let stdout_str = String::from_utf8_lossy(&stdout);
    let stderr_str = String::from_utf8_lossy(&stderr);
    assert_eq!(
        live.content, "newer remote content",
        "sync stdout={stdout_str} stderr={stderr_str} updated_at={}",
        live.updated_at
    );

    let archived_content: Option<String> = local
        .query_row(
            "SELECT content FROM archived_memories WHERE id = ?1",
            [&collide_id],
            |r| r.get(0),
        )
        .ok();
    assert_eq!(
        archived_content.as_deref(),
        Some("original live content"),
        "STD1-P2-1: colliding live content must be preserved in archived_memories"
    );
}

#[test]
fn std1_p2_2_transcript_sweep_fail_closed_and_live_recheck() {
    let dir = scratch_dir("w3d_std1_p2_2");
    let db_path = dir.path().join("transcripts.db");
    let conn = db::open(&db_path).expect("open db");

    let old_ts = "2020-01-01T00:00:00Z";
    conn.execute(
        "INSERT INTO memory_transcripts \
         (id, namespace, created_at, expires_at, compressed_size, original_size, zstd_level, content_blob, archived_at) \
         VALUES ('tr-live-ref', 'ns-tr', ?1, NULL, 4, 4, 3, X'01020304', ?1)",
        [old_ts],
    )
    .expect("insert archived transcript");
    let mem = sample_memory("m-ref-tr", "ns-tr", "references transcript", old_ts);
    db::insert(&conn, &mem).expect("insert referencing memory");
    conn.execute(
        "INSERT INTO memory_transcript_links (memory_id, transcript_id) VALUES ('m-ref-tr', 'tr-live-ref')",
        [],
    )
    .expect("link memory to transcript");

    let cfg = TranscriptsConfig {
        default_ttl_secs: Some(60),
        archive_grace_secs: Some(60),
        ..TranscriptsConfig::default()
    };
    let report = sweep_transcript_lifecycle(&conn, &cfg).expect("sweep");
    assert_eq!(report.pruned, 0, "referenced transcript must not be pruned");
    let still_present: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memory_transcripts WHERE id = 'tr-live-ref'",
            [],
            |r| r.get(0),
        )
        .expect("count transcript");
    assert_eq!(still_present, 1);

    db::record_stop::actuate_sqlite(&conn, true, "operator", "global").expect("engage record_stop");
    assert!(
        sweep_transcript_lifecycle(&conn, &cfg).is_err(),
        "STD1-P2-2: sweep_transcript_lifecycle must fail closed under record_stop"
    );
}

#[test]
fn dr_p2_1_open_regular_nofollow_refuses_symlink_and_oversized() {
    let dir = scratch_dir("w3d_dr_p2_1");
    let real_file = dir.path().join("manifest.json");
    std::fs::write(&real_file, r#"{"ok":true}"#).expect("write real");

    let text = read_regular_nofollow_string_capped(&real_file, BACKUP_METADATA_MAX_BYTES)
        .expect("read small regular file");
    assert_eq!(text, r#"{"ok":true}"#);

    let big_file = dir.path().join("big.json");
    std::fs::write(&big_file, vec![b'x'; 64]).expect("write big");
    let err =
        read_regular_nofollow_capped(&big_file, 16).expect_err("oversized file must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    #[cfg(unix)]
    {
        let link_path = dir.path().join("manifest_link.json");
        std::os::unix::fs::symlink(&real_file, &link_path).expect("create symlink");
        assert!(
            open_regular_nofollow(&link_path).is_err(),
            "DR-P2-1: open_regular_nofollow must refuse symlinks"
        );
    }
}

#[test]
fn dr_p2_3_restore_rebind_clamps_unexpired_sqlite_leases() {
    let dir = scratch_dir("w3d_dr_p2_3");
    let db_path = dir.path().join("restore_leases.db");
    let now = chrono::Utc::now().timestamp();
    let future_exp = now + 7200;
    {
        let conn = db::open(&db_path).expect("open initial");
        conn.execute(
            "INSERT INTO actions (id, namespace, kind, state, title, payload, priority, created_at, updated_at) \
             VALUES ('act-w3d', 'default', 'task', 'claimed', 'lease test', '{}', 5, ?1, ?1)",
            [now],
        )
        .expect("seed action");
        conn.execute(
            "INSERT INTO leases (action_id, holder, acquired_at, expires_at, heartbeat_at) \
             VALUES ('act-w3d', 'dead-worker', ?1, ?2, ?1)",
            rusqlite::params![now, future_exp],
        )
        .expect("seed unexpired lease");
    }

    let marker = db::sync_seq::epoch_reset_marker_path(&db_path);
    std::fs::write(&marker, b"restored\n").expect("write restore marker");

    let conn = db::open(&db_path).expect("reopen after restore");
    let clamped_exp: i64 = conn
        .query_row(
            "SELECT expires_at FROM leases WHERE action_id = 'act-w3d'",
            [],
            |r| r.get(0),
        )
        .expect("read lease");
    assert!(
        clamped_exp < future_exp,
        "DR-P2-3: post-restore open must clamp pre-crash unexpired lease ({clamped_exp} vs {future_exp})"
    );
}

#[test]
fn perf_p2_1_swarm_guard_batch_and_auth_backoff_fast_path() {
    let cfg = SwarmGuardConfig {
        enabled: true,
        window_secs: 60,
        max_writes_per_window: 100,
        max_recalls_per_memory_window: 2,
        max_distinct_readers_burst: 100,
        max_contradictions_per_window: 100,
        max_tokens_per_window: 100_000,
        cooldown_secs: 30,
        auto_record_stop: false,
    };
    let guard = SwarmGuard::new(cfg);
    let now = 1_900_000_000_u64;
    let items: Vec<(&str, &str, Option<&str>, u64)> = vec![
        ("ns-swarm", "mem-1", Some("reader-a"), 10),
        ("ns-swarm", "mem-1", Some("reader-a"), 10),
        ("ns-swarm", "mem-1", Some("reader-a"), 10),
    ];
    let trips = guard.record_recall_batch_at(&items, now);
    assert!(
        !trips.is_empty(),
        "PERF-P2-1: record_recall_batch_at must detect recall burst under single lock"
    );

    let policy = AuthFailurePolicy::new();
    let ip: std::net::IpAddr = "198.51.100.7".parse().expect("ip");
    let t0 = Instant::now();
    policy.on_success(ip);
    assert_eq!(policy.pre_check(ip, t0), AuthDecision::Admit);
    for _ in 0..=FREE_FAILURES {
        let _ = policy.on_failure(ip, t0);
    }
    assert!(matches!(
        policy.pre_check(ip, t0),
        AuthDecision::Refuse { .. }
    ));
    policy.on_success(ip);
    assert_eq!(policy.pre_check(ip, t0), AuthDecision::Admit);
}

struct CountingEmbedder {
    calls: Arc<AtomicUsize>,
    space: String,
}

impl Embed for CountingEmbedder {
    fn embed(&self, _text: &str) -> anyhow::Result<Vec<f32>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(80));
        Ok(vec![0.25_f32, 0.5_f32, 0.75_f32])
    }

    fn space_fingerprint(&self) -> String {
        self.space.clone()
    }

    fn query_cache_space(&self) -> Option<String> {
        Some(self.space.clone())
    }
}

#[tokio::test]
async fn perf_p2_2_read_pool_semaphore_and_embed_singleflight() {
    let dir = scratch_dir("w3d_perf_p2_2");
    let db_path = dir.path().join("read_pool.db");
    let conn = db::open(&db_path).expect("open db");
    let m = sample_memory("rp-1", "ns-rp", "read pool test", "2026-06-01T00:00:00Z");
    db::insert(&conn, &m).expect("insert");
    let db_handle = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));

    let mut handles = Vec::new();
    for _ in 0..8 {
        let h = Arc::clone(&db_handle);
        handles.push(tokio::spawn(async move {
            db_read_op(h, |conn| {
                conn.query_row("SELECT COUNT(*) FROM memories", [], |r| r.get::<_, i64>(0))
            })
            .await
        }));
    }
    for h in handles {
        let count = h.await.expect("join").expect("db_read_op").expect("sql");
        assert_eq!(count, 1);
    }
    let _ = evict_pool_for(&db_handle);

    let calls = Arc::new(AtomicUsize::new(0));
    let embedder: Arc<dyn Embed> = Arc::new(CountingEmbedder {
        calls: Arc::clone(&calls),
        space: "w3d-singleflight-space-v1".to_string(),
    });
    let unique_query = format!(
        "w3d-singleflight-query-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    );
    let barrier = Arc::new(std::sync::Barrier::new(4));
    let mut threads = Vec::new();
    for _ in 0..4 {
        let emb = Arc::clone(&embedder);
        let q = unique_query.clone();
        let b = Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            b.wait();
            ai_memory::embeddings::recall_query_embedding_shared(emb.as_ref(), &q)
        }));
    }
    for t in threads {
        let vec = t.join().expect("thread").expect("embed ok");
        assert_eq!(vec.as_ref(), &[0.25_f32, 0.5_f32, 0.75_f32]);
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "PERF/DIST-P2-2: singleflight must coalesce 4 concurrent identical query embeds into 1"
    );
}

#[test]
fn dist_p2_3_atomic_outbound_pair_and_reloadable_trust_bundle() {
    let ca1 = SigningKey::from_bytes(&[11u8; 32]);
    let ca2 = SigningKey::from_bytes(&[22u8; 32]);
    let subj = SigningKey::from_bytes(&[33u8; 32]);
    let now = 1_900_000_000_i64;

    let leaf1 = FederationCredential {
        subject_agent_id: "node-1".to_string(),
        subject_pubkey: subj.verifying_key().to_bytes(),
        issuer_id: "ca-1".to_string(),
        trust_domain: "fleet.w3d".to_string(),
        not_before: now - 10,
        not_after: now + 3600,
        cred_version: CRED_VERSION,
    }
    .sign(&ca1)
    .expect("sign leaf1");

    let leaf2 = FederationCredential {
        subject_agent_id: "node-1".to_string(),
        subject_pubkey: subj.verifying_key().to_bytes(),
        issuer_id: "ca-2".to_string(),
        trust_domain: "fleet.w3d".to_string(),
        not_before: now - 10,
        not_after: now + 7200,
        cred_version: CRED_VERSION,
    }
    .sign(&ca2)
    .expect("sign leaf2");

    let holder = OutboundCredentialHolder::new(Some(leaf1.clone()));
    let (l, c) = holder.current_pair();
    assert!(l.is_some());
    assert!(c.is_empty());

    holder.store_pair(Some(leaf2.clone()), vec![leaf1.clone()]);
    let (l2, c2) = holder.current_pair();
    assert_eq!(
        l2.as_deref().map(SignedCredential::credential),
        Some(leaf2.credential())
    );
    assert!(!c2.is_empty());

    let reloadable = ReloadableTrustBundle::new(
        TrustBundle::new()
            .with_trust_domain("fleet.w3d")
            .with_issuer("ca-1", ca1.verifying_key()),
    );
    assert!(reloadable.current().verify(&leaf1, now).is_ok());
    assert!(reloadable.current().verify(&leaf2, now).is_err());

    reloadable.store(
        TrustBundle::new()
            .with_trust_domain("fleet.w3d")
            .with_issuer("ca-2", ca2.verifying_key()),
    );
    assert!(reloadable.current().verify(&leaf1, now).is_err());
    assert!(reloadable.current().verify(&leaf2, now).is_ok());
}

#[tokio::test]
async fn perf_p2_4_unstarted_cap_and_sqlite_sal_subscription_dlq() {
    assert_eq!(MAX_UNSTARTED_DELIVERIES, 4_096);

    let dir = scratch_dir("w3d_perf_p2_4");
    let db_path = dir.path().join("dlq.db");
    let conn = db::open(&db_path).expect("open db");
    let shared = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path,
        ResolvedTtl::default(),
        true,
    )));
    let store = SqliteStore::from_shared_db(shared)
        .await
        .expect("from_shared_db");
    let ctx = CallerContext::for_admin("w3d-admin");

    let inserted = store
        .record_subscription_dlq(
            &ctx,
            "sub-w3d",
            "corr-1",
            "memory.stored",
            r#"{"id":"m1"}"#,
            3,
            "lookup failed",
            "2026-06-01T00:00:00Z",
            "2026-06-01T00:05:00Z",
        )
        .await
        .expect("record_subscription_dlq");
    assert!(inserted);

    let listed = store
        .list_subscription_dlq_json(&ctx, Some("sub-w3d"))
        .await
        .expect("list_subscription_dlq_json");
    let first = listed.first().expect("dlq row must exist");
    assert_eq!(first["subscription_id"], "sub-w3d");
    assert_eq!(first["correlation_id"], "corr-1");
    assert_eq!(first["event_type"], "memory.stored");
    assert_eq!(first["retry_count"], 3);
    assert_eq!(first["last_error"], "lookup failed");
}

struct StubOutcomeBuilder {
    transient: bool,
}

impl LlmClientBuilder for StubOutcomeBuilder {
    fn build<'a>(
        &'a self,
        _feature_tier: FeatureTier,
        _cfg: &'a AppConfig,
        _db_path: &'a Path,
    ) -> Pin<Box<dyn std::future::Future<Output = Option<OllamaClient>> + Send + 'a>> {
        Box::pin(async { None })
    }

    fn build_with_outcome<'a>(
        &'a self,
        _feature_tier: FeatureTier,
        _cfg: &'a AppConfig,
        _db_path: &'a Path,
    ) -> Pin<Box<dyn std::future::Future<Output = LlmBuildOutcome> + Send + 'a>> {
        let transient = self.transient;
        Box::pin(async move {
            if transient {
                LlmBuildOutcome::TransientFailure("dial refused".to_string())
            } else {
                LlmBuildOutcome::IntentionallyDisabled
            }
        })
    }
}

#[tokio::test]
async fn sre_p2_5_sighup_llm_transient_preserves_live_and_systemd_unit() {
    let service_unit = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("packaging/systemd/ai-memory.service"),
    )
    .expect("read ai-memory.service");
    assert!(
        service_unit.contains("ExecReload=/bin/kill -HUP $MAINPID"),
        "SRE-P2-5: ai-memory.service must declare ExecReload=/bin/kill -HUP $MAINPID"
    );

    let dir = scratch_dir("w3d_sre_p2_5");
    let db_path = dir.path().join("reload.db");
    let boot_cfg = AppConfig::default();
    let initial_client =
        OllamaClient::new_with_url_no_health_check("http://127.0.0.1:11434", "initial-model")
            .expect("initial OllamaClient");
    let swappable_llm = SwappableLlm::new(Some(initial_client));
    let resolved_models = Swappable::new(boot_cfg.resolve_models());

    let transient_builder = StubOutcomeBuilder { transient: true };
    reload_http_llm_with_config(
        &boot_cfg,
        &swappable_llm,
        &resolved_models,
        FeatureTier::Smart,
        &db_path,
        &transient_builder,
    )
    .await;
    assert!(
        !swappable_llm.is_none(),
        "SRE-P2-5: live LLM must be preserved across transient SIGHUP failure"
    );

    let disable_builder = StubOutcomeBuilder { transient: false };
    reload_http_llm_with_config(
        &boot_cfg,
        &swappable_llm,
        &resolved_models,
        FeatureTier::Smart,
        &db_path,
        &disable_builder,
    )
    .await;
    assert!(
        swappable_llm.is_none(),
        "SRE-P2-5: explicit IntentionallyDisabled must clear live LLM"
    );

    reload_pre_event_enforce_gate(
        Vec::new(),
        HookEnforceMode::Enforce,
        vec![HookEvent::PreStore],
    );
    let denied = consult_pre_event_gate(
        HookEvent::PreStore,
        vec!["default".to_string()],
        serde_json::json!({}),
    );
    assert!(
        denied.is_err(),
        "SRE-P2-5: enforce gate with required PreStore and zero hooks must deny"
    );
    reload_pre_event_enforce_gate(Vec::new(), HookEnforceMode::Off, Vec::new());
    let allowed = consult_pre_event_gate(
        HookEvent::PreStore,
        vec!["default".to_string()],
        serde_json::json!({}),
    );
    assert!(
        allowed.is_ok(),
        "SRE-P2-5: reloading gate to Off must clear enforcement cleanly"
    );
}

#[tokio::test]
async fn sre_p2_6_cooperative_cancellation_token_stops_loop_promptly() {
    let token = CancellationToken::new();
    let child = token.clone();
    let handle = tokio::spawn(async move {
        tokio::select! {
            () = child.cancelled() => "cancelled",
            () = tokio::time::sleep(Duration::from_secs(60)) => "timed_out",
        }
    });
    tokio::task::yield_now().await;
    token.cancel();
    let outcome = handle.await.expect("join");
    assert_eq!(
        outcome, "cancelled",
        "SRE-P2-6: cooperative shutdown must terminate loop via cancellation arm"
    );
}

#[tokio::test]
async fn r2_blocker1_sighup_mtls_reload_preserves_client_cert_enforcement() {
    use sha2::{Digest as _, Sha256};
    use std::collections::{HashMap, HashSet};
    use std::io::Write as _;

    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = scratch_dir("w3d_r2_mtls_reload");
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls");
    let cert_path = fixtures.join("valid_cert.pem");
    let key_path = fixtures.join("valid_key_pkcs8.pem");
    let fp = std::fs::read_to_string(fixtures.join("valid_cert_sha256.txt"))
        .expect("read fixture fingerprint")
        .trim()
        .to_string();
    let allowlist_path = dir.path().join("allowlist.txt");
    std::fs::write(&allowlist_path, format!("{fp}\n")).expect("write allowlist");

    let tls_config =
        ai_memory::tls::load_mtls_rustls_config(&cert_path, &key_path, &allowlist_path)
            .await
            .expect("initial mTLS config");

    // Simulate SIGHUP reload via production `reload_tls_config_target`.
    let target = TlsReloadTarget {
        tls_config: tls_config.clone(),
        cert_path: cert_path.clone(),
        key_path: key_path.clone(),
        mtls_allowlist: Some(allowlist_path.clone()),
    };
    reload_tls_config_target(&target)
        .await
        .expect("R2 Blocker 1: mTLS reload must succeed");

    // Bind a real listener using the reloaded `RustlsConfig` and prove a client
    // presenting NO client cert is STILL rejected (mTLS verifier preserved).
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    std_listener.set_nonblocking(true).expect("set_nonblocking");
    let addr = std_listener.local_addr().expect("local_addr");
    let handle = axum_server::Handle::new();
    let handle_shutdown = handle.clone();
    let router = axum::Router::new().route("/ping", axum::routing::get(|| async { "pong" }));
    let server_task = tokio::spawn(async move {
        let _ = axum_server::from_tcp(std_listener)
            .expect("from_tcp")
            .acceptor(ai_memory::tls::serve_rustls_acceptor(&tls_config))
            .handle(handle)
            .serve(router.into_make_service())
            .await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let leaf_pem = std::fs::read(&cert_path).expect("read server leaf");
    let chain = ai_memory::tls::rustls_pki_pem_iter_certs(&leaf_pem).expect("parse leaf");
    let pin: [u8; 32] = Sha256::digest(chain[0].as_ref()).into();
    let pins = ai_memory::tls::PinnedFingerprints::try_from_map(HashMap::from([(
        "ai-memory-test.local".to_string(),
        HashSet::from([pin]),
    )]))
    .expect("pins");

    // 1. Client WITHOUT client cert MUST fail handshake after SIGHUP reload.
    let no_cert_client =
        ai_memory::tls::build_rustls_pinning_client_config(pins.clone(), None, None)
            .expect("client config without cert");
    let no_cert_result = tokio::task::spawn_blocking(move || -> std::io::Result<usize> {
        let server_name =
            rustls::pki_types::ServerName::try_from("ai-memory-test.local".to_string())
                .expect("sni");
        let mut conn = rustls::ClientConnection::new(Arc::new(no_cert_client), server_name)
            .expect("client conn");
        let mut sock = std::net::TcpStream::connect(addr)?;
        sock.set_read_timeout(Some(Duration::from_secs(5)))?;
        sock.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut stream = rustls::Stream::new(&mut conn, &mut sock);
        stream.write_all(
            b"GET /ping HTTP/1.1\r\nHost: ai-memory-test.local\r\nConnection: close\r\n\r\n",
        )?;
        let mut buf = [0u8; 64];
        std::io::Read::read(&mut stream, &mut buf)
    })
    .await
    .expect("join no-cert client");
    assert!(
        no_cert_result.is_err(),
        "R2 Blocker 1: SIGHUP reload MUST NOT strip mTLS client-cert verification"
    );

    // 2. Client WITH allowlisted cert MUST still succeed after SIGHUP reload.
    let authed_client =
        ai_memory::tls::build_rustls_pinning_client_config(pins, Some(&cert_path), Some(&key_path))
            .expect("allowlisted client config");
    let authed_resp = tokio::task::spawn_blocking(move || -> std::io::Result<String> {
        let server_name =
            rustls::pki_types::ServerName::try_from("ai-memory-test.local".to_string())
                .expect("sni");
        let mut conn = rustls::ClientConnection::new(Arc::new(authed_client), server_name)
            .expect("client conn");
        let mut sock = std::net::TcpStream::connect(addr)?;
        sock.set_read_timeout(Some(Duration::from_secs(5)))?;
        sock.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut stream = rustls::Stream::new(&mut conn, &mut sock);
        stream.write_all(
            b"GET /ping HTTP/1.1\r\nHost: ai-memory-test.local\r\nConnection: close\r\n\r\n",
        )?;
        let mut body = String::new();
        let _ = std::io::Read::read_to_string(&mut stream, &mut body);
        Ok(body)
    })
    .await
    .expect("join authed client")
    .expect("allowlisted client handshake must succeed");
    assert!(
        authed_resp.contains("pong"),
        "expected pong from reloaded mTLS listener, got: {authed_resp}"
    );

    handle_shutdown.shutdown();
    let _ = server_task.await;
}

#[tokio::test]
async fn r2_blocker3_from_shared_db_seeds_persisted_record_stop() {
    let dir = scratch_dir("w3d_r2_shared_stop");
    let seed_path = dir.path().join("seed_stop.db");
    {
        let conn = db::open(&seed_path).expect("open seed db");
        db::record_stop::actuate_sqlite(&conn, true, "operator", "global")
            .expect("engage persisted record_stop");
    }

    // Copy the stopped DB to a brand-new path whose `conn_key` has NEVER been
    // touched in the process-wide `RecordStopFlag` registry (simulating a fresh
    // daemon restart reading a persisted stop from disk).
    let restart_path = dir.path().join("restarted_stop.db");
    std::fs::copy(&seed_path, &restart_path).expect("copy stopped db");
    let restarted_conn = db::open(&restart_path).expect("open restarted db");
    let shared = Arc::new(tokio::sync::Mutex::new((
        restarted_conn,
        restart_path,
        ResolvedTtl::default(),
        true,
    )));
    let store = SqliteStore::from_shared_db(shared)
        .await
        .expect("from_shared_db");

    let ctx = CallerContext::for_admin("w3d-admin");
    let m = sample_memory(
        &uuid::Uuid::new_v4().to_string(),
        "ns-stop",
        "must be refused under persisted stop",
        "2026-06-01T00:00:00Z",
    );
    let err = store
        .store(&ctx, &m)
        .await
        .expect_err("R2 Blocker 3: persisted record_stop must refuse writes via from_shared_db");
    let msg = err.to_string().to_ascii_lowercase();
    assert!(
        msg.contains("record") || msg.contains("stop"),
        "expected record-stop refusal, got: {msg}"
    );
}

#[test]
fn r2_blocker4_and_5_trust_bundle_fail_closed_and_atomic_renewal_pair() {
    let ca1 = SigningKey::from_bytes(&[41u8; 32]);
    let ca2 = SigningKey::from_bytes(&[42u8; 32]);
    let subj = SigningKey::from_bytes(&[43u8; 32]);
    let now = 1_900_000_000_i64;

    let leaf1 = FederationCredential {
        subject_agent_id: "node-r2".to_string(),
        subject_pubkey: subj.verifying_key().to_bytes(),
        issuer_id: "ca-1".to_string(),
        trust_domain: "fleet.r2".to_string(),
        not_before: now - 10,
        not_after: now + 3600,
        cred_version: CRED_VERSION,
    }
    .sign(&ca1)
    .expect("sign leaf1");

    let leaf2 = FederationCredential {
        subject_agent_id: "node-r2".to_string(),
        subject_pubkey: subj.verifying_key().to_bytes(),
        issuer_id: "ca-2".to_string(),
        trust_domain: "fleet.r2".to_string(),
        not_before: now - 10,
        not_after: now + 7200,
        cred_version: CRED_VERSION,
    }
    .sign(&ca2)
    .expect("sign leaf2");

    // --- Blocker 4: ReloadableTrustBundle fail-closed on ENOENT, corrupt .pub, empty dir ---
    let dir = scratch_dir("w3d_r2_trust_bundle");
    let reloadable = ReloadableTrustBundle::new(
        TrustBundle::new()
            .with_trust_domain("fleet.r2")
            .with_issuer("ca-1", ca1.verifying_key()),
    );

    // 4a. Missing directory MUST return Err and retain ca-1.
    let missing = dir.path().join("does-not-exist");
    assert!(
        reloadable
            .reload_from_dir(&missing, Some("fleet.r2".to_string()))
            .is_err(),
        "R2 Blocker 4: ENOENT reload must fail closed"
    );
    assert!(reloadable.current().verify(&leaf1, now).is_ok());

    // 4b. Corrupt .pub file MUST return Err and retain ca-1.
    let corrupt_dir = dir.path().join("corrupt");
    std::fs::create_dir_all(&corrupt_dir).expect("mkdir corrupt");
    std::fs::write(corrupt_dir.join("ca-2.pub"), b"short-corrupt").expect("write corrupt");
    assert!(
        reloadable
            .reload_from_dir(&corrupt_dir, Some("fleet.r2".to_string()))
            .is_err(),
        "R2 Blocker 4: corrupt .pub must fail closed"
    );
    assert!(reloadable.current().verify(&leaf1, now).is_ok());

    // 4c. Empty directory MUST refuse wiping active non-empty bundle.
    let empty_dir = dir.path().join("empty");
    std::fs::create_dir_all(&empty_dir).expect("mkdir empty");
    assert!(
        reloadable
            .reload_from_dir(&empty_dir, Some("fleet.r2".to_string()))
            .is_err(),
        "R2 Blocker 4: empty dir must not wipe active bundle"
    );
    assert!(reloadable.current().verify(&leaf1, now).is_ok());

    // --- Blocker 5: apply_refresh_pair retains prior atomic (leaf, chain) on chain Err ---
    let holder = OutboundCredentialHolder::with_chain(Some(leaf1.clone()), vec![leaf1.clone()]);
    let chain_err = std::io::Error::new(std::io::ErrorKind::InvalidData, "truncated chain pem");
    let outcome = apply_refresh_pair(&holder, Ok(Some(leaf2)), Err(chain_err), now);
    assert!(
        matches!(outcome, RenewalOutcome::Failed(_)),
        "R2 Blocker 5: chain load failure must return RenewalOutcome::Failed"
    );
    let (held_leaf, held_chain) = holder.current_pair();
    assert_eq!(
        held_leaf.as_deref().map(SignedCredential::credential),
        Some(leaf1.credential()),
        "R2 Blocker 5: chain load error must NOT swap in new leaf (no torn pair)"
    );
    assert_eq!(
        held_chain.first().map(SignedCredential::credential),
        Some(leaf1.credential())
    );
}

#[test]
fn r2_blocker6_sync_reconciled_agent_attested_update_preserves_attestation() {
    use base64::Engine as _;

    let dir = scratch_dir("w3d_r2_sync_attest");
    let local_path = dir.path().join("local.db");
    let remote_path = dir.path().join("remote.db");
    let agent = "agent-attested-r2";
    let sk = SigningKey::from_bytes(&[88u8; 32]);
    let kp = ai_memory::identity::keypair::AgentKeypair {
        agent_id: agent.to_string(),
        public: sk.verifying_key(),
        private: Some(sk),
    };
    let pub_b64 = kp.public_base64();
    let collide_id = uuid::Uuid::new_v4().to_string();

    {
        let local = db::open(&local_path).expect("open local");
        // Enroll `agent`'s pubkey in local `agent_pubkey_history` so sync can
        // verify the remote row's Ed25519 write signature.
        local
            .execute(
                "INSERT INTO agent_pubkey_history \
                 (agent_id, version, pubkey_b64, bind_authority, bound_at) \
                 VALUES (?1, 1, ?2, 'pop_signed', '2026-01-01T00:00:00+00:00')",
                rusqlite::params![agent, pub_b64],
            )
            .expect("enroll agent pubkey");
        let mut older = sample_memory(
            &collide_id,
            "ns-attest",
            "older local content",
            "2026-06-01T00:00:00Z",
        );
        older.metadata = json!({ "agent_id": agent, "scope": "collective" });
        db::insert(&local, &older).expect("insert older local");
    }

    {
        let remote = db::open(&remote_path).expect("open remote");
        let mut newer = sample_memory(
            &collide_id,
            "ns-attest",
            "newer signed remote content",
            "2026-06-01T01:00:00Z",
        );
        // Same genesis `created_at` as the local row (real update semantics) with
        // newer `updated_at` so the SignableWrite signature commits to the exact
        // merged row's `(agent_id, namespace, title, kind, created_at, content)`.
        newer.created_at = "2026-06-01T00:00:00+00:00".to_string();
        newer.updated_at = "2026-06-01T01:00:00+00:00".to_string();
        let content_hash = ai_memory::identity::attest::content_sha256(&newer.content);
        let signable = ai_memory::identity::sign::SignableWrite {
            agent_id: agent,
            namespace: &newer.namespace,
            title: &newer.title,
            kind: newer.memory_kind.as_str(),
            created_at: &newer.created_at,
            content_sha256: &content_hash,
        };
        let sig = ai_memory::identity::sign::sign_write(&kp, &signable).expect("sign write");
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig);
        newer.metadata = json!({
            "agent_id": agent,
            "scope": "collective",
            "attest_level": "agent_attested",
            "write_signature": sig_b64,
        });
        db::insert(&remote, &newer).expect("insert signed remote");
    }

    let args = cli_sync::SyncArgs {
        remote_db: remote_path,
        direction: "pull".to_string(),
        trust_source: true,
        dry_run: false,
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let rc = cli_sync::run(&local_path, &args, true, Some(agent), &mut out).expect("sync run");
    assert_eq!(rc, 0);

    let local = db::open(&local_path).expect("reopen local");
    let live = db::get(&local, &collide_id)
        .expect("get live")
        .expect("live exists");
    assert_eq!(live.content, "newer signed remote content");
    assert_eq!(
        live.metadata
            .get("attest_level")
            .and_then(serde_json::Value::as_str),
        Some("agent_attested"),
        "R2 Blocker 6: reconciled agent_attested update MUST preserve agent_attested (stdout={})",
        String::from_utf8_lossy(&stdout)
    );
}
