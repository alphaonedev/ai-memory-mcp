// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8855 round 2, ruling (e) and #9401 backend parity on Postgres: the store,
//! federation receive (`apply_remote_memory`), L4 `capture_turn_idempotent`,
//! and L2 `recover_turn_idempotent` funnels mask credential hits and refuse a
//! write whose redacted copy still screens as a hit, with the exact reason,
//! storing no row. The SQLite cells live in `tests/secret_screen_round2_8855.rs`.
//!
//! Failure messages carry a cell id and a SHA-256 prefix, never an input.
// consolidated: promoted inner attribute to parent module

//
#[allow(unused_imports)]
use crate::common;
use ai_memory::store::MemoryStoreCore;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

use ai_memory::models::{
    CaptureTurnWrite, ConfidenceSource, Memory, MemoryKind, RecoverTurnWrite, Tier,
};
use ai_memory::secret_screen::{
    KIND_RESIDUAL, REDACTION_PLACEHOLDER, SecretScreenMode, set_screen_mode,
};
use ai_memory::signed_events::SignedEvent;
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, StoreError};
#[allow(unused_imports)]
use common::pg_barrier;
use sha2::{Digest, Sha256};

const PW: &str = concat!("Xk9m", "Q2vLp7Rw");
const KIND_PASSWORD: &str = "password_assignment";
const SCRATCH_PREFIX: &str = "sscreen_r2_8855";
const EXTENSIONS: &[&str] = &["vector", "age"];

fn residual_reason(kinds: &[&str]) -> String {
    format!(
        "invalid input: content rejected: credential material remains after redaction ({}); \
         the write is refused and no row is stored",
        kinds.join(", ")
    )
}

fn tag(cell: &str, input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let hex = hex::encode(&digest[..6]);
    format!("cell={cell} sha256={hex}")
}

fn mem(namespace: &str, content: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: namespace.to_string(),
        title: format!("round2 pg funnel cell {}", uuid::Uuid::new_v4().simple()),
        content: content.to_string(),
        tags: vec!["round2-8855".to_string()],
        priority: 5,
        confidence: 1.0,
        source: "system".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({ "agent_id": "ai:test:round2-8855" }),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: vec![],
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        ..Memory::default()
    }
}

fn capture_write(m: Memory, turn_index: i64) -> CaptureTurnWrite {
    let digest = Sha256::digest(m.id.as_bytes()).to_vec();
    let now = chrono::Utc::now().to_rfc3339();
    let session_id = format!("sess-{}", uuid::Uuid::new_v4().simple());
    CaptureTurnWrite {
        memory: m,
        sha256: digest.clone(),
        host_kind: "claude-code".to_string(),
        host_session_id: session_id,
        host_turn_index: turn_index,
        recovered_at_ms: chrono::Utc::now().timestamp_millis(),
        signed_event: SignedEvent {
            id: uuid::Uuid::new_v4().to_string(),
            agent_id: "ai:test:round2-8855".to_string(),
            event_type: "capture_turn".to_string(),
            payload_hash: digest,
            signature: None,
            attest_level: "unsigned".to_string(),
            timestamp: now,
            ..SignedEvent::default()
        },
    }
}

fn recover_write(m: Memory, turn_index: i64) -> RecoverTurnWrite {
    let norm = Sha256::digest(format!("norm:{}", m.id).as_bytes()).to_vec();
    let raw = Sha256::digest(format!("raw:{}", m.id).as_bytes()).to_vec();
    RecoverTurnWrite {
        memory: m,
        normalized_sha256: norm,
        raw_sha256: raw,
        host_kind: "claude-code".to_string(),
        transcript_path: "/var/empty/round2-8855.jsonl".to_string(),
        host_session_id: Some(format!("rec-sess-{}", uuid::Uuid::new_v4().simple())),
        host_turn_index: Some(turn_index),
        recovered_at_ms: chrono::Utc::now().timestamp_millis(),
    }
}

fn admin_url() -> Option<String> {
    let url = common::pg_isolate::isolated_url();
    if url.is_none() {
        assert!(
            std::env::var("CI").is_err(),
            "CI is set but AI_MEMORY_TEST_POSTGRES_URL is unset: the PG cell must run, not skip"
        );
        eprintln!("test skipped: AI_MEMORY_TEST_POSTGRES_URL not set");
    }
    url
}

async fn open_scratch_pg(admin: &str) -> (pg_barrier::ScratchDb, PostgresStore) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let _ = key_dir_sandbox::pin();
    let db = pg_barrier::ScratchDb::create(admin, SCRATCH_PREFIX)
        .await
        .expect("create scratch database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&db.url())
        .await
        .expect("connect scratch database for extensions");
    for ext in EXTENSIONS {
        sqlx::raw_sql(&format!("CREATE EXTENSION IF NOT EXISTS {ext}"))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("CREATE EXTENSION {ext}: {e}"));
    }
    pool.close().await;
    let store = PostgresStore::connect(&db.url())
        .await
        .expect("PostgresStore::connect failed on scratch database");
    (db, store)
}

fn residual_cells() -> Vec<(&'static str, String, Vec<&'static str>)> {
    vec![
        (
            "e.pg.zw.in.key",
            format!("pass\u{200b}word={PW}"),
            vec![KIND_PASSWORD, KIND_RESIDUAL],
        ),
        (
            "e.pg.fullwidth.key",
            format!("\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}={PW}"),
            vec![KIND_PASSWORD, KIND_RESIDUAL],
        ),
        (
            "e.pg.percent.url",
            format!("postgres%3A%2F%2Fsvc%3A{PW}%40db.internal%2Fx"),
            vec![KIND_RESIDUAL, "url_userinfo_password"],
        ),
    ]
}

#[tokio::test]
#[ignore = "requires AI_MEMORY_TEST_POSTGRES_URL (live postgres); run with --include-ignored"]
async fn pg_store_and_receive_funnels_refuse_residual_round2_8855() {
    set_screen_mode(SecretScreenMode::Redact);
    let Some(admin_url) = admin_url() else {
        return;
    };
    let (_scratch, pg) = open_scratch_pg(&admin_url).await;
    let admin = CallerContext::for_admin("operator:test-round2-8855");
    let ns = format!("round2-8855-{}", uuid::Uuid::new_v4().simple());
    let mut failures = Vec::new();
    for (idx, (id, input, kinds)) in residual_cells().into_iter().enumerate() {
        let want = residual_reason(&kinds);
        let stored = mem(&ns, &input);
        let received = mem(&ns, &input);
        let captured = capture_write(mem(&ns, &input), i64::try_from(idx).unwrap_or(0));
        let captured_id = captured.memory.id.clone();
        let recovered = recover_write(mem(&ns, &input), i64::try_from(idx).unwrap_or(0));
        let recovered_id = recovered.memory.id.clone();
        for (funnel, mem_id, result) in [
            (
                "store",
                stored.id.as_str(),
                pg.store(&admin, &stored).await.map(|_| ()),
            ),
            (
                "apply_remote_memory",
                received.id.as_str(),
                ai_memory::store::MemoryStoreFederation::apply_remote_memory(
                    &pg, &admin, &received,
                )
                .await
                .map(|_| ()),
            ),
            (
                "capture_turn_idempotent",
                captured_id.as_str(),
                ai_memory::store::MemoryStoreBatchEmbed::capture_turn_idempotent(
                    &pg, &admin, &captured,
                )
                .await
                .map(|_| ()),
            ),
            (
                "recover_turn_idempotent",
                recovered_id.as_str(),
                ai_memory::store::MemoryStoreBatchEmbed::recover_turn_idempotent(
                    &pg, &admin, &recovered,
                )
                .await
                .map(|_| ()),
            ),
        ] {
            match result {
                Ok(()) => failures.push(format!("{} via {funnel}: stored", tag(id, &input))),
                Err(e) if e.to_string() == want => {}
                Err(e) => failures.push(format!(
                    "{} via {funnel}: different reason (len {})",
                    tag(id, &input),
                    e.to_string().len()
                )),
            }
            match pg.get(&admin, mem_id).await {
                Err(StoreError::NotFound { .. }) => {}
                Ok(_) => failures.push(format!("{} via {funnel}: a row exists", tag(id, &input))),
                Err(e) => failures.push(format!(
                    "{} via {funnel}: get failed (len {})",
                    tag(id, &input),
                    e.to_string().len()
                )),
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[tokio::test]
#[ignore = "requires AI_MEMORY_TEST_POSTGRES_URL (live postgres); run with --include-ignored"]
async fn pg_capture_and_recover_mask_credentials_9401() {
    set_screen_mode(SecretScreenMode::Redact);
    let Some(admin_url) = admin_url() else {
        return;
    };
    let (_scratch, pg) = open_scratch_pg(&admin_url).await;
    let admin = CallerContext::for_admin("operator:test-round2-8855");
    let ns = format!("round2-9401-{}", uuid::Uuid::new_v4().simple());
    let plain = format!("password={PW}");
    let expected = format!("password={REDACTION_PLACEHOLDER}");

    let cap = capture_write(mem(&ns, &plain), 1);
    let cap_res =
        ai_memory::store::MemoryStoreBatchEmbed::capture_turn_idempotent(&pg, &admin, &cap)
            .await
            .expect("capture_turn_idempotent masks credential hit");
    let cap_row = pg
        .get(&admin, &cap_res.memory_id)
        .await
        .expect("fetch captured row");
    assert_eq!(
        cap_row.content, expected,
        "capture_turn_idempotent must store redacted content, not raw credential"
    );

    let rec = recover_write(mem(&ns, &plain), 2);
    let rec_res =
        ai_memory::store::MemoryStoreBatchEmbed::recover_turn_idempotent(&pg, &admin, &rec)
            .await
            .expect("recover_turn_idempotent masks credential hit");
    let rec_row = pg
        .get(&admin, &rec_res.memory_id)
        .await
        .expect("fetch recovered row");
    assert_eq!(
        rec_row.content, expected,
        "recover_turn_idempotent must store redacted content, not raw credential"
    );
}
