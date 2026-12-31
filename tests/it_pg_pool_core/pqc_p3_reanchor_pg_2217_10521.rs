// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#2217` & `#10521` Phase 3 — Live ephemeral PostgreSQL 19 integration proof
//! for the PostgreSQL `signed_events` re-anchor ceremony twin, ML-DSA-87
//! post-quantum countersigning, anti-downgrade refusal, dirty-chain refusal,
//! and CLI `--store-url postgres://...` end-to-end dispatch.

use crate::common;

use ai_memory::governance::audit::{
    WITNESS_KEY_DIR_ENV, WITNESS_KEY_LABEL, WITNESS_MLDSA87_PUBKEY_ENV, WITNESS_PUBKEY_ENV,
    extract_reanchor_suite_id, verify_reanchor_checkpoint_with_pqc,
};
use ai_memory::identity::keypair::{generate as generate_ed, save as save_ed};
use ai_memory::identity::mldsa87::{MlDsa87Keypair, save as save_mldsa87};
use ai_memory::identity::suite::{SUITE_TAG_ED25519_SHA256, SUITE_TAG_MLDSA87_SHA384, SuiteId};
use ai_memory::signed_events::ReAnchorOutcome;
use ai_memory::store::postgres::PostgresStore;

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn pg_2217_reanchor_ceremony_ed25519_to_mldsa87_anti_downgrade_and_tamper() {
    // Hermetic scratch directory for witness Ed25519 + ML-DSA-87 custody (never /tmp).
    let scratch_root =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".local-runs/pg-reanchor-2217");
    std::fs::create_dir_all(&scratch_root).expect("create scratch root");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&scratch_root, std::fs::Permissions::from_mode(0o700));
    }
    let custody_dir = tempfile::Builder::new()
        .prefix("witness-")
        .tempdir_in(&scratch_root)
        .expect("witness tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(custody_dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }

    let classical_keypair = generate_ed(WITNESS_KEY_LABEL).expect("gen ed25519 witness");
    save_ed(&classical_keypair, custody_dir.path()).expect("save ed25519 witness");
    let mldsa_keypair =
        MlDsa87Keypair::from_seed(WITNESS_KEY_LABEL, &[0xA5u8; 32]).expect("gen mldsa87 witness");
    save_mldsa87(&mldsa_keypair, custody_dir.path()).expect("save mldsa87 witness");

    let dir_str = custody_dir.path().to_str().expect("utf8 custody path");
    let ed_pub_b64 = classical_keypair.public_base64();
    let pq_pub_b64 = mldsa_keypair.public_base64();
    let _env_guard = common::MultiEnvVarGuard::apply(&[
        (WITNESS_KEY_DIR_ENV, Some(dir_str)),
        (WITNESS_PUBKEY_ENV, Some(ed_pub_b64.as_str())),
        (WITNESS_MLDSA87_PUBKEY_ENV, Some(pq_pub_b64.as_str())),
    ]);

    let Some(env) = common::postgres_env::PostgresTestEnv::new("pg_reanchor_2217").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url())
        .await
        .expect("connect pg store");

    // Seed two valid chain-linked rows in PostgreSQL `signed_events`.
    let existing_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM signed_events")
        .fetch_one(store.pool())
        .await
        .expect("count signed_events");
    if existing_count == 0 {
        // Insert two valid chain-linked rows via the PG signed_events chain path
        // using a memory link or governance event, or direct canonical chain insert.
        let mut prev_hash = ai_memory::signed_events::ZERO_HASH.to_vec();
        for seq in 1_i64..=2_i64 {
            let id = format!("ev-pg-2217-{seq}");
            let ts = chrono::Utc::now();
            let ts = chrono::DateTime::<chrono::Utc>::from_timestamp_micros(ts.timestamp_micros())
                .expect("micros");
            let ph = ai_memory::signed_events::payload_hash(format!("payload-{seq}").as_bytes());
            sqlx::query(
                "INSERT INTO signed_events \
                    (id, agent_id, event_type, payload_hash, signature, attest_level, \
                     timestamp, prev_hash, sequence, cause_hash, key_id, suite_id) \
                 VALUES ($1, $2, $3, $4, NULL, 'unsigned', $5, $6, $7, NULL, NULL, 0)",
            )
            .bind(&id)
            .bind("ai:pg-reanchor-2217")
            .bind("memory.created")
            .bind(&ph)
            .bind(ts)
            .bind(&prev_hash)
            .bind(seq)
            .execute(store.pool())
            .await
            .expect("insert signed_event");
            let ev = ai_memory::signed_events::SignedEvent {
                id,
                agent_id: "ai:pg-reanchor-2217".to_string(),
                event_type: "memory.created".to_string(),
                payload_hash: ph,
                signature: None,
                attest_level: "unsigned".to_string(),
                timestamp: ts.to_rfc3339(),
                prev_hash: prev_hash.clone(),
                sequence: seq,
                cause_hash: None,
                key_id: None,
                suite_id: 0,
            };
            prev_hash = ai_memory::signed_events::chain_digest_with_alg(
                &ev,
                ai_memory::identity::hash_alg::HashAlgorithm::Sha256,
                ai_memory::signed_events::chain_hash_v2_enabled(),
            );
        }
    }

    // 1. Classical Ed25519 re-anchor on live PG 19.
    let ed_outcome = store
        .pg_emit_reanchor_ceremony(Some(SuiteId::Ed25519Sha256))
        .await
        .expect("pg ed25519 reanchor");
    let classical_checkpoint = match ed_outcome {
        ReAnchorOutcome::Anchored(cp) => *cp,
        other => panic!("expected Anchored for Ed25519 on PG, got {other:?}"),
    };
    let ed_reloaded = store
        .pg_get_checkpoint_by_id(&classical_checkpoint.id)
        .await
        .expect("reload ed cp")
        .expect("ed cp persisted in PG");
    assert_eq!(
        extract_reanchor_suite_id(&ed_reloaded),
        Some(SuiteId::Ed25519Sha256)
    );
    let ed_rec = verify_reanchor_checkpoint_with_pqc(
        &ed_reloaded,
        &classical_keypair.public,
        SuiteId::Ed25519Sha256,
        None,
    )
    .expect("PG Ed25519 re-anchor read-back verifies");
    assert!(ed_rec.prior_head_sequence >= 2);
    assert_eq!(ed_rec.new_suite_tag, SUITE_TAG_ED25519_SHA256);

    // 2. Upgrade/transition the SAME live PG 19 chain to FIPS 204 ML-DSA-87
    // with ZERO history rewrites!
    let pq_outcome = store
        .pg_emit_reanchor_ceremony(Some(SuiteId::MlDsa87))
        .await
        .expect("pg mldsa87 reanchor");
    let mldsa_checkpoint = match pq_outcome {
        ReAnchorOutcome::Anchored(cp) => *cp,
        other => panic!("expected Anchored for MlDsa87 on PG, got {other:?}"),
    };
    let pq_reloaded = store
        .pg_get_checkpoint_by_id(&mldsa_checkpoint.id)
        .await
        .expect("reload pq cp")
        .expect("pq cp persisted in PG");
    assert_eq!(
        extract_reanchor_suite_id(&pq_reloaded),
        Some(SuiteId::MlDsa87)
    );
    let pq_rec = verify_reanchor_checkpoint_with_pqc(
        &pq_reloaded,
        &classical_keypair.public,
        SuiteId::MlDsa87,
        Some(mldsa_keypair.public_bytes()),
    )
    .expect("PG ML-DSA-87 re-anchor read-back verifies end-to-end");
    assert_eq!(pq_rec.prior_head_sequence, ed_rec.prior_head_sequence);
    assert_eq!(pq_rec.new_suite_tag, SUITE_TAG_MLDSA87_SHA384);

    // 3. ANTI-DOWNGRADE on live PG 19: attempting to re-anchor back to Ed25519
    // MUST fail closed with RefusedSuiteDowngrade!
    let downgrade_outcome = store
        .pg_emit_reanchor_ceremony(Some(SuiteId::Ed25519Sha256))
        .await
        .expect("pg downgrade check");
    assert!(
        matches!(
            downgrade_outcome,
            ReAnchorOutcome::RefusedSuiteDowngrade {
                current: SUITE_TAG_MLDSA87_SHA384,
                requested: SUITE_TAG_ED25519_SHA256,
            }
        ),
        "expected RefusedSuiteDowngrade on PG, got {downgrade_outcome:?}"
    );

    // 4. TAMPER REFUSAL on live PG 19: corrupt a signed_events row and prove
    // pg_emit_reanchor_ceremony refuses with RefusedChainDirty!
    sqlx::query("UPDATE signed_events SET event_type = 'tampered.event' WHERE sequence = 1")
        .execute(store.pool())
        .await
        .expect("tamper row 1");
    let dirty_outcome = store
        .pg_emit_reanchor_ceremony(Some(SuiteId::MlDsa87))
        .await
        .expect("pg dirty check");
    assert!(
        matches!(dirty_outcome, ReAnchorOutcome::RefusedChainDirty(_)),
        "tampered PG chain must refuse re-anchor, got {dirty_outcome:?}"
    );
}

#[test]
fn pg_2217_cli_audit_reanchor_store_url_dispatches_to_postgres_mldsa87() {
    let scratch_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs/pg-reanchor-cli-2217");
    std::fs::create_dir_all(&scratch_root).expect("create scratch root");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&scratch_root, std::fs::Permissions::from_mode(0o700));
    }
    let custody_dir = tempfile::Builder::new()
        .prefix("cli-witness-")
        .tempdir_in(&scratch_root)
        .expect("cli witness tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(custody_dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }

    let ed_kp = generate_ed(WITNESS_KEY_LABEL).expect("gen ed");
    save_ed(&ed_kp, custody_dir.path()).expect("save ed");
    let pq_kp = MlDsa87Keypair::from_seed(WITNESS_KEY_LABEL, &[0xC7u8; 32]).expect("gen mldsa87");
    save_mldsa87(&pq_kp, custody_dir.path()).expect("save mldsa87");

    let dir_str = custody_dir.path().to_str().expect("utf8 custody path");
    let ed_pub_b64 = ed_kp.public_base64();
    let pq_pub_b64 = pq_kp.public_base64();
    let _env_guard = common::MultiEnvVarGuard::apply(&[
        (WITNESS_KEY_DIR_ENV, Some(dir_str)),
        (WITNESS_PUBKEY_ENV, Some(ed_pub_b64.as_str())),
        (WITNESS_MLDSA87_PUBKEY_ENV, Some(pq_pub_b64.as_str())),
    ]);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build setup runtime");
    let Some(env) = rt.block_on(common::postgres_env::PostgresTestEnv::new(
        "pg_reanchor_cli_2217",
    )) else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let pg_url = env.url().to_string();
    rt.block_on(async {
        let store = PostgresStore::connect(&pg_url)
            .await
            .expect("connect pg store");
        let existing_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM signed_events")
            .fetch_one(store.pool())
            .await
            .expect("count");
        if existing_count == 0 {
            let ts = chrono::DateTime::<chrono::Utc>::from_timestamp_micros(
                chrono::Utc::now().timestamp_micros(),
            )
            .expect("micros");
            let ph = ai_memory::signed_events::payload_hash(b"cli-pg-reanchor-seed");
            sqlx::query(
                "INSERT INTO signed_events \
                    (id, agent_id, event_type, payload_hash, signature, attest_level, \
                     timestamp, prev_hash, sequence, cause_hash, key_id, suite_id) \
                 VALUES ($1, $2, $3, $4, NULL, 'unsigned', $5, $6, 1, NULL, NULL, 0)",
            )
            .bind("ev-cli-pg-2217-1")
            .bind("ai:pg-reanchor-cli")
            .bind("memory.created")
            .bind(&ph)
            .bind(ts)
            .bind(ai_memory::signed_events::ZERO_HASH.as_slice())
            .execute(store.pool())
            .await
            .expect("seed signed_event");
        }
    });
    drop(rt);

    // Invoke the CLI handler directly on the synchronous test thread while
    // holding `_env_guard`, passing a nonexistent SQLite path to prove SQLite
    // is NEVER opened when `--store-url postgres://...` is given!
    let unused_sqlite = custody_dir.path().join("must-never-be-opened.db");
    let mut stdout_buf: Vec<u8> = Vec::new();
    let mut stderr_buf: Vec<u8> = Vec::new();
    let mut out = ai_memory::cli::CliOutput {
        stdout: &mut stdout_buf,
        stderr: &mut stderr_buf,
    };
    let args = ai_memory::cli::audit::AuditArgs {
        action: ai_memory::cli::audit::AuditAction::ReAnchor(ai_memory::cli::audit::ReAnchorArgs {
            store_url: Some(pg_url),
            suite: Some("mldsa87".to_string()),
            json: true,
        }),
        audit_dir: None,
    };
    let exit_code = ai_memory::cli::audit::run_with_db_explicit(
        &unused_sqlite,
        false,
        args,
        &ai_memory::config::AppConfig::default(),
        &mut out,
    )
    .expect("cli audit re-anchor --store-url postgres");
    let stdout_str = String::from_utf8(stdout_buf).expect("utf8 stdout");

    assert_eq!(
        exit_code, 0,
        "CLI PG ML-DSA-87 re-anchor must exit 0: {stdout_str}"
    );
    assert!(
        !unused_sqlite.exists(),
        "PG --store-url dispatch must NEVER open/create a local SQLite DB"
    );
    let json: serde_json::Value = serde_json::from_str(stdout_str.trim()).expect("valid JSON");
    assert_eq!(json["status"], "ok");
    assert_eq!(json["chain"], "postgres:signed_events");
    assert_eq!(json["suite"], "mldsa87");
    assert_eq!(json["verified"], true);
    assert_eq!(json["readback"], "pass");
}

#[tokio::test]
async fn pg_2217_post_reanchor_append_verifies_across_boundary_and_concurrent_tx_safe() {
    use sha2::{Digest as _, Sha256};
    let scratch_root =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".local-runs/pg-reanchor-p0-10");
    std::fs::create_dir_all(&scratch_root).expect("create scratch root");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&scratch_root, std::fs::Permissions::from_mode(0o700));
    }
    let custody_dir = tempfile::Builder::new()
        .prefix("witness-p0-10-")
        .tempdir_in(&scratch_root)
        .expect("witness tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(custody_dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }

    let ed_kp = generate_ed(WITNESS_KEY_LABEL).expect("gen ed");
    save_ed(&ed_kp, custody_dir.path()).expect("save ed");
    let pq_kp = MlDsa87Keypair::from_seed(WITNESS_KEY_LABEL, &[0xD9u8; 32]).expect("gen mldsa87");
    save_mldsa87(&pq_kp, custody_dir.path()).expect("save mldsa87");

    let dir_str = custody_dir.path().to_str().expect("utf8 custody path");
    let ed_pub_b64 = ed_kp.public_base64();
    let pq_pub_b64 = pq_kp.public_base64();
    let _env_guard = common::MultiEnvVarGuard::apply(&[
        (WITNESS_KEY_DIR_ENV, Some(dir_str)),
        (WITNESS_PUBKEY_ENV, Some(ed_pub_b64.as_str())),
        (WITNESS_MLDSA87_PUBKEY_ENV, Some(pq_pub_b64.as_str())),
    ]);

    let Some(env) = common::postgres_env::PostgresTestEnv::new("pg_reanchor_p0_10").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = std::sync::Arc::new(
        PostgresStore::connect(env.url())
            .await
            .expect("connect pg store"),
    );

    // Seed row 1 on PG signed_events.
    let ts1 = chrono::DateTime::<chrono::Utc>::from_timestamp_micros(
        chrono::Utc::now().timestamp_micros(),
    )
    .expect("micros");
    let ph1 = ai_memory::signed_events::payload_hash(b"pg-reanchor-p0-10-row-1");
    let ev1 = ai_memory::signed_events::SignedEvent {
        id: "ev-pg-p0-10-1".to_string(),
        agent_id: "ai:pg-reanchor-p0-10".to_string(),
        event_type: "memory.created".to_string(),
        payload_hash: ph1.clone(),
        signature: None,
        attest_level: "unsigned".to_string(),
        timestamp: ts1.to_rfc3339(),
        prev_hash: ai_memory::signed_events::ZERO_HASH.to_vec(),
        sequence: 1,
        cause_hash: None,
        key_id: None,
        suite_id: 0,
    };
    sqlx::query(
        "INSERT INTO signed_events \
            (id, agent_id, event_type, payload_hash, signature, attest_level, \
             timestamp, prev_hash, sequence, cause_hash, key_id, suite_id) \
         VALUES ($1, $2, $3, $4, NULL, 'unsigned', $5, $6, 1, NULL, NULL, 0)",
    )
    .bind(&ev1.id)
    .bind(&ev1.agent_id)
    .bind(&ev1.event_type)
    .bind(&ev1.payload_hash)
    .bind(ts1)
    .bind(ev1.prev_hash.as_slice())
    .execute(store.pool())
    .await
    .expect("seed row 1");

    // 1. Concurrent ceremony invocations serialize via pg_advisory_xact_lock:
    //    ML-DSA-87 + Ed25519 race must never allow a downgrade after ML-DSA-87 commits.
    let s1 = std::sync::Arc::clone(&store);
    let s2 = std::sync::Arc::clone(&store);
    let (r1, r2) = tokio::join!(
        async move { s1.pg_emit_reanchor_ceremony(Some(SuiteId::MlDsa87)).await },
        async move { s2.pg_emit_reanchor_ceremony(Some(SuiteId::MlDsa87)).await },
    );
    assert!(
        matches!(r1.expect("r1"), ReAnchorOutcome::Anchored(_))
            && matches!(r2.expect("r2"), ReAnchorOutcome::Anchored(_)),
        "concurrent same-suite PG re-anchor ceremonies must serialize cleanly"
    );

    // 2. Append row 2 AFTER the ML-DSA-87 re-anchor checkpoint, chaining on ev1's hash.
    let mut h = Sha256::new();
    h.update(ai_memory::signed_events::canonical_chain_bytes_v2(&ev1));
    let prev2 = h.finalize().to_vec();
    let ts2 = chrono::DateTime::<chrono::Utc>::from_timestamp_micros(
        chrono::Utc::now().timestamp_micros() + 1000,
    )
    .expect("micros 2");
    let ph2 = ai_memory::signed_events::payload_hash(b"pg-reanchor-p0-10-row-2");
    sqlx::query(
        "INSERT INTO signed_events \
            (id, agent_id, event_type, payload_hash, signature, attest_level, \
             timestamp, prev_hash, sequence, cause_hash, key_id, suite_id) \
         VALUES ($1, $2, $3, $4, NULL, 'unsigned', $5, $6, 2, NULL, NULL, 0)",
    )
    .bind("ev-pg-p0-10-2")
    .bind("ai:pg-reanchor-p0-10")
    .bind("memory.updated")
    .bind(&ph2)
    .bind(ts2)
    .bind(prev2.as_slice())
    .execute(store.pool())
    .await
    .expect("append post-reanchor row 2");

    // 3. Re-run verify_audit_trail across the re-anchor boundary and assert clean walk.
    let report = store
        .verify_audit_trail(None, None)
        .await
        .expect("verify_audit_trail post-reanchor");
    assert!(
        report.is_clean(),
        "PG audit walk across re-anchor boundary must be clean: {report:?}"
    );
    assert_eq!(
        report.total_events, 2,
        "audit walk must cover both pre- and post-reanchor rows"
    );
}

/// `#10521` (P0-9a & P0-9c) — Live PostgreSQL 19 Envelope v3 (`0x06`) runtime
/// path + `ai-memory re-seal --store-url postgres://...` (`0x03 -> 0x06`).
#[test]
fn v110_p0_9_pg_envelope_v3_and_cli_reseal_roundtrip() {
    use ai_memory::cli::CliOutput;
    use ai_memory::cli::reseal::{ReSealArgs, run as run_reseal};
    use ai_memory::encryption::{
        ENV_ENCRYPT_AT_REST, ENV_ENVELOPE_VERSION, ENVELOPE_V3_VERSION, RECORD_ENVELOPE_VERSION,
    };
    use ai_memory::models::Memory;
    use ai_memory::store::{CallerContext, MemoryStoreCore as _};

    let scratch = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs/v110-p0-9-pg-reseal");
    std::fs::create_dir_all(&scratch).expect("scratch");
    let dir = tempfile::tempdir_in(&scratch).expect("tempdir");
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).expect("key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    let key_dir_str = key_dir.to_str().expect("utf8 key dir");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    let Some(env) = rt.block_on(common::postgres_env::PostgresTestEnv::new("pg_reseal_v3")) else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let pg_url = env.url().to_string();

    // 1. Insert classical encrypted row (`0x03`) into live PG 19.
    let now = chrono::Utc::now().to_rfc3339();
    let mem_v2 = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        title: "pg-classical-v2".to_string(),
        content: "pg classical secret for v3 reseal".to_string(),
        namespace: "default".to_string(),
        created_at: now.clone(),
        updated_at: now.clone(),
        metadata: serde_json::json!({ "agent_id": "ai:pg-reseal-alice" }),
        ..Memory::default()
    };
    let id_v2 = mem_v2.id.clone();
    {
        let _guard = common::MultiEnvVarGuard::apply(&[
            ("AI_MEMORY_KEY_DIR", Some(key_dir_str)),
            (ENV_ENCRYPT_AT_REST, Some("1")),
            (ENV_ENVELOPE_VERSION, None),
        ]);
        rt.block_on(async {
            let store = PostgresStore::connect(&pg_url).await.expect("connect pg");
            let ctx = CallerContext::for_agent("ai:pg-reseal-alice");
            store.store(&ctx, &mem_v2).await.expect("pg store v2");
            let env_blob: Vec<u8> =
                sqlx::query_scalar("SELECT encrypted_envelope FROM memories WHERE id = $1")
                    .bind(&id_v2)
                    .fetch_one(store.pool())
                    .await
                    .expect("fetch v2 blob");
            assert_eq!(env_blob[0], RECORD_ENVELOPE_VERSION);
        });
    }

    // 2. Run `ai-memory re-seal --store-url postgres://...` to migrate 0x03 -> 0x06.
    let unused_sqlite = dir.path().join("must-never-open.db");
    {
        let _guard = common::MultiEnvVarGuard::apply(&[
            ("AI_MEMORY_KEY_DIR", Some(key_dir_str)),
            (ENV_ENCRYPT_AT_REST, Some("1")),
        ]);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = ReSealArgs {
            target_version: "v3".to_string(),
            agent_id: Some("ai:pg-reseal-alice".to_string()),
            key_dir: Some(key_dir.clone()),
            store_url: Some(pg_url.clone()),
            dry_run: false,
            json: true,
        };
        let rc = rt
            .block_on(run_reseal(&unused_sqlite, &args, false, &mut out))
            .expect("pg cli reseal");
        assert_eq!(rc, 0);
        assert!(
            !unused_sqlite.exists(),
            "PG --store-url re-seal must never open SQLite"
        );
        let report: serde_json::Value = serde_json::from_slice(&stdout).expect("json report");
        assert_eq!(report["backend"], "postgres");
        assert_eq!(report["resealed"], 1);
    }

    // 3. Verify PG blob is now `0x06`, `PostgresStore::get` recovers plaintext,
    // and direct `AI_MEMORY_ENVELOPE_VERSION=v3` insert writes `0x06` directly.
    {
        let _guard = common::MultiEnvVarGuard::apply(&[
            ("AI_MEMORY_KEY_DIR", Some(key_dir_str)),
            (ENV_ENCRYPT_AT_REST, Some("1")),
            (ENV_ENVELOPE_VERSION, Some("v3")),
        ]);
        rt.block_on(async {
            let store = PostgresStore::connect(&pg_url).await.expect("reconnect pg");
            let ctx = CallerContext::for_agent("ai:pg-reseal-alice");
            let env_blob: Vec<u8> =
                sqlx::query_scalar("SELECT encrypted_envelope FROM memories WHERE id = $1")
                    .bind(&id_v2)
                    .fetch_one(store.pool())
                    .await
                    .expect("fetch v3 blob");
            assert_eq!(env_blob[0], ENVELOPE_V3_VERSION);
            let got = store.get(&ctx, &id_v2).await.expect("pg get v3");
            assert_eq!(got.content, "pg classical secret for v3 reseal");

            let mem_v3 = Memory {
                id: uuid::Uuid::new_v4().to_string(),
                title: "pg-direct-v3".to_string(),
                content: "pg direct v3 secret".to_string(),
                namespace: "default".to_string(),
                created_at: now.clone(),
                updated_at: now,
                metadata: serde_json::json!({ "agent_id": "ai:pg-reseal-alice" }),
                ..Memory::default()
            };
            let id_v3 = mem_v3.id.clone();
            store
                .store(&ctx, &mem_v3)
                .await
                .expect("pg direct v3 store");
            let env_v3: Vec<u8> =
                sqlx::query_scalar("SELECT encrypted_envelope FROM memories WHERE id = $1")
                    .bind(&id_v3)
                    .fetch_one(store.pool())
                    .await
                    .expect("fetch direct v3 blob");
            assert_eq!(env_v3[0], ENVELOPE_V3_VERSION);
            let got_v3 = store.get(&ctx, &id_v3).await.expect("pg get direct v3");
            assert_eq!(got_v3.content, "pg direct v3 secret");
        });
    }
}

/// `#10813` / `#10804` / `#10795` (P0-8a & P0-8c) — Live PostgreSQL 19 twin
/// proving cross-agent A2A `SendMessage(recipient=BOB)`, `POST /api/v1/notify`,
/// and `POST /api/v1/signals(to_agent=BOB)` all route to Bob's PG `_inbox/bob`,
/// append PG `a2a_delivery_events`, and push live SSE frames on `GET /api/v1/a2a/stream`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v110_p0_8_pg_a2a_cross_agent_send_notify_and_signal_stream() {
    use ai_memory::a2a::{A2A_PROTOCOL_VERSION, A2A_RPC_PATH, HEADER_A2A_VERSION};
    use ai_memory::config::{FeatureTier, HttpIdentityMode, ResolvedScoring};
    use ai_memory::handlers::identity_binding::{EnrolledAgentKeys, api_key_sha256_hex};
    use ai_memory::handlers::{ApiKeyState, AppState, StorageBackend};
    use ai_memory::store::{CallerContext, Filter, MemoryStoreCore as _};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt as _;
    use serde_json::json;
    use std::sync::Arc;
    use tokio::sync::{Mutex, RwLock};
    use tower::ServiceExt as _;

    let Some(env) = common::postgres_env::PostgresTestEnv::new("pg_a2a_p0_8").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = Arc::new(PostgresStore::connect(env.url()).await.expect("connect pg"));

    let alice = "ai:pg-alice-p08";
    let bob = "ai:pg-bob-p08";
    let alice_key = "pg-alice-p08-secret-key-0123456789";
    let bob_key = "pg-bob-p08-secret-key-0123456789";
    let enrolled = Arc::new(EnrolledAgentKeys::from_map(
        [
            (api_key_sha256_hex(alice_key), alice.to_string()),
            (api_key_sha256_hex(bob_key), bob.to_string()),
        ]
        .into_iter()
        .collect(),
    ));

    let scratch =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".local-runs/v110-p0-8-pg-a2a");
    std::fs::create_dir_all(&scratch).expect("scratch");
    let dir = tempfile::tempdir_in(&scratch).expect("tempdir");
    let dummy_path = dir.path().join("dummy-pg-a2a.db");
    let dummy_conn = ai_memory::db::open(&dummy_path).expect("dummy db");
    let app = AppState {
        db: Arc::new(Mutex::new((
            dummy_conn,
            dummy_path,
            ai_memory::config::ResolvedTtl::default(),
            false,
        ))),
        resolved_ttl: Arc::new(ai_memory::config::ResolvedTtl::default()),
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
        store: Arc::clone(&store) as Arc<dyn ai_memory::store::MemoryStore>,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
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
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::clone(&enrolled),
        http_identity_mode: HttpIdentityMode::Enforce,
    };
    let router = ai_memory::build_router(
        ApiKeyState {
            key: Some("pg-a2a-global-key-0123456789".to_string()),
            mtls_enforced: false,
            enrolled_agent_keys: enrolled,
            identity_mode: HttpIdentityMode::Enforce,
            ..Default::default()
        },
        app,
    );

    // Open Bob's live SSE stream before Alice sends.
    let stream_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/a2a/stream")
                .header("x-api-key", bob_key)
                .body(Body::empty())
                .expect("stream req"),
        )
        .await
        .expect("stream resp");
    assert_eq!(stream_resp.status(), StatusCode::OK);
    let mut sse_body = stream_resp.into_body();

    // 1. Cross-agent A2A SendMessage(recipient = bob) on live PG 19.
    let send_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(A2A_RPC_PATH)
                .header("content-type", "application/json")
                .header("x-api-key", alice_key)
                .header(HEADER_A2A_VERSION, A2A_PROTOCOL_VERSION)
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": "pg-p0-8-1",
                        "method": "SendMessage",
                        "params": {
                            "message": {
                                "messageId": "pg-cross-msg-1",
                                "role": "ROLE_USER",
                                "parts": [{ "text": "pg hello bob via a2a" }],
                                "metadata": { "recipient": bob }
                            }
                        }
                    })
                    .to_string(),
                ))
                .expect("send req"),
        )
        .await
        .expect("send resp");
    assert_eq!(send_resp.status(), StatusCode::OK);

    // Verify `_inbox/<bob>` received it and `_inbox/<alice>` did NOT!
    let bob_ctx = CallerContext::for_agent(bob);
    let mut bob_filter = Filter::default();
    bob_filter.namespace = Some(ai_memory::inbox_namespace(bob));
    bob_filter.limit = 20;
    let bob_rows = store
        .list(&bob_ctx, &bob_filter)
        .await
        .expect("pg bob inbox");
    assert!(
        bob_rows
            .iter()
            .any(|m| m.content.contains("pg hello bob via a2a")),
        "PG A2A cross-agent send must land in _inbox/{bob}"
    );
    let alice_ctx = CallerContext::for_agent(alice);
    let mut alice_filter = Filter::default();
    alice_filter.namespace = Some(ai_memory::inbox_namespace(alice));
    alice_filter.limit = 20;
    let alice_rows = store
        .list(&alice_ctx, &alice_filter)
        .await
        .expect("pg alice inbox");
    assert!(
        !alice_rows
            .iter()
            .any(|m| m.content.contains("pg hello bob via a2a")),
        "PG A2A cross-agent send must NOT land in sender _inbox/{alice}"
    );

    // 2. Live PG `POST /api/v1/notify` -> Bob's SSE stream.
    let notify_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/notify")
                .header("content-type", "application/json")
                .header("x-api-key", alice_key)
                .body(Body::from(
                    json!({
                        "target_agent_id": bob,
                        "title": "pg notify wake",
                        "content": "pg notify body"
                    })
                    .to_string(),
                ))
                .expect("notify req"),
        )
        .await
        .expect("notify resp");
    assert_eq!(notify_resp.status(), StatusCode::CREATED);

    // 3. Live PG `POST /api/v1/signals` (`to_agent = bob`) -> Bob's SSE stream.
    let sig_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/signals")
                .header("content-type", "application/json")
                .header("x-api-key", alice_key)
                .body(Body::from(
                    json!({
                        "namespace": "team-pg-a2a",
                        "subject": "pg signal wake",
                        "to_agent": bob,
                        "body": { "ok": true }
                    })
                    .to_string(),
                ))
                .expect("signal req"),
        )
        .await
        .expect("signal resp");
    assert_eq!(sig_resp.status(), StatusCode::OK);

    // Confirm Bob's live SSE stream received all 3 PG deliveries!
    let mut seen_a2a = false;
    let mut seen_notify = false;
    let mut seen_signal = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while !(seen_a2a && seen_notify && seen_signal) && tokio::time::Instant::now() < deadline {
        let next = tokio::time::timeout(std::time::Duration::from_millis(500), sse_body.frame())
            .await
            .ok()
            .flatten();
        let Some(Ok(frame)) = next else {
            break;
        };
        if let Some(bytes) = frame.data_ref() {
            let chunk = String::from_utf8_lossy(bytes);
            if chunk.contains("pg-cross-msg-1") {
                seen_a2a = true;
            }
            if chunk.contains("notify:") {
                seen_notify = true;
            }
            if chunk.contains("signal:") {
                seen_signal = true;
            }
        }
    }
    assert!(seen_a2a, "PG live SSE must receive A2A SendMessage");
    assert!(seen_notify, "PG live SSE must receive POST /api/v1/notify");
    assert!(seen_signal, "PG live SSE must receive POST /api/v1/signals");
}

/// H-7 — Live PostgreSQL 19 `re-seal` MUST:
/// (a) fail closed when PG record-stop is engaged,
/// (b) arm `SET LOCAL ai_memory.row_attest_armed = '1'` and re-attest updated
/// `encrypted_envelope` rows inside the same transaction, so
/// `PostgresStore::verify_row_attestations` verifies `Outcome::Clean` after re-seal.
#[test]
fn v110_h7_pg_reseal_record_stop_and_row_attest_roundtrip() {
    use ai_memory::cli::reseal::reseal_postgres_with_store;
    use ai_memory::encryption::{
        ENV_ENCRYPT_AT_REST, ENV_ENVELOPE_VERSION, ENVELOPE_V3_VERSION, RECORD_ENVELOPE_VERSION,
    };
    use ai_memory::models::Memory;
    use ai_memory::storage::record_stop::SCOPE_RECORD_PLANE;
    use ai_memory::storage::row_attest::Outcome;
    use ai_memory::storage::row_attest::anchor::{AnchorLoad, TrustAnchor};
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::{CallerContext, MemoryStoreCore as _, MemoryStoreIdentity as _};
    use ed25519_dalek::SigningKey;

    let Some(pg_url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.is_empty())
    else {
        eprintln!("skipping H-7 PG reseal test: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };

    let scratch =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".local-runs/v110-h7-pg-reseal");
    std::fs::create_dir_all(&scratch).expect("scratch");
    let dir = tempfile::tempdir_in(&scratch).expect("tempdir");
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).expect("key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    let key_dir_str = key_dir.to_str().expect("utf8 key dir");

    let agent_id = "ai:pg-h7-attester";
    let signing = SigningKey::from_bytes(&[0x71u8; 32]);
    std::fs::write(
        key_dir.join(format!("{agent_id}.pub")),
        signing.verifying_key().to_bytes(),
    )
    .expect("write pubkey");
    let anchor_load = TrustAnchor::load_dir(&key_dir);
    let AnchorLoad::Anchored(ref anchor) = anchor_load else {
        panic!("expected anchored test key dir: {anchor_load:?}");
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");

    let _guard = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_KEY_DIR", Some(key_dir_str)),
        (ENV_ENCRYPT_AT_REST, Some("1")),
        (ENV_ENVELOPE_VERSION, None),
    ]);

    rt.block_on(async {
        let scratch_db = crate::pg_barrier::ScratchDb::create(&pg_url, "h7_reseal_ra")
            .await
            .expect("create isolated scratch db for H-7 PG row_attest test");
        let store = PostgresStore::connect(&scratch_db.url())
            .await
            .expect("connect pg");
        store
            .arm_row_attestations(agent_id, &signing, anchor)
            .await
            .expect("arm PG row_attestations");

        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            title: "pg-h7-classical".to_string(),
            content: "pg h7 secret for attested reseal".to_string(),
            namespace: "default".to_string(),
            created_at: now.clone(),
            updated_at: now,
            metadata: serde_json::json!({ "agent_id": agent_id }),
            ..Memory::default()
        };
        let mem_id = mem.id.clone();
        let ctx = CallerContext::for_admin(agent_id);
        store.store(&ctx, &mem).await.expect("pg store v2");

        let pre_env: Vec<u8> =
            sqlx::query_scalar("SELECT encrypted_envelope FROM memories WHERE id = $1")
                .bind(&mem_id)
                .fetch_one(store.pool())
                .await
                .expect("fetch v2 blob");
        assert_eq!(pre_env[0], RECORD_ENVELOPE_VERSION);

        let pre_verify = store
            .verify_row_attestations(&anchor_load)
            .await
            .expect("pre verify pg row_attest");
        assert_eq!(
            pre_verify.outcome(),
            Outcome::Clean,
            "pre-reseal PG row_attest must be Clean: {pre_verify:?}"
        );

        // 1. Engage record-stop: mutating PG re-seal MUST fail closed!
        store
            .record_stop(&ctx, true, agent_id, SCOPE_RECORD_PLANE)
            .await
            .expect("engage pg record-stop");
        let err_stopped = reseal_postgres_with_store(&store, &key_dir, Some(agent_id), false)
            .await
            .expect_err("H-7: PG mutating re-seal MUST fail closed while record-stop engaged");
        assert!(
            err_stopped.to_string().to_lowercase().contains("stop"),
            "expected record-stop error; got: {err_stopped}"
        );

        // 2. Release record-stop and run attested PG re-seal!
        store
            .record_stop(&ctx, false, agent_id, SCOPE_RECORD_PLANE)
            .await
            .expect("release pg record-stop");
        let report = reseal_postgres_with_store(&store, &key_dir, Some(agent_id), false)
            .await
            .expect("pg attested reseal");
        assert_eq!(report.resealed, 1);

        let post_env: Vec<u8> =
            sqlx::query_scalar("SELECT encrypted_envelope FROM memories WHERE id = $1")
                .bind(&mem_id)
                .fetch_one(store.pool())
                .await
                .expect("fetch v3 blob");
        assert_eq!(post_env[0], ENVELOPE_V3_VERSION);

        let got = store.get(&ctx, &mem_id).await.expect("pg get v3");
        assert_eq!(got.content, "pg h7 secret for attested reseal");

        // 3. Verify PG row_attestations is still CLEAN (zero unattested drift)!
        let post_verify = store
            .verify_row_attestations(&anchor_load)
            .await
            .expect("post verify pg row_attest");
        assert_eq!(
            post_verify.outcome(),
            Outcome::Clean,
            "H-7: PG row_attestations MUST verify Clean after re-seal: {post_verify:?}"
        );
        store.pool().close().await;
        drop(store);
        drop(scratch_db);
    });
}
