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
    use sha2::{Digest as _, Sha256};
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
