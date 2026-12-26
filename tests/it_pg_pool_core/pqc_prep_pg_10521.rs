// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` (`PQC-P1-1` + `PQC-P1-3`) — live PostgreSQL 19 integration tests:
//! - `PQC-P1-1`: fresh AND legacy-upgraded `agent_pubkey_history` and
//!   `agent_pubkey_challenges` carry `suite_id INTEGER NOT NULL DEFAULT 0` and
//!   enforce suite-aware canonical base64url length CHECK constraints (Ed25519
//!   = 43, ML-DSA-65 = 2603, Hybrid = 2646, future `suite_id > 2` in 43..=8192).
//! - `PQC-P1-3`: `signed_events.suite_id` + `agent_lineage.suite_id` exist and
//!   PG `verify_audit_trail` fails closed when a row carries an unsupported
//!   `suite_id != 0`.

use ai_memory::store::MemoryStoreIdentity as _;
use ai_memory::store::postgres::PostgresStore;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};

const SCRATCH_PREFIX: &str = "ai_memory_pqc10521";

#[tokio::test(flavor = "multi_thread")]
async fn pg_pubkey_history_suite_id_fresh_and_legacy_upgrade_pqc_p1_1() {
    let Ok(admin_url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        return;
    };
    let scratch = crate::pg_barrier::ScratchDb::create(&admin_url, SCRATCH_PREFIX)
        .await
        .expect("create scratch database");
    let store = PostgresStore::connect(&scratch.url())
        .await
        .expect("connect fresh PG store");

    let ed_pk = URL_SAFE_NO_PAD.encode([1u8; 32]);
    let mldsa_pk = URL_SAFE_NO_PAD.encode(vec![2u8; 1952]);
    let hybrid_pk = URL_SAFE_NO_PAD.encode(vec![3u8; 1984]);
    let future_pk = URL_SAFE_NO_PAD.encode(vec![4u8; 2592]);

    for (ver, suite_id, pk) in [
        (1i64, 0i32, ed_pk.as_str()),
        (2, 1, mldsa_pk.as_str()),
        (3, 2, hybrid_pk.as_str()),
        (4, 3, future_pk.as_str()),
    ] {
        sqlx::query(
            "INSERT INTO agent_pubkey_history
                (agent_id, version, suite_id, pubkey_b64, bind_authority, bound_at, superseded_at)
             VALUES ('ai:pg-pqc', $1, $2, $3, 'possession_proof', '2026-12-25T00:00:00Z',
                     CASE WHEN $1 < 4 THEN '2026-12-25T00:01:00Z' ELSE NULL END)",
        )
        .bind(ver)
        .bind(suite_id)
        .bind(pk)
        .execute(store.pool())
        .await
        .unwrap_or_else(|e| panic!("PG valid suite_id={suite_id} insert failed: {e}"));
    }

    let versions = store
        .agent_pubkey_versions("ai:pg-pqc")
        .await
        .expect("read PG pubkey versions");
    assert_eq!(versions.len(), 4);
    assert_eq!(versions[0].suite_id, 0);
    assert_eq!(versions[1].suite_id, 1);
    assert_eq!(versions[2].suite_id, 2);
    assert_eq!(versions[3].suite_id, 3);

    // Invalid suite/length combinations MUST fail CHECK constraint fail-closed.
    let bad_hybrid_trailing = format!("{}B", &hybrid_pk[..hybrid_pk.len() - 1]);
    for (idx, (suite_id, pk)) in [
        (0i32, mldsa_pk.as_str()),
        (1, ed_pk.as_str()),
        (2, ed_pk.as_str()),
        (2, bad_hybrid_trailing.as_str()),
        (-1, ed_pk.as_str()),
    ]
    .into_iter()
    .enumerate()
    {
        let ver = 100 + i64::try_from(idx).expect("idx fits i64");
        let res = sqlx::query(
            "INSERT INTO agent_pubkey_history
                (agent_id, version, suite_id, pubkey_b64, bind_authority, bound_at, superseded_at)
             VALUES ('ai:pg-pqc-bad', $1, $2, $3, 'possession_proof', '2026-12-25T00:00:00Z',
                     '2026-12-25T00:01:00Z')",
        )
        .bind(ver)
        .bind(suite_id)
        .bind(pk)
        .execute(store.pool())
        .await;
        assert!(
            res.is_err(),
            "PG CHECK must reject suite_id={suite_id} with len={}",
            pk.len()
        );
    }

    // Legacy in-place upgrade simulation: drop suite_id + re-install strict 43-char check,
    // then reconnect and confirm ensure_pqc_prep_schema_upgrades restores suite_id + lifts check.
    sqlx::query("DELETE FROM agent_pubkey_history WHERE suite_id <> 0")
        .execute(store.pool())
        .await
        .expect("clear non-zero suite rows before legacy sim");
    sqlx::query(
        "ALTER TABLE agent_pubkey_history DROP CONSTRAINT agent_pubkey_history_pubkey_canonical",
    )
    .execute(store.pool())
    .await
    .expect("drop suite check");
    sqlx::query("ALTER TABLE agent_pubkey_history DROP COLUMN suite_id")
        .execute(store.pool())
        .await
        .expect("drop suite_id");
    sqlx::query(
        "ALTER TABLE agent_pubkey_history ADD CONSTRAINT agent_pubkey_history_pubkey_canonical
         CHECK (length(pubkey_b64) = 43 AND pubkey_b64 ~ '^[A-Za-z0-9_-]{43}$')",
    )
    .execute(store.pool())
    .await
    .expect("restore strict legacy check");
    store.pool().close().await;

    let upgraded = PostgresStore::connect(&scratch.url())
        .await
        .expect("reconnect upgrades legacy PG table");
    sqlx::query(
        "INSERT INTO agent_pubkey_history
            (agent_id, version, suite_id, pubkey_b64, bind_authority, bound_at, superseded_at)
         VALUES ('ai:pg-pqc', 5, 1, $1, 'lineage_succession', '2026-12-25T00:02:00Z', NULL)",
    )
    .bind(&mldsa_pk)
    .execute(upgraded.pool())
    .await
    .expect("upgraded legacy PG table accepts ML-DSA-65 pubkey");
    upgraded.pool().close().await;
    drop(scratch);
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_signed_events_suite_id_tamper_fails_verify_audit_trail_pqc_p1_3() {
    let Ok(admin_url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        return;
    };
    let scratch = crate::pg_barrier::ScratchDb::create(&admin_url, SCRATCH_PREFIX)
        .await
        .expect("create scratch database");
    let store = PostgresStore::connect(&scratch.url())
        .await
        .expect("connect PG store");

    let sk = SigningKey::from_bytes(&[71u8; 32]);
    let vk = sk.verifying_key();
    let ph = ai_memory::signed_events::payload_hash(b"pg-pqc-payload");
    let sig = sk.sign(&ph).to_bytes().to_vec();

    // Insert one valid operator_signed row at sequence 1 with suite_id = 0.
    sqlx::query(
        "INSERT INTO signed_events
            (id, agent_id, event_type, payload_hash, signature, attest_level,
             timestamp, prev_hash, sequence, cause_hash, key_id, suite_id)
         VALUES ('pg-ev-pqc-1', 'operator', 'governance.rule_upsert', $1, $2, 'operator_signed',
                 NOW(), $3, 1, NULL, NULL, 0)",
    )
    .bind(&ph)
    .bind(&sig)
    .bind(ai_memory::signed_events::ZERO_HASH.as_slice())
    .execute(store.pool())
    .await
    .expect("insert signed_events row");

    let ring = ai_memory::signed_events::AuditKeyRing::from_primaries(None, None, Some(&vk));
    let clean = store
        .verify_audit_trail_with_keyring(None, None, &ring, 100)
        .await
        .expect("verify clean PG chain");
    assert!(clean.chain_intact);
    assert_eq!(clean.signature_failures, Vec::<i64>::new());

    // Tamper suite_id -> 1: PG verify_audit_trail MUST fail closed!
    sqlx::query("UPDATE signed_events SET suite_id = 1 WHERE id = 'pg-ev-pqc-1'")
        .execute(store.pool())
        .await
        .expect("tamper suite_id");
    let tampered = store
        .verify_audit_trail_with_keyring(None, None, &ring, 100)
        .await
        .expect("verify tampered PG chain");
    assert_eq!(tampered.signature_failures, vec![1]);

    store.pool().close().await;
    drop(scratch);
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_lineage_rejects_tampered_suite_id_and_roundtrips_since_and_attestation_b1() {
    use ai_memory::identity::lineage::{
        CustodyClass, InboundLineageOutcome, LineageReason, LineageRecord, WireLineageRecord,
        ZERO_PREV_HASH, pubkey_b64,
    };
    use ai_memory::store::{CallerContext, MemoryStoreCore as _};

    let Ok(admin_url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        return;
    };
    let scratch = crate::pg_barrier::ScratchDb::create(&admin_url, SCRATCH_PREFIX)
        .await
        .expect("create scratch database");
    let store = PostgresStore::connect(&scratch.url())
        .await
        .expect("connect PG store");

    let sk = SigningKey::from_bytes(&[94u8; 32]);
    let vk = sk.verifying_key();
    let pk = pubkey_b64(&vk);
    let agent_id = "ai:pg-b1-lin";
    let ctx = CallerContext::for_admin(agent_id);

    let reg = ai_memory::models::Memory {
        id: "pg-reg-b1-lin".to_string(),
        namespace: ai_memory::models::AGENTS_NAMESPACE.to_string(),
        title: ai_memory::models::agent_registration_title(agent_id),
        content: "{}".to_string(),
        metadata: serde_json::json!({}),
        created_at: "2026-12-25T00:00:00Z".to_string(),
        updated_at: "2026-12-25T00:00:00Z".to_string(),
        ..ai_memory::models::Memory::default()
    };
    store.store(&ctx, &reg).await.expect("register PG agent");
    let proof = ai_memory::store::prove_possession_via_store(&store, &ctx, agent_id, &sk)
        .await
        .expect("prove PG possession");
    store
        .bind_agent_pubkey(&ctx, agent_id, &pk, proof)
        .await
        .expect("bind PG agent pubkey");

    // 1. Inbound WireLineageRecord with suite_id = 1 MUST be Rejected on PG.
    let tampered = LineageRecord {
        agent_id: agent_id.to_string(),
        epoch: 0,
        reason: LineageReason::Genesis,
        predecessor_pubkey_b64: pk.clone(),
        successor_pubkey_b64: pk.clone(),
        recovery_pubkey_b64: None,
        not_before: "2026-12-25T00:00:00Z".to_string(),
        prev_record_hash: ZERO_PREV_HASH.to_vec(),
        custody_class: CustodyClass::SoftwareFile,
        suspected_compromise_from_seq: None,
        guardian_set_id: None,
        recovery_threshold: None,
        suite_id: 1,
    };
    let tampered_sig = sk
        .sign(&tampered.signing_input().expect("tampered input"))
        .to_bytes()
        .to_vec();
    let tampered_wire = WireLineageRecord::from_record(
        &tampered,
        &tampered_sig,
        Some("2026-12-25T00:00:01Z".to_string()),
    );
    let outcome = store
        .apply_inbound_lineage_record(&ctx, &tampered_wire)
        .await
        .expect("PG apply inbound");
    assert!(
        matches!(outcome, InboundLineageOutcome::Rejected(ref msg) if msg.contains("unsupported algorithm suite 1")),
        "PG inbound lineage with suite_id=1 must be Rejected for unsupported suite, got {outcome:?}"
    );
    assert_eq!(
        store
            .list_lineage_records_since(None, 100)
            .await
            .expect("list empty"),
        Vec::<WireLineageRecord>::new()
    );

    // 2. Valid suite_id = 0 genesis lands, and list_lineage_records_since reads real suite_id.
    let valid = LineageRecord {
        suite_id: 0,
        ..tampered
    };
    let valid_sig = sk
        .sign(&valid.signing_input().expect("valid input"))
        .to_bytes()
        .to_vec();
    let valid_wire = WireLineageRecord::from_record(
        &valid,
        &valid_sig,
        Some("2026-12-25T00:00:02Z".to_string()),
    );
    let applied = store
        .apply_inbound_lineage_record(&ctx, &valid_wire)
        .await
        .expect("apply valid PG");
    assert_eq!(applied, InboundLineageOutcome::Applied);

    sqlx::query("UPDATE agent_lineage SET suite_id = 2 WHERE agent_id = $1 AND epoch = 0")
        .bind(agent_id)
        .execute(store.pool())
        .await
        .expect("set stored PG suite_id = 2");
    let listed = store
        .list_lineage_records_since(None, 100)
        .await
        .expect("PG list_lineage_records_since");
    assert_eq!(listed.first().map(|w| w.suite_id), Some(2));

    // 3. PG parity cleanup: agent_pubkey_for_attestation_at selects COALESCE(history.suite_id, 0)
    //    and resolves active Ed25519 rows identically to SQLite.
    let ed_attest_pk = URL_SAFE_NO_PAD.encode([9u8; 32]);
    sqlx::query(
        "INSERT INTO agent_pubkey_history
            (agent_id, version, suite_id, pubkey_b64, bind_authority, bound_at, superseded_at)
         VALUES ('ai:pg-attest-suite', 1, 0, $1, 'possession_proof', '2026-12-25T00:00:00Z', NULL)",
    )
    .bind(&ed_attest_pk)
    .execute(store.pool())
    .await
    .expect("insert Ed25519 pubkey history row");
    let att = store
        .agent_pubkey_for_attestation_at("ai:pg-attest-suite", "2026-12-25T00:05:00Z")
        .await
        .expect("PG agent_pubkey_for_attestation_at");
    assert!(att.history_exists);
    assert_eq!(att.candidate_pubkeys_b64, vec![ed_attest_pk]);

    store.pool().close().await;
    drop(scratch);
}
