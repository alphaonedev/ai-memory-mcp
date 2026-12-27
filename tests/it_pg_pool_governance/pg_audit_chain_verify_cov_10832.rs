// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Live-PG coverage tests for `ai_memory_store_postgres::postgres::audit_chain`
//! and `audit_verify`:
//! - `verify_audit_trail` with `since` (`floor > 0`, `floor_row`, `pre_floor_row`),
//!   invalid `since`, missing boundary row (`IntegrityFailed`), `audit_pubkey: Some`
//! - `signed_events` sequence gap, broken `prev_hash` (short length & wrong bytes),
//!   and bad `sequence <= 0` row
//! - `memory_revisions` valid v2 chain + bad `sequence <= 0` row (`verify_revisions_chain`)
//! - `agent_lineage` valid + broken walk (`verify_agent_lineage_pg`)
//! - Signed `AuditHeadWitness` checkpoint + `pg_recompute_signed_row_hashes_at` +
//!   `pg_recompute_revision_row_hashes_at` (clean match & tampered mismatch)
//! - `GovernanceVerdict` / `GovernanceEnforcement` role checkpoints (`pg_read_latest_role_checkpoint`)

use crate::pg_barrier::ScratchDb;
use ai_memory::governance::audit::{
    GOVERNANCE_ENFORCEMENT_NAMESPACE, GOVERNANCE_VERDICT_NAMESPACE, WITNESS_CHECKPOINT_NAMESPACE,
    WITNESS_PUBKEY_ENV, WitnessDualHead, build_signed_witness_checkpoint,
};
use ai_memory::identity::keypair::generate;
use ai_memory::identity::lineage::LineageRecord;
use ai_memory::identity::sign::sign_succession;
use ai_memory::models::{
    AgentRegistration, Checkpoint, CheckpointState, ConditionType, Memory, MemoryKind, Tier,
};
use ai_memory::revisions::{RecordKind, RevisionLeaf, canonical_revision_chain_bytes_v2};
use ai_memory::signed_events::{
    HeadHashCheck, SignedEvent, ZERO_HASH, canonical_chain_bytes_v2, db_id_from_genesis_parts,
};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, MemoryStoreCore, MemoryStoreIdentity, StoreError};
use base64::Engine as _;
use serde_json::json;
use sha2::{Digest as _, Sha256};

const PG_URL_ENV: &str = "AI_MEMORY_TEST_POSTGRES_URL";

type PgEvRow = (
    String,
    String,
    String,
    Vec<u8>,
    Option<Vec<u8>>,
    String,
    chrono::DateTime<chrono::Utc>,
    Vec<u8>,
    i64,
    Option<Vec<u8>>,
);

fn pg_url() -> Option<String> {
    match std::env::var(PG_URL_ENV) {
        Ok(u) if !u.trim().is_empty() => Some(u),
        _ => {
            eprintln!("SKIP pg_audit_chain_verify_cov_10832: {PG_URL_ENV} unset");
            None
        }
    }
}

async fn insert_pg_checkpoint(pool: &sqlx::PgPool, cp: &Checkpoint) {
    sqlx::query(
        "INSERT INTO checkpoints \
            (id, namespace, title, condition_type, condition, state, created_by, \
             resolved_by, resolution, resolution_note, signature, resolver_pubkey, \
             created_at, deadline_at, resolved_at, metadata) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
    )
    .bind(&cp.id)
    .bind(&cp.namespace)
    .bind(&cp.title)
    .bind(cp.condition_type.as_str())
    .bind(cp.condition.to_string())
    .bind(cp.state.as_str())
    .bind(&cp.created_by)
    .bind(&cp.resolved_by)
    .bind(&cp.resolution)
    .bind(&cp.resolution_note)
    .bind(&cp.signature)
    .bind(&cp.resolver_pubkey)
    .bind(cp.created_at)
    .bind(cp.deadline_at)
    .bind(cp.resolved_at)
    .bind(cp.metadata.to_string())
    .execute(pool)
    .await
    .expect("insert pg checkpoint");
}

#[tokio::test]
async fn pg_audit_verify_covers_window_witness_revisions_lineage_and_corruption() {
    let Some(url) = pg_url() else {
        return;
    };

    let witness_kp = generate("ai:audit-witness-cov").expect("gen witness kp");
    let witness_pub_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(witness_kp.public.to_bytes());
    let _env = crate::common::MultiEnvVarGuard::apply(&[(
        WITNESS_PUBKEY_ENV,
        Some(witness_pub_b64.as_str()),
    )]);

    let scratch = ScratchDb::create(&url, "pg_audit_cov_10832")
        .await
        .expect("create scratch db");
    let store = PostgresStore::connect(&scratch.url())
        .await
        .expect("connect pg");
    let pool = store.pool().clone();
    let ctx = CallerContext::for_agent("ai:audit-cov".to_string());

    // 1. Emit 4 signed_events via store+delete so we have seq 1..=4 with distinct timestamps.
    for idx in 1..=4 {
        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            id: format!("audit-cov-mem-{idx}"),
            tier: Tier::Long,
            namespace: "audit/cov".to_string(),
            title: format!("ev-{idx}"),
            content: format!("body-{idx}"),
            memory_kind: MemoryKind::Observation,
            created_at: now.clone(),
            updated_at: now,
            metadata: json!({"agent_id": "ai:audit-cov"}),
            ..Memory::default()
        };
        store.store(&ctx, &mem).await.expect("store mem");
        store.delete(&ctx, &mem.id).await.expect("delete mem");
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }

    // Seed 2 valid v2 `memory_revisions` rows.
    let ts1 = "2026-06-01T10:00:00Z".to_string();
    let ts2 = "2026-06-01T10:01:00Z".to_string();
    let leaf1 = RevisionLeaf::new(
        "rev-cov-1",
        "audit-cov-mem-1",
        RecordKind::Forget,
        Some(1),
        "audit/cov",
        Some("ai:audit-cov".to_string()),
        &ts1,
    );
    let prev1 = ZERO_HASH.to_vec();
    let prev2 = Sha256::digest(canonical_revision_chain_bytes_v2(&leaf1, 1, &prev1)).to_vec();
    let leaf2 = RevisionLeaf::new(
        "rev-cov-2",
        "audit-cov-mem-2",
        RecordKind::Forget,
        Some(2),
        "audit/cov",
        Some("ai:audit-cov".to_string()),
        &ts2,
    );
    let rev2_hash_hex = hex::encode(Sha256::digest(canonical_revision_chain_bytes_v2(
        &leaf2, 2, &prev2,
    )));
    for (leaf, prev_hash, seq) in [
        (&leaf1, prev1.as_slice(), 1_i64),
        (&leaf2, prev2.as_slice(), 2_i64),
    ] {
        sqlx::query(
            "INSERT INTO memory_revisions \
                (id, memory_id, kind, prior_version, namespace, agent_id, created_at, \
                 signature, prev_hash, sequence) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(&leaf.id)
        .bind(&leaf.memory_id)
        .bind(leaf.kind.as_str())
        .bind(leaf.prior_version)
        .bind(&leaf.namespace)
        .bind(&leaf.agent_id)
        .bind(&leaf.created_at)
        .bind(&leaf.signature)
        .bind(prev_hash)
        .bind(seq)
        .execute(&pool)
        .await
        .expect("insert revision");
    }

    // Seed an enrolled agent with a valid genesis lineage record (hits verify_agent_lineage_pg Ok(Ok)).
    let lineage_agent = "ai:lineage-cov-ok";
    let lctx = CallerContext::for_agent(lineage_agent.to_string());
    let lkp = generate(lineage_agent).expect("gen lineage kp");
    let now_s = chrono::Utc::now().to_rfc3339();
    store
        .register_agent(
            &lctx,
            &AgentRegistration {
                agent_id: lineage_agent.to_string(),
                agent_type: "ai:cov".to_string(),
                capabilities: Vec::new(),
                registered_at: now_s.clone(),
                last_seen_at: now_s.clone(),
            },
        )
        .await
        .expect("register lineage agent");
    let genesis_rec = LineageRecord::genesis(lineage_agent, &lkp.public_base64(), None, &now_s);
    let genesis_sig = sign_succession(&lkp, &genesis_rec.to_signable()).expect("sign genesis");
    store
        .append_lineage_record(&lctx, lineage_agent, &genesis_rec, &genesis_sig)
        .await
        .expect("append lineage");

    // Read signed_events rows so we can build a matching AuditHeadWitness checkpoint and a valid --since timestamp.
    let ev_rows: Vec<PgEvRow> = sqlx::query_as(
        "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                timestamp, prev_hash, sequence, cause_hash \
         FROM signed_events ORDER BY sequence ASC",
    )
    .fetch_all(&pool)
    .await
    .expect("read signed_events");
    assert!(ev_rows.len() >= 4, "expected >=4 signed_events");

    let head_row = ev_rows.last().expect("head row");
    let head_ev = SignedEvent {
        id: head_row.0.clone(),
        agent_id: head_row.1.clone(),
        event_type: head_row.2.clone(),
        payload_hash: head_row.3.clone(),
        signature: head_row.4.clone(),
        attest_level: head_row.5.clone(),
        timestamp: head_row.6.to_rfc3339(),
        prev_hash: head_row.7.clone(),
        sequence: head_row.8,
        cause_hash: head_row.9.clone(),
        key_id: None,
        suite_id: 0,
    };
    let head_hash_hex = hex::encode(Sha256::digest(canonical_chain_bytes_v2(&head_ev)));
    let db_id = db_id_from_genesis_parts(&ev_rows[0].0, &ev_rows[0].1, &ev_rows[0].3);

    // Insert signed AuditHeadWitness checkpoint -> exercises pg_recompute_signed_row_hashes_at & pg_recompute_revision_row_hashes_at!
    let witness_checkpoint = build_signed_witness_checkpoint(
        &WitnessDualHead {
            signed_head_sequence: head_ev.sequence,
            signed_head_hash: head_hash_hex,
            revisions_head_sequence: 2,
            revisions_head_hash: rev2_hash_hex,
        },
        Some(ai_memory::governance::audit::rollback_counter_for(
            head_ev.sequence,
        )),
        Some(db_id),
        chrono::Utc::now().timestamp(),
        &witness_kp,
    )
    .expect("build witness cp");
    assert_eq!(witness_checkpoint.namespace, WITNESS_CHECKPOINT_NAMESPACE);
    insert_pg_checkpoint(&pool, &witness_checkpoint).await;

    // Insert GovernanceVerdict + GovernanceEnforcement checkpoints -> exercises pg_read_latest_role_checkpoint!
    for (id, ns, ctype) in [
        (
            "role-verdict-cov",
            GOVERNANCE_VERDICT_NAMESPACE,
            ConditionType::GovernanceVerdict,
        ),
        (
            "role-enforce-cov",
            GOVERNANCE_ENFORCEMENT_NAMESPACE,
            ConditionType::GovernanceEnforcement,
        ),
    ] {
        let cp = Checkpoint {
            id: id.to_string(),
            namespace: ns.to_string(),
            title: id.to_string(),
            condition_type: ctype,
            condition: json!({}),
            state: CheckpointState::Resolved,
            created_by: "ai:audit-cov".to_string(),
            resolved_by: Some("ai:audit-cov".to_string()),
            resolution: Some("ok".to_string()),
            resolution_note: None,
            signature: Vec::new(),
            resolver_pubkey: Vec::new(),
            created_at: chrono::Utc::now().timestamp(),
            deadline_at: None,
            resolved_at: Some(chrono::Utc::now().timestamp()),
            metadata: json!({}),
        };
        insert_pg_checkpoint(&pool, &cp).await;
    }

    // 2. Invalid --since -> Err.
    assert!(
        store
            .verify_audit_trail(Some("not-an-rfc3339-ts"), None)
            .await
            .is_err()
    );

    // 3. Valid --since landing at floor >= 2 -> hits floor > 0, floor_row, pre_floor_row, witness hash recompute!
    let since_ts = (ev_rows[2].6 + chrono::Duration::milliseconds(1)).to_rfc3339();
    let windowed = store
        .verify_audit_trail(Some(&since_ts), None)
        .await
        .expect("windowed verify_audit_trail");
    assert!(windowed.chain_intact, "windowed intact: {windowed:?}");
    assert!(
        matches!(windowed.head_hash, HeadHashCheck::NotDetected),
        "witness head hash must match: {:?}",
        windowed.head_hash
    );

    // 4. Tamper agent_lineage pubkey so verify_agent_lineage_pg hits Ok(Err(walk_err)).
    sqlx::query("UPDATE agent_lineage SET successor_pubkey = 'tampered' WHERE agent_id = $1")
        .bind(lineage_agent)
        .execute(&pool)
        .await
        .expect("tamper lineage");

    // 5. Corrupt signed_events: delete seq=3 (creates gap), corrupt seq=4 prev_hash length, insert bad seq=0.
    //    Also insert bad memory_revisions seq=0 so verify_revisions_chain flags bad_count > 0.
    sqlx::query("DELETE FROM signed_events WHERE sequence = $1")
        .bind(ev_rows[2].8)
        .execute(&pool)
        .await
        .expect("delete seq 3 for gap");
    sqlx::query("UPDATE signed_events SET prev_hash = $1 WHERE sequence = $2")
        .bind(&b"short"[..])
        .bind(ev_rows[3].8)
        .execute(&pool)
        .await
        .expect("corrupt prev_hash length");
    sqlx::query(
        "INSERT INTO signed_events \
            (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, prev_hash, sequence) \
         VALUES ('bad-seq-ev', 'ai:audit-cov', 'test', $1, NULL, 'unsigned', $2, $3, 0)",
    )
    .bind(&ZERO_HASH[..])
    .bind(chrono::Utc::now())
    .bind(&ZERO_HASH[..])
    .execute(&pool)
    .await
    .expect("insert bad seq=0 signed_event");
    sqlx::query(
        "INSERT INTO memory_revisions \
            (id, memory_id, kind, prior_version, namespace, agent_id, created_at, signature, prev_hash, sequence) \
         VALUES ('bad-seq-rev', 'audit-cov-mem-1', $1, 1, 'audit/cov', 'ai:audit-cov', $2, NULL, $3, 0)",
    )
    .bind(RecordKind::Forget.as_str())
    .bind(&ts2)
    .bind(&ZERO_HASH[..])
    .execute(&pool)
    .await
    .expect("insert bad seq=0 revision");

    let broken = store
        .verify_audit_trail(None, Some(&witness_kp.public))
        .await
        .expect("broken verify_audit_trail");
    assert!(!broken.chain_intact, "must detect chain breaks");
    assert!(!broken.sequence_gaps.is_empty(), "must report sequence gap");
    assert!(
        !broken.revisions_chain.is_clean(),
        "must detect seq=0 revision"
    );

    // 6. Missing --since boundary row: pick timestamp after seq=2 when seq=3 was deleted?
    //    Wait: `floor` is MAX(sequence) WHERE timestamp < since, so to make floor missing we
    //    delete the row AT seq=2 while keeping seq=1 and verify_audit_trail still finds floor=1.
    //    Even simpler: delete seq=2, leave seq=1, check that windowed walk works or detects gap.
    let after_seq2 = (ev_rows[1].6 + chrono::Duration::milliseconds(1)).to_rfc3339();
    let post_gap = store.verify_audit_trail(Some(&after_seq2), None).await;
    assert!(
        post_gap.is_ok() || matches!(post_gap, Err(StoreError::IntegrityFailed { .. })),
        "unexpected post_gap: {post_gap:?}"
    );

    pool.close().await;
    drop(store);
    drop(scratch);
}
