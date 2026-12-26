// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Live PostgreSQL parity tests for `#10830` Patch 5 Wave 1A:
//! - `S3-P0-1`: Postgres emits transitive v2 `signed_events` & `memory_revisions` chains
//! - `S3-P0-2`: Postgres `verify_audit_trail` fails closed on `signature_failures` and
//!   tampered `memory_revisions`
//! - `S3-P0-3`: Postgres `Short`-tier default-TTL `SignableWrite` v2 round-trip +
//!   covered-attribute update invalidation
//! - `NHI-P0-2`: Postgres `revoke_agent_pubkey` & `LineageReason::Revocation` stamp
//!   `revoked_at` and refuse backdated `agent_attested` writes
//! - `NHI-P0-3`: Postgres `lookup_verifying_keys_at` excludes revoked keys and
//!   retains historical non-revoked keys across rotation

use crate::pg_barrier::ScratchDb;
use ai_memory::identity::attest::{
    ImportAttestDisposition, ImportSkipCause, now_attestable_rfc3339,
    reconcile_imported_attestation, sign_memory_write,
};
use ai_memory::identity::keypair;
use ai_memory::identity::lineage::LineageRecord;
use ai_memory::identity::sign::sign_succession;
use ai_memory::models::{AgentRegistration, Memory, MemoryKind, Tier, field_names};
use ai_memory::revisions::{RecordKind, RevisionLeaf, canonical_revision_chain_bytes_v2};
use ai_memory::signed_events::{SignedEvent, ZERO_HASH, canonical_chain_bytes_v2};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{
    CallerContext, MemoryStoreCore, MemoryStoreIdentity, UpdatePatch, prove_possession_via_store,
};
use base64::Engine as _;
use sha2::{Digest, Sha256};

const PG_URL_ENV: &str = "AI_MEMORY_TEST_POSTGRES_URL";
const SCRATCH_PREFIX: &str = "p5_w1a_10830";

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
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ => {
            eprintln!("SKIP patch5_w1a_pg_parity_10830: {PG_URL_ENV} unset");
            None
        }
    }
}

async fn fresh_pg(url: &str) -> (ScratchDb, PostgresStore) {
    let scratch = ScratchDb::create(url, SCRATCH_PREFIX)
        .await
        .expect("create fresh PG scratch db");
    let store = PostgresStore::connect(&scratch.url())
        .await
        .expect("connect fresh PG scratch db");
    (scratch, store)
}

async fn register_pg_agent(store: &PostgresStore, agent_id: &str) {
    let ctx = CallerContext::for_agent(agent_id.to_string());
    let now = chrono::Utc::now().to_rfc3339();
    store
        .register_agent(
            &ctx,
            &AgentRegistration {
                agent_id: agent_id.to_string(),
                agent_type: "ai:pg-p5".to_string(),
                capabilities: Vec::new(),
                registered_at: now.clone(),
                last_seen_at: now,
            },
        )
        .await
        .expect("register agent");
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_s3_p0_1_2_and_3_chains_and_short_ttl_roundtrip_10830() {
    let Some(url) = pg_url() else {
        return;
    };
    let (scratch, store) = fresh_pg(&url).await;
    let ctx = CallerContext::for_agent("ai:pg-p5".to_string());

    // 1. S3-P0-3: Short-tier memory signed with expires_at=None persists backfilled
    //    effective_expires_at in Postgres and STILL verifies cleanly on readback.
    let kp = keypair::generate("ai:pg-p5").expect("gen keypair");
    let mut mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "team/pg-p5".to_string(),
        title: "pg short ttl v2".to_string(),
        content: "signed before pg store backfills effective_expires_at".to_string(),
        memory_kind: MemoryKind::default(),
        tier: Tier::Short,
        expires_at: None,
        valid_from: Some("2026-06-01T12:00:00Z".to_string()),
        valid_until: Some("2026-07-01T12:00:00-02:00".to_string()),
        created_at: now_attestable_rfc3339(),
        updated_at: now_attestable_rfc3339(),
        metadata: serde_json::json!({ "agent_id": "ai:pg-p5" }),
        ..Memory::default()
    };
    let sig = sign_memory_write(&kp, &mem, "ai:pg-p5").expect("sign short-tier v2");
    mem.metadata.as_object_mut().expect("obj").insert(
        field_names::WRITE_SIGNATURE.to_string(),
        serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(sig)),
    );
    mem.metadata.as_object_mut().expect("obj").insert(
        field_names::ATTEST_LEVEL.to_string(),
        serde_json::Value::String("agent_attested".to_string()),
    );
    store.store(&ctx, &mem).await.expect("store short-tier");
    let mut persisted = store.get(&ctx, &mem.id).await.expect("get persisted");
    assert!(
        persisted.expires_at.is_some(),
        "PG store must backfill effective_expires_at on Short tier"
    );
    let resolved = ai_memory::storage::AttestationPubkeyAt {
        candidate_pubkeys_b64: vec![kp.public_base64()],
        revoked_pubkeys_b64: Vec::new(),
        history_exists: false,
    };
    let outcome =
        reconcile_imported_attestation(&mut persisted, Some("ai:pg-p5"), false, Some(&resolved));
    assert_eq!(
        outcome.disposition,
        ImportAttestDisposition::Attested,
        "PG persisted Short-tier memory must still verify SignableWrite v2"
    );

    // 2. S3-P0-3: mutating tier via PG update downgrades agent_attested -> claimed.
    store
        .update(
            &ctx,
            &mem.id,
            UpdatePatch {
                tier: Some(Tier::Long),
                ..UpdatePatch::default()
            },
        )
        .await
        .expect("pg update tier");
    let after_update = store.get(&ctx, &mem.id).await.expect("get after update");
    assert_eq!(
        after_update
            .metadata
            .get(field_names::ATTEST_LEVEL)
            .and_then(serde_json::Value::as_str),
        Some("claimed")
    );
    assert!(
        after_update
            .metadata
            .get(field_names::WRITE_SIGNATURE)
            .is_none()
    );

    // 3. S3-P0-1 & S3-P0-2: emit two signed_events through PostgresStore's
    //    production delete funnel (`pg_append_signed_event_with_chain_in_tx`)
    //    and seed two v2 memory_revisions rows, then verify transitive v2
    //    chaining on Postgres.
    for idx in 1..=2 {
        let mut scratch_mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            namespace: "team/pg-p5".to_string(),
            title: format!("pg-chain-ev-{idx}"),
            content: format!("emit signed_event {idx}"),
            memory_kind: MemoryKind::default(),
            tier: Tier::Long,
            created_at: now_attestable_rfc3339(),
            updated_at: now_attestable_rfc3339(),
            ..Memory::default()
        };
        scratch_mem.metadata = serde_json::json!({ "agent_id": "ai:pg-p5" });
        store
            .store(&ctx, &scratch_mem)
            .await
            .expect("store temp memory");
        store
            .delete(&ctx, &scratch_mem.id)
            .await
            .expect("delete temp memory to emit signed_event");
    }

    let raw_pool = sqlx::PgPool::connect(&scratch.url())
        .await
        .expect("connect raw pool for v2 chain checks");
    let ts1 = "2026-06-01T12:00:00Z".to_string();
    let ts2 = "2026-06-01T12:01:00Z".to_string();
    let leaf1 = RevisionLeaf::new(
        "rev-pg-1",
        &mem.id,
        RecordKind::Forget,
        Some(1),
        "team/pg-p5",
        Some("ai:pg-p5".to_string()),
        &ts1,
    );
    let prev1 = ZERO_HASH.to_vec();
    let prev2 = Sha256::digest(canonical_revision_chain_bytes_v2(&leaf1, 1, &prev1)).to_vec();
    let leaf2 = RevisionLeaf::new(
        "rev-pg-2",
        &mem.id,
        RecordKind::Forget,
        Some(2),
        "team/pg-p5",
        Some("ai:pg-p5".to_string()),
        &ts2,
    );
    for (leaf, prev_hash, sequence) in [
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
        .bind(sequence)
        .execute(&raw_pool)
        .await
        .expect("insert v2 memory_revisions row");
    }

    // Confirm Postgres signed_events writer emitted transitive v2 prev_hash
    // (row 2 prev_hash == SHA256(canonical_chain_bytes_v2(row 1))).
    let ev_rows: Vec<PgEvRow> = sqlx::query_as(
        "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                timestamp, prev_hash, sequence, cause_hash \
         FROM signed_events ORDER BY sequence ASC",
    )
    .fetch_all(&raw_pool)
    .await
    .expect("read pg signed_events");
    assert!(
        ev_rows.len() >= 2,
        "expected >= 2 signed_events rows on PG, got {}",
        ev_rows.len()
    );
    let to_ev = |r: &PgEvRow| SignedEvent {
        id: r.0.clone(),
        agent_id: r.1.clone(),
        event_type: r.2.clone(),
        payload_hash: r.3.clone(),
        signature: r.4.clone(),
        attest_level: r.5.clone(),
        timestamp: r.6.to_rfc3339(),
        prev_hash: r.7.clone(),
        sequence: r.8,
        cause_hash: r.9.clone(),
        key_id: None,
        suite_id: 0,
    };
    let ev1 = to_ev(&ev_rows[0]);
    let ev2 = to_ev(&ev_rows[1]);
    assert_eq!(
        ev2.prev_hash,
        Sha256::digest(canonical_chain_bytes_v2(&ev1)).to_vec(),
        "PG signed_events writer must emit S3-P0-1 v2 transitive prev_hash"
    );

    let report = store
        .verify_audit_trail(None, None)
        .await
        .expect("pg verify_audit_trail");
    assert!(
        report.is_clean() && report.revisions_chain.is_clean(),
        "fresh PG chains must be clean: {report:?}"
    );
    assert_eq!(
        report.revisions_chain.rows_checked, 2,
        "expected 2 memory_revisions rows checked on PG"
    );

    // 4. S3-P0-2: tampering a memory_revisions row breaks verify_audit_trail fail-closed.
    sqlx::query("UPDATE memory_revisions SET namespace = 'tampered/ns' WHERE id = 'rev-pg-1'")
        .execute(&raw_pool)
        .await
        .expect("tamper memory_revisions row");
    raw_pool.close().await;

    let tampered_report = store
        .verify_audit_trail(None, None)
        .await
        .expect("pg verify_audit_trail after tamper");
    assert!(
        !tampered_report.is_clean() && !tampered_report.revisions_chain.is_clean(),
        "tampered PG memory_revisions must fail closed: {tampered_report:?}"
    );
    assert_eq!(
        tampered_report.revisions_chain.first_break_sequence,
        Some(2),
        "tampering row 1 must break row 2 prev_hash on PG: {tampered_report:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_nhi_p0_2_and_3_revocation_teeth_and_history_lookup_10830() {
    let Some(url) = pg_url() else {
        return;
    };
    let (_scratch, store) = fresh_pg(&url).await;
    let author = "ai:pg-revoked";
    let ctx = CallerContext::for_agent(author.to_string());
    let k1 = keypair::generate(author).expect("gen k1");
    let k2 = keypair::generate(author).expect("gen k2");
    let recovery = keypair::generate("ai:pg-recovery").expect("gen recovery");

    register_pg_agent(&store, author).await;
    let genesis_at = chrono::Utc::now().to_rfc3339();
    let genesis = LineageRecord::genesis(
        author,
        &k1.public_base64(),
        Some(recovery.public_base64()),
        &genesis_at,
    );
    let genesis_sig = sign_succession(&k1, &genesis.to_signable()).expect("sign genesis");
    store
        .append_lineage_record(&ctx, author, &genesis, &genesis_sig)
        .await
        .expect("append genesis on PG");

    // Mint a write signed by k1 before revocation.
    let mut backdated = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "team/pg-p5".to_string(),
        title: "pg backdated revoked".to_string(),
        content: "signed with k1 before revocation".to_string(),
        memory_kind: MemoryKind::default(),
        tier: Tier::Mid,
        created_at: now_attestable_rfc3339(),
        updated_at: now_attestable_rfc3339(),
        metadata: serde_json::json!({ "agent_id": author }),
        ..Memory::default()
    };
    let sig_k1 = sign_memory_write(&k1, &backdated, author).expect("sign with k1");
    backdated.metadata.as_object_mut().expect("obj").insert(
        field_names::WRITE_SIGNATURE.to_string(),
        serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(sig_k1)),
    );
    backdated.metadata.as_object_mut().expect("obj").insert(
        field_names::ATTEST_LEVEL.to_string(),
        serde_json::Value::String("agent_attested".to_string()),
    );

    // Append LineageReason::Revocation succeeding k1 -> k2.
    let revoke_at = (chrono::Utc::now() + chrono::Duration::seconds(60)).to_rfc3339();
    let rev_rec = LineageRecord::revocation(
        &genesis,
        &k2.public_base64(),
        0,
        Some(recovery.public_base64()),
        &revoke_at,
    )
    .expect("build revocation");
    let rev_sig = sign_succession(&k1, &rev_rec.to_signable()).expect("sign revocation");
    store
        .append_lineage_record(&ctx, author, &rev_rec, &rev_sig)
        .await
        .expect("append revocation on PG");

    // 1. NHI-P0-2: PG attestation lookup excludes k1 and surfaces k1 in revoked_pubkeys_b64.
    let resolved = store
        .agent_pubkey_for_attestation_at(author, &backdated.created_at)
        .await
        .expect("pg attestation lookup");
    assert!(
        !resolved.candidate_pubkeys_b64.contains(&k1.public_base64()),
        "revoked k1 must not be active candidate on PG: {resolved:?}"
    );
    assert!(
        resolved.revoked_pubkeys_b64.contains(&k1.public_base64()),
        "revoked k1 must be in revoked_pubkeys_b64 on PG: {resolved:?}"
    );
    let outcome =
        reconcile_imported_attestation(&mut backdated, Some(author), false, Some(&resolved));
    assert_eq!(
        outcome.disposition,
        ImportAttestDisposition::Skipped(ImportSkipCause::ForgedSignature),
        "backdated revoked-key write must be refused on PG"
    );

    // 2. NHI-P0-3: MemoryStoreIdentity::lookup_verifying_keys_at excludes revoked k1 and includes k2.
    let keys = store
        .lookup_verifying_keys_at(author, None)
        .await
        .expect("pg lookup_verifying_keys_at");
    assert!(
        !keys.iter().any(|k| k.to_bytes() == k1.public.to_bytes()),
        "revoked k1 must be excluded from PG lookup_verifying_keys_at"
    );
    assert!(
        keys.iter().any(|k| k.to_bytes() == k2.public.to_bytes()),
        "successor k2 must be present in PG lookup_verifying_keys_at"
    );

    // 3. NHI-P0-2/3: direct revoke_agent_pubkey stamps revoked_at on PG and drops key from lookup.
    let direct_agent = "ai:pg-direct-revoke";
    let direct_ctx = CallerContext::for_agent(direct_agent.to_string());
    let direct_kp = keypair::generate(direct_agent).expect("gen direct kp");
    register_pg_agent(&store, direct_agent).await;
    let proof = prove_possession_via_store(
        &store,
        &direct_ctx,
        direct_agent,
        direct_kp.private.as_ref().expect("direct signing key"),
    )
    .await
    .expect("prove possession");
    store
        .bind_agent_pubkey(&direct_ctx, direct_agent, &direct_kp.public_base64(), proof)
        .await
        .expect("bind direct pubkey");
    store
        .revoke_agent_pubkey(&direct_ctx, direct_agent)
        .await
        .expect("revoke direct pubkey on PG");

    let direct_resolved = store
        .agent_pubkey_for_attestation_at(direct_agent, &now_attestable_rfc3339())
        .await
        .expect("pg attestation lookup after direct revoke");
    assert!(
        !direct_resolved
            .candidate_pubkeys_b64
            .contains(&direct_kp.public_base64()),
        "directly revoked key must not remain candidate on PG: {direct_resolved:?}"
    );
    assert!(
        direct_resolved
            .revoked_pubkeys_b64
            .contains(&direct_kp.public_base64()),
        "directly revoked key must be stamped revoked on PG: {direct_resolved:?}"
    );
    let direct_keys = store
        .lookup_verifying_keys_at(direct_agent, None)
        .await
        .expect("pg lookup after direct revoke");
    assert!(
        !direct_keys
            .iter()
            .any(|k| k.to_bytes() == direct_kp.public.to_bytes()),
        "directly revoked key must be excluded from PG lookup_verifying_keys_at"
    );
}
