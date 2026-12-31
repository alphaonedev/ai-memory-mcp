// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10841` + `#10842` Live PostgreSQL 19 parity tests:
//! - `#10841`: `PostgresStore::read_witness_db_snapshot` + signed off-box
//!   anchor push/verify + rollback & tamper detection.
//! - `#10842`: `PostgresStore::compaction_anchor_create` /
//!   `compaction_anchor_verify` proving byte-identical 4-way continuity verdict
//!   parity with SQLite (`verified_match`, `authorized_invalidation` for both
//!   lineage-preserving `supersedes` and content-destroying signed delete / D12
//!   tombstone, `unauthorized_mismatch` on unsigned raw SQL tamper, and
//!   `unknown_partial` on missing / `scope_partial` anchors).

use std::time::Duration;

use ai_memory::models::compaction_anchor::{
    AuthorizedTransitionKind, CompactionSnapshotInput, ContinuityVerdictKind, PredecessorState,
};
use ai_memory::models::{Memory, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::signed_events::witness_push::{
    GENESIS_ANCHOR_HASH, WitnessVerifyStatus, anchor_hash_hex, evaluate_witness_against_db,
    sign_witness_push_anchor, verify_anchor_chain,
};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, MemoryStoreCoordination, MemoryStoreCore};
use serde_json::json;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::common;
use crate::pg_barrier::ScratchDb;
use common::postgres_url;

fn require_postgres_url() -> Option<String> {
    if let Some(url) = postgres_url() {
        return Some(url);
    }
    assert!(
        std::env::var_os("CI").is_none(),
        "AI_MEMORY_TEST_POSTGRES_URL must be set in CI"
    );
    eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
    None
}

async fn admin_pool(url: &str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(15))
        .connect(url)
        .await
        .expect("admin pool connect")
}

async fn enable_pg_extensions(url: &str) {
    let pool = admin_pool(url).await;
    let _ = sqlx::query("CREATE EXTENSION IF NOT EXISTS age")
        .execute(&pool)
        .await;
    let _ = sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
        .execute(&pool)
        .await;
    pool.close().await;
}

fn ensure_pg_daemon_keypair() -> ai_memory::identity::keypair::AgentKeypair {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = ai_memory::identity::test_key_dir::install();
        let dir = ai_memory::identity::keypair::default_key_dir().expect("default key dir");
        let label = ai_memory::identity::keypair::DAEMON_KEYPAIR_LABEL;
        let kp = match ai_memory::identity::keypair::load(label, &dir) {
            Ok(existing) if existing.can_sign() => existing,
            _ => {
                let fresh =
                    ai_memory::identity::keypair::generate(label).expect("generate daemon key");
                ai_memory::identity::keypair::save(&fresh, &dir).expect("save daemon key");
                fresh
            }
        };
        let signing_key = kp.private.clone().expect("private key");
        ai_memory::governance::audit::init_audit_signers(Some(&signing_key));
    });
    let dir = ai_memory::identity::keypair::default_key_dir().expect("default key dir");
    ai_memory::identity::keypair::load(ai_memory::identity::keypair::DAEMON_KEYPAIR_LABEL, &dir)
        .expect("load initialized daemon key")
}

fn pg_mem(id: &str, ns: &str, content: &str, agent: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: format!("title-{id}"),
        content: content.to_string(),
        tags: vec!["w1b2-pg".to_string()],
        priority: 7,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"agent_id": agent}),
        version: 1,
        ..Default::default()
    }
}

fn pg_link(
    source_id: &str,
    target_id: &str,
    relation: MemoryLinkRelation,
    agent: &str,
) -> MemoryLink {
    MemoryLink {
        source_id: source_id.to_string(),
        target_id: target_id.to_string(),
        relation,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        valid_from: None,
        valid_until: None,
        observed_by: Some(agent.to_string()),
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

#[tokio::test]
async fn pg_witness_and_compaction_4way_parity_10841_10842() {
    let Some(base_url) = require_postgres_url() else {
        return;
    };
    let daemon_kp = ensure_pg_daemon_keypair();
    let scratch = ScratchDb::create(&base_url, "w1b2_10841_10842")
        .await
        .expect("create scratch db");
    let scratch_url = scratch.url();
    enable_pg_extensions(&scratch_url).await;

    let store = PostgresStore::connect_with_dim(&scratch_url, 384)
        .await
        .expect("connect PostgresStore");

    let agent_name = String::from("ai:pg-w1b2");
    let ctx = CallerContext::for_agent(agent_name.clone());
    let ns = "team/pg-w1b2";

    let m_ok = pg_mem("pg-ok", ns, "intact pg memory", &agent_name);
    let m_sup_old = pg_mem("pg-sup-old", ns, "old pg decision", &agent_name);
    let m_sup_new = pg_mem("pg-sup-new", ns, "new pg decision", &agent_name);
    let m_del = pg_mem("pg-del", ns, "pg memory to delete", &agent_name);
    let m_tamper = pg_mem("pg-tamper", ns, "pg memory to raw tamper", &agent_name);

    for m in [&m_ok, &m_sup_old, &m_sup_new, &m_del, &m_tamper] {
        store.store(&ctx, m).await.expect("store pg memory");
    }

    // Seed a signed link so signed_events has a signed chain head on PG.
    let seed_link = pg_link(
        &m_ok.id,
        &m_sup_old.id,
        MemoryLinkRelation::RelatedTo,
        &agent_name,
    );
    store
        .link_signed(&ctx, &seed_link, Some(&daemon_kp))
        .await
        .expect("pg seed link");

    // ---- #10841 PostgreSQL witness snapshot & rollback detection ----
    let snap1 = store
        .read_witness_db_snapshot(None, Some(&daemon_kp.public))
        .await
        .expect("pg witness snapshot 1");
    assert!(
        snap1.chain_intact,
        "PG chain intact: {:?}",
        snap1.chain_error
    );
    assert!(snap1.chain_head_seq > 0);

    let a1 = sign_witness_push_anchor(
        snap1.chain_head_seq,
        &snap1.head_hash,
        GENESIS_ANCHOR_HASH,
        chrono::Utc::now().timestamp(),
        "pg-node-1",
        snap1.db_id.clone(),
        &daemon_kp,
    )
    .expect("sign pg anchor 1");
    let tip1 = verify_anchor_chain(std::slice::from_ref(&a1), &daemon_kp.public)
        .expect("verify pg anchor chain")
        .expect("tip1");
    let snap1_check = store
        .read_witness_db_snapshot(Some(tip1.anchor.chain_head_seq), Some(&daemon_kp.public))
        .await
        .expect("pg witness snapshot check");
    let v_intact = evaluate_witness_against_db(Some(&tip1), &snap1_check);
    assert_eq!(v_intact.status, WitnessVerifyStatus::Intact);
    assert!(v_intact.intact);

    // Simulate an off-box anchor ahead of the live PG DB (rollback detection).
    let future_anchor = sign_witness_push_anchor(
        snap1.chain_head_seq + 10,
        &"cc".repeat(32),
        &anchor_hash_hex(&a1),
        chrono::Utc::now().timestamp(),
        "pg-node-1",
        snap1.db_id.clone(),
        &daemon_kp,
    )
    .expect("sign future anchor");
    let tip_future = verify_anchor_chain(&[a1, future_anchor], &daemon_kp.public)
        .expect("verify future chain")
        .expect("tip_future");
    let v_rollback = evaluate_witness_against_db(Some(&tip_future), &snap1_check);
    assert_eq!(v_rollback.status, WitnessVerifyStatus::RollbackDetected);
    assert!(v_rollback.reason.contains("chain_head_seq_rollback"));

    // ---- #10842 PostgreSQL 4-way continuity verdict parity ----

    // 1. verified_match
    let input_ok = CompactionSnapshotInput::parse(&json!({
        "session_id": "pg-sess-1",
        "exact_ids": ["pg-ok", "PR-10842"],
        "paths": ["crates/ai-memory-store-postgres/src/postgres/compaction_anchor.rs"],
        "decisions": ["PG 19 parity"],
        "approvals": ["operator"],
        "active_limits": ["no migrations"],
        "open_obligations": ["pass CI"]
    }))
    .expect("parse input_ok");
    let created_ok = store
        .compaction_anchor_create(&ctx, ns, "PG snapshot ok", &input_ok, Some(&daemon_kp))
        .await
        .expect("create pg anchor ok");
    assert_eq!(created_ok.fingerprinted_memories, 1);
    let rep_ok = store
        .compaction_anchor_verify(&ctx, &created_ok.anchor_id, Some(&agent_name), None, false)
        .await
        .expect("verify pg anchor ok");
    assert_eq!(rep_ok.verdict, ContinuityVerdictKind::VerifiedMatch);
    assert!(!rep_ok.fail_closed);
    assert!(rep_ok.can_advance_cursor);
    assert_eq!(
        rep_ok.snapshot.as_ref().expect("snapshot").session_id,
        "pg-sess-1"
    );

    // 2a. authorized_invalidation (lineage-preserving supersedes)
    let input_sup = CompactionSnapshotInput::parse(&json!({
        "session_id": "pg-sess-2",
        "referenced_memory_ids": ["pg-sup-old"]
    }))
    .expect("parse input_sup");
    let created_sup = store
        .compaction_anchor_create(&ctx, ns, "PG snapshot sup", &input_sup, Some(&daemon_kp))
        .await
        .expect("create pg anchor sup");
    let sup_link = pg_link(
        &m_sup_new.id,
        &m_sup_old.id,
        MemoryLinkRelation::Supersedes,
        &agent_name,
    );
    store
        .link_signed(&ctx, &sup_link, Some(&daemon_kp))
        .await
        .expect("pg signed supersedes");
    let rep_sup = store
        .compaction_anchor_verify(&ctx, &created_sup.anchor_id, Some(&agent_name), None, false)
        .await
        .expect("verify pg sup");
    assert_eq!(
        rep_sup.verdict,
        ContinuityVerdictKind::AuthorizedInvalidation
    );
    assert_eq!(rep_sup.lineage_preserved, Some(true));
    assert_eq!(
        rep_sup.predecessor_state,
        Some(PredecessorState::ContentRetained)
    );
    assert_eq!(rep_sup.predecessor_id.as_deref(), Some("pg-sup-old"));
    assert_eq!(
        rep_sup.transition_kind,
        Some(AuthorizedTransitionKind::Supersedes)
    );
    assert!(rep_sup.event_seq.unwrap_or(0) > 0);

    // 2b. authorized_invalidation (content-destroying signed delete + D12 tombstone)
    let input_del = CompactionSnapshotInput::parse(&json!({
        "session_id": "pg-sess-3",
        "referenced_memory_ids": ["pg-del"]
    }))
    .expect("parse input_del");
    let created_del = store
        .compaction_anchor_create(&ctx, ns, "PG snapshot del", &input_del, Some(&daemon_kp))
        .await
        .expect("create pg anchor del");
    store
        .delete(&ctx, "pg-del")
        .await
        .expect("pg signed delete");
    let rep_del = store
        .compaction_anchor_verify(&ctx, &created_del.anchor_id, Some(&agent_name), None, false)
        .await
        .expect("verify pg del");
    assert_eq!(
        rep_del.verdict,
        ContinuityVerdictKind::AuthorizedInvalidation
    );
    assert_eq!(rep_del.lineage_preserved, Some(false));
    assert_eq!(
        rep_del.predecessor_state,
        Some(PredecessorState::TombstonedErased)
    );
    assert_eq!(rep_del.predecessor_id.as_deref(), Some("pg-del"));
    assert!(rep_del.event_seq.unwrap_or(0) > 0);

    // 3. unauthorized_mismatch (unsigned raw SQL tamper on PG)
    let input_tamper = CompactionSnapshotInput::parse(&json!({
        "session_id": "pg-sess-4",
        "referenced_memory_ids": ["pg-tamper"]
    }))
    .expect("parse input_tamper");
    let created_tamper = store
        .compaction_anchor_create(
            &ctx,
            ns,
            "PG snapshot tamper",
            &input_tamper,
            Some(&daemon_kp),
        )
        .await
        .expect("create pg anchor tamper");

    let raw_pool = admin_pool(&scratch_url).await;
    sqlx::query("UPDATE memories SET content = 'UNSIGNED PG TAMPER' WHERE id = $1")
        .bind("pg-tamper")
        .execute(&raw_pool)
        .await
        .expect("raw sql tamper on pg");
    raw_pool.close().await;

    let rep_tamper = store
        .compaction_anchor_verify(
            &ctx,
            &created_tamper.anchor_id,
            Some(&agent_name),
            None,
            false,
        )
        .await
        .expect("verify pg tamper");
    assert_eq!(
        rep_tamper.verdict,
        ContinuityVerdictKind::UnauthorizedMismatch
    );
    assert!(rep_tamper.fail_closed);
    assert!(!rep_tamper.can_advance_cursor);
    assert!(rep_tamper.snapshot.is_none());
    assert!(
        rep_tamper
            .mismatch_details
            .iter()
            .any(|d| d.contains("unsigned_memory_tamper:pg-tamper"))
    );

    // 4. unknown_partial (missing anchor + scope_partial=true)
    let rep_missing = store
        .compaction_anchor_verify(&ctx, "missing-pg-anchor", Some(&agent_name), None, false)
        .await
        .expect("verify pg missing");
    assert_eq!(rep_missing.verdict, ContinuityVerdictKind::UnknownPartial);
    assert!(rep_missing.fail_closed);
    assert!(!rep_missing.can_advance_cursor);

    let input_partial = CompactionSnapshotInput::parse(&json!({
        "session_id": "pg-sess-5",
        "scope_partial": true
    }))
    .expect("parse input_partial");
    let created_partial = store
        .compaction_anchor_create(
            &ctx,
            ns,
            "PG snapshot partial",
            &input_partial,
            Some(&daemon_kp),
        )
        .await
        .expect("create pg anchor partial");
    let rep_partial = store
        .compaction_anchor_verify(
            &ctx,
            &created_partial.anchor_id,
            Some(&agent_name),
            None,
            false,
        )
        .await
        .expect("verify pg partial");
    assert_eq!(rep_partial.verdict, ContinuityVerdictKind::UnknownPartial);
    assert!(rep_partial.fail_closed);
    assert!(!rep_partial.can_advance_cursor);

    store.pool().close().await;
    drop(store);
    drop(scratch);
}
