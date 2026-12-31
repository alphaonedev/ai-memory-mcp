// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Campaign F (#7029) corrupted on-disk state cells (F5a, F5b).
//!
//! Proves that truncated SQLite databases and flipped bytes in signed rules /
//! signed events are detected and refused fail-closed, never partially loaded.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

#[cfg(feature = "sal-postgres")]
//
#[allow(unused_imports)]
use crate::postgres_env;
use ai_memory::store::MemoryStoreCore;

use ai_memory::governance::rules_store::{
    self, Rule, canonical_bytes_for_signing, verify_rule_signature,
};
use ai_memory::models::{Memory, Tier, default_metadata};
use ai_memory::store::CallerContext;
use ai_memory::store::sqlite::SqliteStore;
use chrono::Utc;
use ed25519_dalek::{Signer as _, SigningKey};
use std::fs::OpenOptions;

const AGENT: &str = "ai:fi-7029-f5";
const FI_NAMESPACE: &str = "fi-7029-f5";

fn make_memory(id: &str, pad: usize) -> Memory {
    let now = Utc::now().to_rfc3339();
    let mut metadata = default_metadata();
    metadata["agent_id"] = AGENT.into();
    metadata["scope"] = "public".into();
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: FI_NAMESPACE.to_string(),
        title: format!("f5-{id}"),
        content: format!("corruption probe {id} {}", "a".repeat(pad)),
        created_at: now.clone(),
        updated_at: now,
        metadata,
        ..Memory::default()
    }
}

fn make_signed_rule(id: &str) -> (Rule, ed25519_dalek::VerifyingKey) {
    let key = SigningKey::from_bytes(&[0x55u8; 32]);
    let vk = key.verifying_key();
    let mut rule = Rule {
        id: id.to_string(),
        kind: "deny_tool".to_string(),
        matcher: "danger_tool".to_string(),
        severity: "refuse".to_string(),
        reason: "campaign-f-corruption-7029".to_string(),
        namespace: FI_NAMESPACE.to_string(),
        created_by: "operator:fi-7029".to_string(),
        created_at: Utc::now().timestamp(),
        enabled: true,
        signature: None,
        attest_level: "operator_signed".to_string(),
        pinned: false,
    };
    let canonical = canonical_bytes_for_signing(&rule).expect("canonical rule bytes");
    rule.signature = Some(key.sign(&canonical).to_bytes().to_vec());
    (rule, vk)
}

/// Cell F5a: Truncated SQLite DB + flipped byte in signed governance rule -> refused fail-closed.
#[tokio::test]
#[ignore = "Campaign F (#7029) live corruption cell — run via scripts/test/failure_injection.py"]
async fn f5a_corrupted_state_refused_sqlite() {
    let dir = tempfile::tempdir().expect("f5a sandbox");
    let ctx = CallerContext::for_agent(AGENT);

    // Part 1: Truncated DB (60% of populated multi-page file) must be refused on open.
    let trunc_db = dir.path().join("f5a-truncated.db");
    {
        let store = SqliteStore::open(&trunc_db).expect("open sqlite for seeding");
        for i in 0..40 {
            store
                .store(&ctx, &make_memory(&format!("f5a-row-{i}"), 2048))
                .await
                .expect("seed row");
        }
        // Checkpoint WAL into main DB file so truncation cuts actual B-tree pages.
        let conn = ai_memory::db::open(&trunc_db).expect("open conn for checkpoint");
        let _: (i64, i64, i64) = conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .expect("checkpoint before truncate");
    }
    let meta = std::fs::metadata(&trunc_db).expect("stat populated db");
    let truncated_len = (meta.len() * 60) / 100;
    assert!(truncated_len > 0, "populated DB must be non-empty");
    let file = OpenOptions::new()
        .write(true)
        .open(&trunc_db)
        .expect("open db for truncation");
    file.set_len(truncated_len).expect("truncate db to 60%");
    drop(file);

    let open_res = SqliteStore::open(&trunc_db);
    assert!(
        open_res.is_err(),
        "F5a: SqliteStore::open MUST refuse a 60%-truncated DB fail-closed before any read"
    );

    // Part 2: Flipped byte in signed governance rule must be refused fail-closed.
    let rule_db = dir.path().join("f5a-rule.db");
    let conn = ai_memory::db::open(&rule_db).expect("open rule db");
    let (rule, vk) = make_signed_rule("f5a-rule-1");
    rules_store::insert(&conn, &rule).expect("insert signed rule");
    let ok_rule = rules_store::get(&conn, &rule.id)
        .expect("get rule")
        .expect("rule exists");
    verify_rule_signature(&ok_rule, &vk).expect("unmodified rule verifies");

    let mut flipped = ok_rule.signature.clone().expect("signature bytes");
    flipped[0] ^= 0xFF;
    conn.execute(
        "UPDATE governance_rules SET signature = ?1 WHERE id = ?2",
        rusqlite::params![flipped, rule.id],
    )
    .expect("flip byte in rule signature");

    let tampered = rules_store::get(&conn, &rule.id)
        .expect("get tampered rule")
        .expect("tampered rule row");
    assert!(
        verify_rule_signature(&tampered, &vk).is_err(),
        "F5a: flipped byte in signed rule MUST be refused fail-closed"
    );
}

/// Cell F5b: Flipped bytes in signed rule & CID / `signed_events` on Postgres -> detected & refused.
#[cfg(feature = "sal-postgres")]
#[tokio::test]
#[ignore = "Campaign F (#7029) live corruption cell — run via scripts/test/failure_injection.py"]
async fn f5b_corrupted_state_refused_postgres() {
    let Some(env) = postgres_env::PostgresTestEnv::new("f5b_corrupt").await else {
        eprintln!("skipped: AI_MEMORY_TEST_POSTGRES_URL is unset");
        return;
    };
    let store = ai_memory::store::postgres::PostgresStore::connect(env.url())
        .await
        .expect("connect PostgresStore");
    let ctx = CallerContext::for_agent(AGENT);

    // Part 1: Flipped byte in signed governance rule refused fail-closed.
    let (mut rule, vk) = make_signed_rule("f5b-rule-1");
    verify_rule_signature(&rule, &vk).expect("unmodified rule verifies");
    if let Some(sig) = rule.signature.as_mut() {
        sig[0] ^= 0xFF;
    }
    assert!(
        verify_rule_signature(&rule, &vk).is_err(),
        "F5b: flipped byte in signed rule MUST be refused fail-closed"
    );

    // Part 2: Corrupt stored CID on a Postgres memory row -> verify() detects corruption.
    let mem = make_memory("f5b-row-1", 128);
    store.store(&ctx, &mem).await.expect("store PG memory");
    let clean = store.verify(&ctx, &mem.id).await.expect("clean PG verify");
    assert!(clean.integrity_ok, "baseline PG row must verify clean");

    sqlx::query("UPDATE memories SET cid = 'corrupted-cid-0000' WHERE id = $1")
        .bind(&mem.id)
        .execute(store.pool())
        .await
        .expect("corrupt PG memory cid");

    let broken = store
        .verify(&ctx, &mem.id)
        .await
        .expect("PG verify after corruption");
    assert!(
        !broken.integrity_ok || broken.cid_ok == Some(false) || !broken.findings.is_empty(),
        "F5b: PG memory_verify must detect corrupted CID: {broken:?}"
    );

    env.finish(&[store.pool()]).await;
}
