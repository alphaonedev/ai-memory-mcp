// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Campaign F (#7029) library-side cells that require the `#[cfg(test)]`-only
//! H1 (`AI_MEMORY_TEST_FAIL_BEFORE_SIGNED_COMMIT`) and H2
//! (`AI_MEMORY_TEST_CLOCK_OFFSET_SECS`) hooks (#7103):
//!
//! - `f1e_signed_commit_enospc_sqlite`  (Cell F1e)
//! - `f1f_signed_commit_enospc_postgres` (Cell F1f)
//! - `f3a_clock_skew_1h_1d_sqlite`      (Cell F3a)
//! - `f3b_clock_skew_1h_1d_postgres`    (Cell F3b)

#[cfg(feature = "sal-postgres")]
use super::scenarios::ERR_OWNED_PG_URL;
use super::scenarios::{
    self, AGENT, CLOCK_ENV, ERR_EXPECTED_OFFSET, ERR_INJECTED_BEFORE_SIGNED_COMMIT,
    ERR_OFFSET_INTEGER, ERR_PRIVATE_SQLITE, FAIL_ENV, HOOK_TARGET_ID_7029,
};
use super::{DB_ENV, EXPECT_ENV, HEALTHY_ID, MODE_ENV, assert_child};
#[cfg(feature = "sal-postgres")]
use super::{OWNED_PG_URL_ENV, pg_url_or_skip};
use crate::governance::rules_store::{
    self, Rule, canonical_bytes_for_signing, verify_rule_signature,
};
use crate::models::{Memory, Tier, default_metadata};
use crate::store::CallerContext;
use crate::store::MemoryStoreCore;
use crate::store::sqlite::SqliteStore;
use chrono::{Duration, Utc};
use ed25519_dalek::{Signer as _, SigningKey};

const F1E_TEST: &str = "failure_hook_tests::campaign_f_cells::f1e_signed_commit_enospc_sqlite";
#[cfg(feature = "sal-postgres")]
const F1F_TEST: &str = "failure_hook_tests::campaign_f_cells::f1f_signed_commit_enospc_postgres";
const F3A_TEST: &str = "failure_hook_tests::campaign_f_cells::f3a_clock_skew_1h_1d_sqlite";
#[cfg(feature = "sal-postgres")]
const F3B_TEST: &str = "failure_hook_tests::campaign_f_cells::f3b_clock_skew_1h_1d_postgres";

const SKEW_OFFSETS: [i64; 5] = [
    -crate::SECS_PER_DAY,
    -crate::SECS_PER_HOUR,
    0,
    crate::SECS_PER_HOUR,
    crate::SECS_PER_DAY,
];

fn make_signed_rule(id: &str) -> (Rule, ed25519_dalek::VerifyingKey) {
    let key = SigningKey::from_bytes(&[0x42u8; 32]);
    let vk = key.verifying_key();
    let mut rule = Rule {
        id: id.to_string(),
        kind: "deny_tool".to_string(),
        matcher: "danger_tool".to_string(),
        severity: "refuse".to_string(),
        reason: "campaign-f-clock-skew-7029".to_string(),
        namespace: "fi-7029".to_string(),
        created_by: "operator:fi-7029".to_string(),
        created_at: Utc::now().timestamp(),
        enabled: true,
        signature: None,
        attest_level: rules_store::ATTEST_OPERATOR_SIGNED.to_string(),
        pinned: false,
    };
    let canonical = canonical_bytes_for_signing(&rule).expect("canonical rule bytes");
    rule.signature = Some(key.sign(&canonical).to_bytes().to_vec());
    (rule, vk)
}

fn make_ordered_memories(prefix: &str) -> Vec<Memory> {
    let base = Utc::now();
    let deltas = [
        ("t-minus-1d", -Duration::days(1)),
        ("t-minus-1h", -Duration::hours(1)),
        ("t-plus-1h", Duration::hours(1)),
    ];
    deltas
        .into_iter()
        .map(|(suffix, delta)| {
            let ts = (base + delta).to_rfc3339();
            let mut metadata = default_metadata();
            metadata["agent_id"] = AGENT.into();
            metadata["scope"] = "public".into();
            Memory {
                id: format!("{prefix}-{suffix}"),
                tier: Tier::Long,
                namespace: "fi-7029-order".to_string(),
                title: format!("monotonic {suffix}"),
                content: format!("monotonic ordering probe {suffix}"),
                created_at: ts.clone(),
                updated_at: ts,
                metadata,
                ..Memory::default()
            }
        })
        .collect()
}

/// Cell F1e: Disk full / fault during signed-commit write on SQLite.
/// Verifies error return, zero partial row, zero unsigned commit, chain
/// integrity before/after recovery, and `MemoryStore::verify` clean after retry.
#[test]
fn f1e_signed_commit_enospc_sqlite() {
    if let Ok(mode) = std::env::var(MODE_ENV) {
        #[cfg(feature = "test-support")]
        ai_memory_store_sqlite::test_hooks::set_fail_before_signed_commit_hook(
            crate::recover::durability::fail_before_signed_commit_decision,
            crate::recover::durability::INJECTED_BEFORE_SIGNED_COMMIT_MSG,
        );
        let path = std::env::var(DB_ENV).expect("private DB path");
        let db_path = std::path::Path::new(&path);
        let conn = crate::db::open(db_path).expect(ERR_PRIVATE_SQLITE);
        if mode == "armed" {
            assert_eq!(scenarios::sqlite_counts(&conn), (0, 0, 0));
            let err = scenarios::sqlite_capture(&conn, HOOK_TARGET_ID_7029, false)
                .expect_err("armed signed-commit write must fail");
            assert!(format!("{err:?}").contains(ERR_INJECTED_BEFORE_SIGNED_COMMIT));
            assert_eq!(
                scenarios::sqlite_counts(&conn),
                (0, 0, 0),
                "no partial row or unsigned commit after F1e fault"
            );
            scenarios::sqlite_capture(&conn, HEALTHY_ID, false).expect("healthy baseline write");
            assert_eq!(scenarios::sqlite_counts(&conn), (1, 1, 1));
            assert!(scenarios::sqlite_capture(&conn, HOOK_TARGET_ID_7029, false).is_err());
            assert_eq!(scenarios::sqlite_counts(&conn), (1, 1, 1));
            let chain =
                crate::signed_events::verify_chain(&conn, None, None).expect("verify_chain");
            assert!(chain.chain_break.is_none(), "chain must stay unbroken");
            assert_eq!(chain.rows_checked, 1);
        } else {
            assert_eq!(mode, "retry");
            assert_eq!(scenarios::sqlite_counts(&conn), (1, 1, 1));
            scenarios::sqlite_capture(&conn, HOOK_TARGET_ID_7029, false)
                .expect("recovery retry must succeed once fault clears");
            assert_eq!(scenarios::sqlite_counts(&conn), (2, 2, 2));
            let chain =
                crate::signed_events::verify_chain(&conn, None, None).expect("verify_chain");
            assert!(chain.chain_break.is_none(), "recovered chain unbroken");
            assert_eq!(chain.rows_checked, 2);
            drop(conn);
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            runtime.block_on(async {
                let store = SqliteStore::open(db_path).expect("open SqliteStore");
                let ctx = CallerContext::for_agent(AGENT);
                for id in [HEALTHY_ID, HOOK_TARGET_ID_7029] {
                    let report = store.verify(&ctx, id).await.expect("memory_verify");
                    assert!(
                        report.integrity_ok,
                        "F1e memory_verify integrity_ok failed for {id}: {:?}",
                        report.findings
                    );
                    assert_ne!(report.cid_ok, Some(false), "F1e cid_ok false for {id}");
                }
            });
        }
        return;
    }
    let sandbox = crate::test_support::TestSandbox::new();
    let db = sandbox.root().join("f1e.db");
    let path = db.to_str().expect("fixture path");
    assert_child(&crate::test_support::spawn_test_child(
        &sandbox,
        F1E_TEST,
        &[
            (MODE_ENV, "armed"),
            (DB_ENV, path),
            (FAIL_ENV, HOOK_TARGET_ID_7029),
        ],
    ));
    assert_child(&crate::test_support::spawn_test_child(
        &sandbox,
        F1E_TEST,
        &[(MODE_ENV, "retry"), (DB_ENV, path)],
    ));
}

/// Cell F1f: Disk full / fault during signed-commit write on Postgres.
#[cfg(feature = "sal-postgres")]
#[test]
fn f1f_signed_commit_enospc_postgres() {
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    if let Ok(mode) = std::env::var(MODE_ENV) {
        runtime.block_on(async {
            let url = std::env::var(OWNED_PG_URL_ENV).expect(ERR_OWNED_PG_URL);
            let store = scenarios::pg::fault_pg_connect_owned(&url).await;
            #[cfg(feature = "test-support")]
            ai_memory_store_postgres::test_hooks::set_fail_before_signed_commit_hook(
                crate::recover::durability::fail_before_signed_commit_decision,
                crate::recover::durability::INJECTED_BEFORE_SIGNED_COMMIT_MSG,
            );
            let ctx = CallerContext::for_agent(AGENT);
            if mode == "armed" {
                assert_eq!(scenarios::pg::fault_pg_counts(&store).await, (0, 0, 0));
                let err = scenarios::pg::fault_pg_capture(&store, HOOK_TARGET_ID_7029)
                    .await
                    .expect_err("armed PG signed-commit write must fail");
                assert!(format!("{err:?}").contains(ERR_INJECTED_BEFORE_SIGNED_COMMIT));
                assert_eq!(scenarios::pg::fault_pg_counts(&store).await, (0, 0, 0));
                scenarios::pg::fault_pg_capture(&store, HEALTHY_ID)
                    .await
                    .expect("healthy PG baseline write");
                assert_eq!(scenarios::pg::fault_pg_counts(&store).await, (1, 1, 1));
                assert!(
                    scenarios::pg::fault_pg_capture(&store, HOOK_TARGET_ID_7029)
                        .await
                        .is_err()
                );
                assert_eq!(scenarios::pg::fault_pg_counts(&store).await, (1, 1, 1));
            } else {
                assert_eq!(mode, "retry");
                assert_eq!(scenarios::pg::fault_pg_counts(&store).await, (1, 1, 1));
                scenarios::pg::fault_pg_capture(&store, HOOK_TARGET_ID_7029)
                    .await
                    .expect("PG recovery retry must succeed");
                assert_eq!(scenarios::pg::fault_pg_counts(&store).await, (2, 2, 2));
                for id in [HEALTHY_ID, HOOK_TARGET_ID_7029] {
                    let report = store.verify(&ctx, id).await.expect("PG memory_verify");
                    assert!(
                        report.integrity_ok,
                        "F1f PG memory_verify integrity_ok failed for {id}: {:?}",
                        report.findings
                    );
                    assert_ne!(report.cid_ok, Some(false), "F1f PG cid_ok false for {id}");
                }
                let seqs: Vec<Option<i64>> = sqlx::query_scalar(
                    "SELECT sequence FROM signed_events ORDER BY COALESCE(sequence, 0) ASC",
                )
                .fetch_all(store.pool())
                .await
                .expect("PG signed_events sequences");
                assert_eq!(seqs.len(), 2, "both recovered signed_events rows present");
            }
            store.pool().close().await;
        });
        return;
    }
    let Some(supplied) = pg_url_or_skip(F1F_TEST) else {
        return;
    };
    let (admin, name, store) = runtime.block_on(scenarios::pg::fault_pg_create());
    let mut url = reqwest::Url::parse(&supplied).expect("valid URL");
    url.set_path(&format!("/{name}"));
    let sandbox = crate::test_support::TestSandbox::new();
    let armed = crate::test_support::spawn_test_child(
        &sandbox,
        F1F_TEST,
        &[
            (MODE_ENV, "armed"),
            (OWNED_PG_URL_ENV, url.as_str()),
            (FAIL_ENV, HOOK_TARGET_ID_7029),
        ],
    );
    let retry = crate::test_support::spawn_test_child(
        &sandbox,
        F1F_TEST,
        &[(MODE_ENV, "retry"), (OWNED_PG_URL_ENV, url.as_str())],
    );
    runtime.block_on(scenarios::pg::fault_pg_cleanup(admin, name, store));
    assert_child(&armed);
    assert_child(&retry);
}

/// Cell F3a: Clock skew (`±1h`, `±1d`) on SQLite across store, recall, TTL
/// expiry, monotonic `created_at` ordering, and signed-rule validity.
#[test]
fn f3a_clock_skew_1h_1d_sqlite() {
    if std::env::var_os(MODE_ENV).is_some() {
        #[cfg(feature = "test-support")]
        ai_memory_store_sqlite::test_hooks::set_eval_clock_at_hook(crate::eval_clock::at);
        let expected: i64 = std::env::var(EXPECT_ENV)
            .expect(ERR_EXPECTED_OFFSET)
            .parse()
            .expect(ERR_OFFSET_INTEGER);
        assert_eq!(crate::eval_clock::offset_secs(), expected);
        // 1. TTL recall + hybrid recall + GC + real-clock write stamps
        scenarios::sqlite_clock(expected);
        // 2. Monotonic created_at ordering + signed-rule validity under skew
        let conn = crate::db::open(std::path::Path::new(":memory:")).expect(ERR_PRIVATE_SQLITE);
        let ordered = make_ordered_memories("f3a");
        for m in &ordered {
            crate::storage::insert(&conn, m).expect("insert ordered memory");
        }
        let mut stmt = conn
            .prepare(
                "SELECT id, created_at FROM memories WHERE namespace = 'fi-7029-order' ORDER BY created_at ASC",
            )
            .expect("prepare ordered");
        let got: Vec<(String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("query ordered")
            .collect::<Result<_, _>>()
            .expect("collect ordered");
        assert_eq!(
            got.len(),
            ordered.len(),
            "no premature expiry of Long-tier memories"
        );
        assert_eq!(got[0].0, "f3a-t-minus-1d");
        assert_eq!(got[1].0, "f3a-t-minus-1h");
        assert_eq!(got[2].0, "f3a-t-plus-1h");
        assert!(got[0].1 < got[1].1 && got[1].1 < got[2].1);

        let (rule, vk) = make_signed_rule("f3a-rule-skew");
        rules_store::insert(&conn, &rule).expect("insert signed rule");
        let reloaded = rules_store::get(&conn, &rule.id)
            .expect("get rule")
            .expect("rule present");
        verify_rule_signature(&reloaded, &vk)
            .expect("signed rule must remain valid under clock skew");
        return;
    }
    for offset in SKEW_OFFSETS {
        let expected = offset.to_string();
        let sandbox = crate::test_support::TestSandbox::new();
        assert_child(&crate::test_support::spawn_test_child(
            &sandbox,
            F3A_TEST,
            &[
                (MODE_ENV, "clock"),
                (EXPECT_ENV, expected.as_str()),
                (CLOCK_ENV, expected.as_str()),
            ],
        ));
    }
}

/// Cell F3b: Clock skew (`±1h`, `±1d`) on Postgres across store, recall, TTL
/// expiry, monotonic `created_at` ordering, and signed-rule validity.
#[cfg(feature = "sal-postgres")]
#[test]
fn f3b_clock_skew_1h_1d_postgres() {
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    if std::env::var_os(MODE_ENV).is_some() {
        let expected: i64 = std::env::var(EXPECT_ENV)
            .expect(ERR_EXPECTED_OFFSET)
            .parse()
            .expect(ERR_OFFSET_INTEGER);
        assert_eq!(crate::eval_clock::offset_secs(), expected);
        runtime.block_on(async {
            let url = std::env::var(OWNED_PG_URL_ENV).expect(ERR_OWNED_PG_URL);
            let store = scenarios::pg::fault_pg_connect_owned(&url).await;
            #[cfg(feature = "test-support")]
            ai_memory_store_postgres::test_hooks::set_eval_clock_hooks(
                crate::eval_clock::at,
                crate::eval_clock::pg_now_sql,
            );
            // 1. TTL recall + hybrid/vector recall + GC + real-clock write stamps
            scenarios::pg::fault_pg_clock(&store, expected).await;
            // 2. Monotonic created_at ordering under skew
            let ctx = CallerContext::for_agent(AGENT);
            let ordered = make_ordered_memories("f3b");
            for m in &ordered {
                store.store(&ctx, m).await.expect("store PG ordered memory");
            }
            let got: Vec<(String, chrono::DateTime<Utc>)> = sqlx::query_as(
                "SELECT id, created_at FROM memories WHERE namespace = 'fi-7029-order' ORDER BY created_at ASC",
            )
            .fetch_all(store.pool())
            .await
            .expect("PG ordered query");
            assert_eq!(got.len(), ordered.len(), "no premature expiry on PG");
            assert_eq!(got[0].0, "f3b-t-minus-1d");
            assert_eq!(got[1].0, "f3b-t-minus-1h");
            assert_eq!(got[2].0, "f3b-t-plus-1h");
            assert!(got[0].1 < got[1].1 && got[1].1 < got[2].1);
            // 3. Signed-rule validity stability under skew
            let (rule, vk) = make_signed_rule("f3b-rule-skew");
            verify_rule_signature(&rule, &vk)
                .expect("signed rule must remain valid under PG clock skew");
            store.pool().close().await;
        });
        return;
    }
    let Some(supplied) = pg_url_or_skip(F3B_TEST) else {
        return;
    };
    for offset in SKEW_OFFSETS {
        let (admin, name, store) = runtime.block_on(scenarios::pg::fault_pg_create());
        let mut url = reqwest::Url::parse(&supplied).expect("valid URL");
        url.set_path(&format!("/{name}"));
        let expected = offset.to_string();
        let sandbox = crate::test_support::TestSandbox::new();
        let child = crate::test_support::spawn_test_child(
            &sandbox,
            F3B_TEST,
            &[
                (MODE_ENV, "clock"),
                (EXPECT_ENV, expected.as_str()),
                (CLOCK_ENV, expected.as_str()),
                (OWNED_PG_URL_ENV, url.as_str()),
            ],
        );
        runtime.block_on(scenarios::pg::fault_pg_cleanup(admin, name, store));
        assert_child(&child);
    }
}
