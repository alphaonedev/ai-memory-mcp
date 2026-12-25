// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` Patch 5 Wave 2D — Live PostgreSQL 19.0 red-first TDD suite:
//! - `STD2-P1-1`: PG `schema_observed` ahead-latching monotonicity +
//!   `migrate_locked` `assert_schema_not_poisoned`.
//! - `STD2-P1-4`: PG `consolidate`, `find_paths`, and `kg_timeline` (CTE + AGE)
//!   enforce `lifecycle_state.is_recall_visible()`.
//! - `STD2-P1-5` & `STD2-P1-6`: PG `update`, `update_with_expected_version`,
//!   `consolidate`, and `corroborate_memory` secret screening/redaction.

use std::sync::Arc;
use std::time::Duration;

use ai_memory::config::{AppConfig, ENV_SECRET_SCREEN_MODE};
use ai_memory::corroboration::{CorroborateInput, CorroborationError, active_corroboration_config};
use ai_memory::effective_policy::{EffectivePolicy, EnvSnapshot, with_effective_policy};
use ai_memory::models::{Memory, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::secret_screen::{REDACTION_PLACEHOLDER, SecretScreenMode};
use ai_memory::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD;
use ai_memory::store::postgres::{PostgresStore, RECORD_STOP_REFRESH_TTL_MS};
use ai_memory::store::{
    CallerContext, MemoryStoreBatchEmbed, MemoryStoreCognition, MemoryStoreCore, StoreError,
    UpdatePatch,
};
use serde_json::json;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::common;
use crate::key_dir_sandbox;
use common::postgres_url;

const SCRATCH_PREFIX: &str = "ai_memory_std2_";
const TEST_NS: &str = "std2-w2d-pg-10830";
const TTL_SLACK_MS: u64 = 400;

fn synthetic_gh_token() -> String {
    format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
}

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

fn url_with_db(url: &str, db: &str) -> String {
    let (base, query) = match url.find('?') {
        Some(i) => (&url[..i], &url[i..]),
        None => (url, ""),
    };
    let scheme_end = base.find("://").map_or(0, |i| i + 3);
    let prefix = match base[scheme_end..].find('/') {
        Some(i) => &base[..=scheme_end + i],
        None => base,
    };
    if prefix.ends_with('/') {
        format!("{prefix}{db}{query}")
    } else {
        format!("{prefix}/{db}{query}")
    }
}

async fn admin_pool(url: &str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(15))
        .connect(url)
        .await
        .expect("admin pool connect")
}

struct ScratchDb {
    admin_url: String,
    name: String,
    url: String,
}

impl ScratchDb {
    async fn create(admin_url: &str, tag: &str) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock");
        let name = format!(
            "{SCRATCH_PREFIX}{tag}_{}_{}",
            now.as_secs(),
            now.subsec_nanos()
        );
        let pool = admin_pool(admin_url).await;
        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {name}"))
            .execute(&pool)
            .await;
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&pool)
            .await
            .expect("CREATE DATABASE");
        pool.close().await;
        let url = url_with_db(admin_url, &name);
        let db_pool = admin_pool(&url).await;
        let _ = sqlx::query("CREATE EXTENSION IF NOT EXISTS age")
            .execute(&db_pool)
            .await;
        let _ = sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
            .execute(&db_pool)
            .await;
        db_pool.close().await;
        Self {
            admin_url: admin_url.to_string(),
            url,
            name,
        }
    }

    async fn destroy(self) {
        let pool = admin_pool(&self.admin_url).await;
        let _ = sqlx::query(&format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{}'",
            self.name
        ))
        .execute(&pool)
        .await;
        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {}", self.name))
            .execute(&pool)
            .await;
        pool.close().await;
    }
}

fn tip() -> i64 {
    ai_memory::storage::migrations::current_schema_version()
}

fn mk_memory(title: &str, content: &str, agent: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: TEST_NS.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["std2pg".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({ "agent_id": agent, "scope": "collective" }),
        version: 1,
        ..Memory::default()
    }
}

fn policy_with_screen(mode: SecretScreenMode, allow_ahead: Option<String>) -> Arc<EffectivePolicy> {
    let mut pairs: Vec<(&str, String)> = vec![(ENV_SECRET_SCREEN_MODE, mode.as_str().to_string())];
    if let Some(ahead) = allow_ahead {
        pairs.push((ENV_ALLOW_SCHEMA_AHEAD, ahead));
    }
    let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let env = EnvSnapshot::from_pairs(refs);
    EffectivePolicy::resolve(&AppConfig::default(), &env).expect("resolve policy")
}

#[test]
fn std2_p1_1_pg_schema_observed_is_ahead_latching_monotonic() {
    let _key_dir = key_dir_sandbox::pin();
    let Some(admin_url) = require_postgres_url() else {
        return;
    };
    let p_no_hatch = policy_with_screen(SecretScreenMode::Off, None);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    with_effective_policy(p_no_hatch, || {
        rt.block_on(async move {
            let scratch = ScratchDb::create(&admin_url, "latch").await;
            let store = PostgresStore::connect(&scratch.url).await.expect("connect");
            let ctx = CallerContext::for_agent("ai:operator");
            store
                .store(&ctx, &mk_memory("before-ahead", "ok", "ai:operator"))
                .await
                .expect("initial write succeeds");

            // Move cluster schema ahead to tip + 1
            let ahead = i32::try_from(tip() + 1).expect("i32");
            let pool = admin_pool(&scratch.url).await;
            sqlx::query("INSERT INTO schema_version (version) VALUES ($1)")
                .bind(ahead)
                .execute(&pool)
                .await
                .expect("insert ahead");

            tokio::time::sleep(Duration::from_millis(
                RECORD_STOP_REFRESH_TTL_MS + TTL_SLACK_MS,
            ))
            .await;

            let err1 = store
                .store(&ctx, &mk_memory("during-ahead", "blocked", "ai:operator"))
                .await
                .expect_err("must refuse once ahead");
            assert!(
                matches!(err1, StoreError::SchemaAheadOfBinary { .. }),
                "expected SchemaAheadOfBinary, got {err1:?}"
            );

            // Now remove the ahead row so MAX(version) regresses to tip!
            sqlx::query("DELETE FROM schema_version WHERE version = $1")
                .bind(ahead)
                .execute(&pool)
                .await
                .expect("delete ahead row");
            pool.close().await;

            tokio::time::sleep(Duration::from_millis(
                RECORD_STOP_REFRESH_TTL_MS + TTL_SLACK_MS,
            ))
            .await;

            // MUST STILL REFUSE: schema_observed is ahead-latching monotonic!
            let err2 = store
                .store(
                    &ctx,
                    &mk_memory("after-regress", "still blocked", "ai:operator"),
                )
                .await;
            drop(store);
            scratch.destroy().await;

            let err2 = err2.expect_err("ahead-latched pool MUST NOT regress after stamp rollback");
            assert!(
                matches!(err2, StoreError::SchemaAheadOfBinary { .. }),
                "expected latched SchemaAheadOfBinary, got {err2:?}"
            );
        });
    });
}

#[test]
fn std2_p1_1_pg_migrate_locked_refuses_poisoned_schema_version() {
    let _key_dir = key_dir_sandbox::pin();
    let Some(admin_url) = require_postgres_url() else {
        return;
    };
    let poisoned = ai_memory::storage::migrations::MAX_SCHEMA_VERSION + 7;
    let p_poison_hatch = policy_with_screen(SecretScreenMode::Off, Some(poisoned.to_string()));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    with_effective_policy(p_poison_hatch, || {
        rt.block_on(async move {
            let scratch = ScratchDb::create(&admin_url, "migpoison").await;
            let store = PostgresStore::connect(&scratch.url)
                .await
                .expect("initial connect");

            // Drop CHECK constraint if present and inject poisoned version
            let pool = admin_pool(&scratch.url).await;
            let _ = sqlx::query(
                "ALTER TABLE schema_version DROP CONSTRAINT IF EXISTS schema_version_bounded",
            )
            .execute(&pool)
            .await;
            sqlx::query("INSERT INTO schema_version (version) VALUES ($1)")
                .bind(i32::try_from(poisoned).expect("i32"))
                .execute(&pool)
                .await
                .expect("inject poisoned stamp");
            pool.close().await;

            // Calling connect() re-enters the full guard chain; direct
            // migrate_locked() coverage lives in ai-memory-store-postgres unit tests.
            drop(store);
            let res = PostgresStore::connect(&scratch.url).await;
            scratch.destroy().await;

            let Err(err) = res else {
                panic!("connect/migrate_locked MUST refuse poisoned schema_version");
            };
            assert!(
                matches!(err, StoreError::SchemaVersionPoisoned { .. }),
                "expected SchemaVersionPoisoned from migrate_locked, got {err:?}"
            );
        });
    });
}

#[test]
fn std2_p1_4_pg_consolidate_find_paths_and_kg_timeline_enforce_lifecycle_visibility() {
    let _key_dir = key_dir_sandbox::pin();
    let Some(admin_url) = require_postgres_url() else {
        return;
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt")
        .block_on(async move {
            let scratch = ScratchDb::create(&admin_url, "vis").await;
            let store = PostgresStore::connect(&scratch.url).await.expect("connect");
            let ctx = CallerContext::for_agent("ai:alice");

            let m_a = mk_memory("pg-node-a", "a body", "ai:alice");
            let m_b = mk_memory("pg-node-b", "b body", "ai:alice");
            let m_c = mk_memory("pg-node-c", "c body", "ai:alice");
            let m_open = mk_memory("pg-node-open", "open body", "ai:alice");

            let id_a = store.store(&ctx, &m_a).await.expect("store a");
            let id_b = store.store(&ctx, &m_b).await.expect("store b");
            let id_c = store.store(&ctx, &m_c).await.expect("store c");
            let id_open = store.store(&ctx, &m_open).await.expect("store open");

            // Link A -> B -> C and A -> open via SAL `link()` so edges project
            // into BOTH relational `memory_links` AND Apache AGE `memory_graph`.
            let now_rfc = chrono::Utc::now().to_rfc3339();
            for (s, t) in [(&id_a, &id_b), (&id_b, &id_c), (&id_a, &id_open)] {
                let link = MemoryLink {
                    source_id: s.clone(),
                    target_id: t.clone(),
                    relation: MemoryLinkRelation::RelatedTo,
                    created_at: now_rfc.clone(),
                    valid_from: Some(now_rfc.clone()),
                    valid_until: None,
                    observed_by: Some("ai:alice".to_string()),
                    signature: None,
                    attest_level: None,
                    source_cid: None,
                    target_cid: None,
                };
                store.link(&ctx, &link).await.expect("store.link");
            }
            let pool = admin_pool(&scratch.url).await;
            // Quarantine B
            sqlx::query("UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = $1")
                .bind(&id_b)
                .execute(&pool)
                .await
                .expect("quarantine b");

            // 1. PG consolidate MUST refuse quarantined source
            let cons_res = store
                .consolidate(
                    &ctx,
                    &[id_a.clone(), id_b.clone()],
                    "merged-quarantined",
                    "merged summary",
                    TEST_NS,
                    &Tier::Long,
                    "consolidation",
                    "ai:alice",
                )
                .await;

            // 2. PG find_paths MUST NOT traverse quarantined node B
            let paths =
                MemoryStoreCognition::find_paths(&store, &ctx, &id_a, &id_c, Some(4), Some(10))
                    .await
                    .expect("find_paths");

            // 3. PG kg_timeline_cte MUST exclude quarantined target B
            let tl_cte = store
                .kg_timeline_cte(&id_a, None, None, None)
                .await
                .expect("kg_timeline_cte");

            // 4. PG kg_timeline (AGE or CTE) MUST exclude quarantined target B
            let tl = store
                .kg_timeline(&id_a, None, None, None)
                .await
                .expect("kg_timeline");

            pool.close().await;
            drop(store);
            scratch.destroy().await;

            let cons_err = cons_res.expect_err("PG consolidate MUST refuse quarantined source row");
            assert!(
                matches!(cons_err, StoreError::InvalidTransition { .. }),
                "expected InvalidTransition, got {cons_err:?}"
            );
            assert!(
                paths.is_empty(),
                "PG find_paths must hide path through quarantined node B; got {paths:?}"
            );
            let cte_ids: Vec<&str> = tl_cte.iter().map(|r| r.target_id.as_str()).collect();
            assert_eq!(
                cte_ids,
                vec![id_open.as_str()],
                "PG kg_timeline_cte must exclude quarantined target"
            );
            let tl_ids: Vec<&str> = tl.iter().map(|r| r.target_id.as_str()).collect();
            assert_eq!(
                tl_ids,
                vec![id_open.as_str()],
                "PG kg_timeline must exclude quarantined target"
            );
        });
}

#[test]
fn std2_p1_6_pg_update_consolidate_and_corroborate_screen_secrets() {
    let _key_dir = key_dir_sandbox::pin();
    let Some(admin_url) = require_postgres_url() else {
        return;
    };
    let canary = synthetic_gh_token();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");

    let scratch = rt.block_on(ScratchDb::create(&admin_url, "screen"));
    let url = scratch.url.clone();
    let store = rt.block_on(PostgresStore::connect(&url)).expect("connect");
    let ctx = CallerContext::for_agent("ai:alice");

    let id1 = rt
        .block_on(store.store(&ctx, &mk_memory("pg-s1", "clean1", "ai:alice")))
        .expect("store 1");
    let id2 = rt
        .block_on(store.store(&ctx, &mk_memory("pg-s2", "clean2", "ai:alice")))
        .expect("store 2");

    // Under Refuse mode, corroborate_memory refuses secret in evidence
    let p_refuse = policy_with_screen(SecretScreenMode::Refuse, None);
    let corrob_err = with_effective_policy(p_refuse, || {
        rt.block_on(store.corroborate_memory(
            &CallerContext::for_agent("ai:bob"),
            &CorroborateInput {
                memory_id: id1.clone(),
                writer_id: "ai:bob".to_string(),
                model_family: Some("gpt".to_string()),
                evidence: Some(format!("token={canary}")),
                source_memory_id: None,
                operator_endorsed: false,
            },
            active_corroboration_config(),
        ))
    });

    // Under Redact mode, PG update + consolidate + corroborate redact secrets!
    let p_redact = policy_with_screen(SecretScreenMode::Redact, None);
    let (got1, got_cons, ev_str) = with_effective_policy(p_redact, || {
        rt.block_on(async {
            store
                .update(
                    &ctx,
                    &id1,
                    UpdatePatch {
                        content: Some(format!("pg-upd {canary}")),
                        source_uri: Some(format!("uri:https://example.com/{canary}")),
                        ..UpdatePatch::default()
                    },
                )
                .await
                .expect("pg update in redact mode");
            let got1 = store.get(&ctx, &id1).await.expect("get 1");

            let cons_id = store
                .consolidate(
                    &ctx,
                    &[id1.clone(), id2.clone()],
                    &format!("pg-cons-title {canary}"),
                    &format!("pg-cons-body {canary}"),
                    TEST_NS,
                    &Tier::Long,
                    "consolidation",
                    "ai:alice",
                )
                .await
                .expect("pg consolidate in redact mode");
            let got_cons = store.get(&ctx, &cons_id).await.expect("get cons");

            let corrob_out = store
                .corroborate_memory(
                    &CallerContext::for_agent("ai:bob"),
                    &CorroborateInput {
                        memory_id: cons_id.clone(),
                        writer_id: "ai:bob".to_string(),
                        model_family: Some("gpt".to_string()),
                        evidence: Some(format!("pg-ev {canary}")),
                        source_memory_id: None,
                        operator_endorsed: false,
                    },
                    active_corroboration_config(),
                )
                .await
                .expect("pg corroborate in redact mode");
            let ev_str = corrob_out.record.corroborations[0]
                .evidence
                .as_deref()
                .unwrap_or("")
                .to_string();
            (got1, got_cons, ev_str)
        })
    });

    drop(store);
    rt.block_on(scratch.destroy());

    assert!(
        matches!(corrob_err, Err(CorroborationError::InvalidInput(ref msg)) if msg.contains("credential material")),
        "expected credential refusal on corroborate.evidence: {corrob_err:?}"
    );
    assert!(
        !got1.content.contains(&canary)
            && got1.content.contains(REDACTION_PLACEHOLDER)
            && !got1.source_uri.as_deref().unwrap_or("").contains(&canary),
        "PG update must redact content & source_uri: content={} source_uri={:?}",
        got1.content,
        got1.source_uri
    );
    assert!(
        !got_cons.title.contains(&canary)
            && got_cons.title.contains(REDACTION_PLACEHOLDER)
            && !got_cons.content.contains(&canary)
            && got_cons.content.contains(REDACTION_PLACEHOLDER),
        "PG consolidate must redact title & content: title={} content={}",
        got_cons.title,
        got_cons.content
    );
    assert!(
        !ev_str.contains(&canary) && ev_str.contains(REDACTION_PLACEHOLDER),
        "PG corroborate must redact evidence: {ev_str}"
    );
}

#[test]
fn std2_p1_6_r2_pg_both_update_paths_reconcile_attestation_and_corroboration_on_redaction() {
    let _key_dir = key_dir_sandbox::pin();
    let Some(admin_url) = require_postgres_url() else {
        return;
    };
    let canary = synthetic_gh_token();
    let kp = ai_memory::identity::keypair::generate("ai:alice").expect("generate keypair");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");

    let scratch = rt.block_on(ScratchDb::create(&admin_url, "r2upd"));
    let url = scratch.url.clone();
    let store = rt.block_on(PostgresStore::connect(&url)).expect("connect");
    let ctx = CallerContext::for_agent("ai:alice");

    // Seed 3 signed + corroborated rows under Off mode:
    //  1) row_trait: updated with secret content via `store.update` (update_ops.rs)
    //  2) row_ver:   updated with secret content via `update_with_expected_version` (update.rs)
    //  3) row_legacy: legacy secret content; metadata-only update via `update_with_expected_version`
    let make_signed_row = |title: &str, content: &str| {
        let now = ai_memory::identity::attest::now_attestable_rfc3339();
        let mut m = mk_memory(title, content, "ai:alice");
        m.created_at = now.clone();
        m.updated_at = now;
        let sig = ai_memory::identity::attest::sign_memory_write(&kp, &m, "ai:alice")
            .expect("sign memory");
        m.metadata["attest_level"] = json!("agent_attested");
        m.metadata["write_signature"] = json!(sig);
        m
    };

    let p_off = policy_with_screen(SecretScreenMode::Off, None);
    let (id_trait, id_ver, id_legacy, ver_ver, ver_legacy) = with_effective_policy(p_off, || {
        rt.block_on(async {
            let id_trait = store
                .store(&ctx, &make_signed_row("pg-r2-trait", "clean-trait"))
                .await
                .expect("store trait");
            let id_ver = store
                .store(&ctx, &make_signed_row("pg-r2-ver", "clean-ver"))
                .await
                .expect("store ver");
            let id_legacy = store
                .store(
                    &ctx,
                    &make_signed_row("pg-r2-legacy", &format!("legacy raw {canary}")),
                )
                .await
                .expect("store legacy");
            for mid in [&id_trait, &id_ver, &id_legacy] {
                store
                    .corroborate_memory(
                        &CallerContext::for_agent("ai:bob"),
                        &CorroborateInput {
                            memory_id: mid.clone(),
                            writer_id: "ai:bob".to_string(),
                            model_family: Some("gpt".to_string()),
                            evidence: Some("confirmed".to_string()),
                            source_memory_id: None,
                            operator_endorsed: false,
                        },
                        active_corroboration_config(),
                    )
                    .await
                    .expect("corroborate seeded row");
            }
            let ver_ver = store.get(&ctx, &id_ver).await.expect("get ver").version;
            let ver_legacy = store
                .get(&ctx, &id_legacy)
                .await
                .expect("get legacy")
                .version;
            (id_trait, id_ver, id_legacy, ver_ver, ver_legacy)
        })
    });

    let p_redact = policy_with_screen(SecretScreenMode::Redact, None);
    let (got_trait, got_ver, got_legacy) = with_effective_policy(p_redact, || {
        rt.block_on(async {
            // Path 1: MemoryStoreCore::update (update_ops.rs)
            store
                .update(
                    &ctx,
                    &id_trait,
                    UpdatePatch {
                        content: Some(format!("trait-redacted {canary}")),
                        ..UpdatePatch::default()
                    },
                )
                .await
                .expect("pg trait update in Redact");

            // Path 2: update_with_expected_version (update.rs) with secret content
            store
                .update_with_expected_version(
                    &ctx,
                    &id_ver,
                    UpdatePatch {
                        content: Some(format!("ver-redacted {canary}")),
                        ..UpdatePatch::default()
                    },
                    Some(ver_ver),
                )
                .await
                .expect("pg versioned update in Redact");

            // Path 3: metadata-only update on legacy row with unredacted content
            let mut legacy_meta = store
                .get(&ctx, &id_legacy)
                .await
                .expect("get legacy")
                .metadata;
            legacy_meta["note"] = json!("benign-metadata");
            store
                .update_with_expected_version(
                    &ctx,
                    &id_legacy,
                    UpdatePatch {
                        metadata: Some(legacy_meta),
                        ..UpdatePatch::default()
                    },
                    Some(ver_legacy),
                )
                .await
                .expect("pg metadata-only update on legacy row in Redact");

            (
                store.get(&ctx, &id_trait).await.expect("get got_trait"),
                store.get(&ctx, &id_ver).await.expect("get got_ver"),
                store.get(&ctx, &id_legacy).await.expect("get got_legacy"),
            )
        })
    });

    drop(store);
    rt.block_on(scratch.destroy());

    for (label, row) in [
        ("trait_update", &got_trait),
        ("versioned_update", &got_ver),
        ("legacy_metadata_only", &got_legacy),
    ] {
        assert!(
            !row.content.contains(&canary) && row.content.contains(REDACTION_PLACEHOLDER),
            "{label}: content must be redacted: {}",
            row.content
        );
        assert_eq!(
            row.metadata
                .get("attest_level")
                .and_then(serde_json::Value::as_str),
            Some("claimed"),
            "{label}: must downgrade from agent_attested on redaction: {}",
            row.metadata
        );
        assert!(
            row.metadata.get("write_signature").is_none(),
            "{label}: must strip stale write_signature: {}",
            row.metadata
        );
        let expected_sha = ai_memory::corroboration::corroboration_content_sha256(
            &row.title,
            &row.content,
            row.valid_from.as_deref(),
            row.valid_until.as_deref(),
        );
        assert_eq!(
            row.metadata
                .pointer("/corroboration/content_sha256")
                .and_then(serde_json::Value::as_str),
            Some(expected_sha.as_str()),
            "{label}: corroboration.content_sha256 must match stored redacted content: {}",
            row.metadata
        );
        assert_eq!(
            row.metadata
                .pointer("/corroboration/corroborations")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(0),
            "{label}: corroborations must reset on content redaction: {}",
            row.metadata
        );
    }
}
