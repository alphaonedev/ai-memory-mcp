// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8758 PostgreSQL twin — autonomous consolidation passes partition by
//! `(namespace, owner, scope)` on an isolated per-run PostgreSQL database.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

//
#[allow(unused_imports)]
use crate::key_dir_sandbox;
use ai_memory::store::{MemoryStoreBatchEmbed, MemoryStoreCore};

use std::sync::Mutex;
use std::time::Duration;

use ai_memory::autonomy::AutonomyLlm;
use ai_memory::curator::compaction::ConsolidationPass;
use ai_memory::models::{Memory, MemoryKind, Tier};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, Filter};

const PRIVATE_SCOPE_8758: &str = "private";
const COLLECTIVE_SCOPE_8758: &str = "collective";
const OWNER_ALICE_8758: &str = "ai:alice-8758";
const OWNER_BOB_8758: &str = "ai:bob-8758";

#[derive(Default)]
struct RecordingLlm8758 {
    prompts: Mutex<Vec<Vec<String>>>,
}

impl RecordingLlm8758 {
    fn prompts(&self) -> Vec<Vec<String>> {
        self.prompts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl AutonomyLlm for RecordingLlm8758 {
    fn auto_tag(&self, _title: &str, _content: &str) -> anyhow::Result<Vec<String>> {
        Ok(vec!["tag".to_string()])
    }

    fn detect_contradiction(&self, a: &str, b: &str) -> anyhow::Result<bool> {
        self.prompts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(vec![a.to_string(), b.to_string()]);
        Ok(false)
    }

    fn summarize_memories(&self, memories: &[(String, String)]) -> anyhow::Result<String> {
        let mut seen = Vec::with_capacity(memories.len());
        for (title, content) in memories {
            seen.push(format!("{title} :: {content}"));
        }
        self.prompts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(seen);
        Ok("merged summary".to_string())
    }
}

fn pg_admin_and_target_urls(base_url: &str, db_name: &str) -> (String, String) {
    let (without_query, query) = match base_url.split_once('?') {
        Some((l, r)) => (l, Some(r)),
        None => (base_url, None),
    };
    let (prefix, _) = without_query
        .rsplit_once('/')
        .expect("AI_MEMORY_TEST_POSTGRES_URL must include a database path segment");
    let build = |name: &str| match query {
        Some(q) => format!("{prefix}/{name}?{q}"),
        None => format!("{prefix}/{name}"),
    };
    (build("postgres"), build(db_name))
}

fn quote_ident(ident: &str) -> String {
    assert!(
        !ident.is_empty()
            && ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "unsafe postgres identifier: {ident}"
    );
    format!("\"{ident}\"")
}

struct OwnedScratchDb {
    admin_url: String,
    db_name: String,
    dropped: bool,
}

impl OwnedScratchDb {
    async fn create(base_url: &str) -> (Self, String) {
        let sfx = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let db_name = format!("ai_memory_8758_{}_{}", std::process::id(), sfx);
        let (admin_url, db_url) = pg_admin_and_target_urls(base_url, &db_name);
        let admin_pool = sqlx::PgPool::connect(&admin_url)
            .await
            .expect("connect postgres admin database for isolated scratch DB");
        let create_sql = format!("CREATE DATABASE {}", quote_ident(&db_name));
        sqlx::query(&create_sql)
            .execute(&admin_pool)
            .await
            .expect("create isolated scratch database");
        admin_pool.close().await;

        let ext_pool = sqlx::PgPool::connect(&db_url)
            .await
            .expect("connect isolated scratch database for extensions");
        sqlx::query("CREATE EXTENSION IF NOT EXISTS age")
            .execute(&ext_pool)
            .await
            .expect("enable age extension on isolated scratch DB");
        sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
            .execute(&ext_pool)
            .await
            .expect("enable vector extension on isolated scratch DB");
        ext_pool.close().await;

        (
            Self {
                admin_url,
                db_name,
                dropped: false,
            },
            db_url,
        )
    }

    async fn drop_db(&mut self) {
        if self.dropped {
            return;
        }
        self.dropped = true;
        if let Ok(admin_pool) = sqlx::PgPool::connect(&self.admin_url).await {
            let drop_sql = format!("DROP DATABASE IF EXISTS {}", quote_ident(&self.db_name));
            for _ in 0..10 {
                if sqlx::query(&drop_sql).execute(&admin_pool).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            admin_pool.close().await;
        }
    }
}

impl Drop for OwnedScratchDb {
    fn drop(&mut self) {
        if self.dropped {
            return;
        }
        self.dropped = true;
        let admin_url = self.admin_url.clone();
        let db_name = self.db_name.clone();
        let _ = std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(async move {
                    if let Ok(admin_pool) = sqlx::PgPool::connect(&admin_url).await {
                        let drop_sql = format!("DROP DATABASE IF EXISTS {}", quote_ident(&db_name));
                        for _ in 0..10 {
                            if sqlx::query(&drop_sql).execute(&admin_pool).await.is_ok() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                        admin_pool.close().await;
                    }
                });
            }
        })
        .join();
    }
}

fn make_memory(id: &str, title: &str, owner: &str, scope: &str, namespace: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: namespace.to_string(),
        title: title.to_string(),
        content: format!("{title} shared content alpha beta gamma delta"),
        tags: vec!["shared".to_string()],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: serde_json::json!({ "agent_id": owner, "scope": scope }),
        memory_kind: MemoryKind::Observation,
        version: 1,
        ..Memory::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_8758_audit_private_and_collective_never_share_a_prompt_postgres() {
    let _sandbox = key_dir_sandbox::pin();
    let url = std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.is_empty());
    let must_not_skip = std::env::var("CI").is_ok_and(|v| !v.is_empty())
        || std::env::var("AI_MEMORY_TEST_PG_ISOLATE").is_ok_and(|v| !v.is_empty());
    assert!(
        !(url.is_none() && must_not_skip),
        "CI / AI_MEMORY_TEST_PG_ISOLATE set but AI_MEMORY_TEST_POSTGRES_URL is unset"
    );
    let Some(base_url) = url else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let (mut scratch, db_url) = OwnedScratchDb::create(&base_url).await;
    let store = PostgresStore::connect(&db_url)
        .await
        .expect("connect postgres on isolated scratch DB");

    let tag = uuid::Uuid::new_v4().simple().to_string();
    let ns = format!("audit8758/{tag}");
    let a_title = format!("alice private {tag}");
    let b_title = format!("bob collective {tag}");
    let rows = [
        make_memory(
            &uuid::Uuid::new_v4().to_string(),
            &a_title,
            OWNER_ALICE_8758,
            PRIVATE_SCOPE_8758,
            &ns,
        ),
        make_memory(
            &uuid::Uuid::new_v4().to_string(),
            &b_title,
            OWNER_BOB_8758,
            COLLECTIVE_SCOPE_8758,
            &ns,
        ),
    ];
    let admin = CallerContext::for_admin(ai_memory::identity::sentinels::AI_CURATOR);
    let space = ai_memory::embeddings::embedding_space_fingerprint("space-8758");
    let emb = vec![1.0_f32; 384];
    for m in &rows {
        store.store(&admin, m).await.expect("seed row");
        store
            .update_embedding(&admin, &m.id, Some(&emb), &space)
            .await
            .expect("seed embedding");
    }

    let llm = RecordingLlm8758::default();
    let report = ConsolidationPass::new(&store, &llm, false)
        .with_pre_compaction_gate(std::sync::Arc::new(
            |_: &[String], _: &serde_json::Value| Ok(()),
        ))
        .run(&rows)
        .await
        .expect("run cross-partition");
    for prompt in llm.prompts() {
        let joined = prompt.join("\n");
        assert!(
            !(joined.contains(&a_title) && joined.contains(&b_title)),
            "#8758: private and collective rows of two owners shared one prompt: {joined}"
        );
    }
    assert_eq!(
        report.memories_consolidated, 0,
        "#8758: rows of two owners and scopes must never be merged"
    );
    assert_eq!(report.rollback_entries_written, 0, "#8758: no rollback row");

    let second_alice_title = format!("alice private second {tag}");
    let a2 = make_memory(
        &uuid::Uuid::new_v4().to_string(),
        &second_alice_title,
        OWNER_ALICE_8758,
        PRIVATE_SCOPE_8758,
        &ns,
    );
    store.store(&admin, &a2).await.expect("seed second alice");
    store
        .update_embedding(&admin, &a2.id, Some(&emb), &space)
        .await
        .expect("seed second embedding");
    let same = vec![rows[0].clone(), a2];
    let report = ConsolidationPass::new(&store, &llm, false)
        .with_pre_compaction_gate(std::sync::Arc::new(
            |_: &[String], _: &serde_json::Value| Ok(()),
        ))
        .run(&same)
        .await
        .expect("run same-partition");
    assert_eq!(report.memories_consolidated, 2, "same partition merges");
    let mut filter = Filter::default();
    filter.namespace = Some("_curator/rollback".to_string());
    filter.limit = 1000;
    let rollback: Vec<Memory> = store
        .list(&admin, &filter)
        .await
        .expect("list rollback")
        .into_iter()
        .filter(|m| m.content.contains(&tag))
        .collect();
    assert!(!rollback.is_empty(), "the merge wrote its rollback row");
    for row in &rollback {
        assert!(
            !row.content.contains(&b_title),
            "#8758: a rollback row carries another owner's row"
        );
        assert_eq!(
            row.metadata
                .get("scope")
                .and_then(serde_json::Value::as_str),
            Some(PRIVATE_SCOPE_8758),
            "#8758: rollback scope"
        );
    }

    drop(store);
    scratch.drop_db().await;
}
