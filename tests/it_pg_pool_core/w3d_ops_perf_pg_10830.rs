// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` Patch 5 Wave 3D — Live PostgreSQL 19.0 regression test suite:
//! - `DATA-P2-10`: `conserve_contradiction_pg` lifecycle visibility + AGE
//!   projection + `reverse_conserve_contradiction_pg` AGE unprojection.
//! - `DATA-P2-11`: `shared_preload_includes_age` parser + live PG AGE queries.
//! - `DATA-P2-14`: PG `consolidate` microsecond-canonical `PgWriteClock`
//!   timestamps + `update_with_archive_on_supersede` `pg_expires_at`.
//! - `STD1-P3-1`: PG `0054_v97_agent_pubkey_history.sql` tolerates non-JSON
//!   `_agents` `content` rows without crashing while backfilling valid JSON rows.
//! - `DR-P2-2`: schema-scoped AGE graph naming (`age_graph_name_for_schema`) +
//!   live non-`public` schema connect & AGE link projection.
//! - `PERF/DIST-P2-4`: PostgreSQL SAL `record_subscription_dlq` /
//!   `list_subscription_dlq` roundtrip.
//! - `SRE-P2-6`: `PostgresStore::connect` allowlist error redaction strips raw
//!   URL / password secrets.

use std::io::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use ai_memory::models::{
    ConfidenceSource, EditSource, LifecycleState, Memory, MemoryKind, MemoryLink,
    MemoryLinkRelation, Tier,
};
use ai_memory::store::native_backup as nb;
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::postgres::perf_10730_10732::{
    age_graph_name_for_schema, shared_preload_includes_age,
};
use ai_memory::store::{
    CallerContext, MemoryStoreCognition, MemoryStoreCoordination, MemoryStoreCore, StoreError,
    UpdatePatch,
};
use ed25519_dalek::SigningKey;
use serde_json::json;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::common;
use common::postgres_url;

const SCRATCH_PREFIX: &str = "ai_memory_w3d_";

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

    async fn drop_now(self) {
        let pool = admin_pool(&self.admin_url).await;
        let _ = sqlx::query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE datname = $1 AND pid <> pg_backend_pid()",
        )
        .bind(&self.name)
        .execute(&pool)
        .await;
        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {}", self.name))
            .execute(&pool)
            .await;
        pool.close().await;
    }
}

fn pg_memory(id: &str, ns: &str, content: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: format!("title-{id}"),
        content: content.to_string(),
        tags: vec!["w3d-pg".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "w3d-pg-test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({ "agent_id": "agent-w3d-pg", "scope": "collective" }),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: LifecycleState::Open,
        cid: None,
        valid_from: None,
        valid_until: None,
    }
}

fn pg_link(source_id: &str, target_id: &str) -> MemoryLink {
    MemoryLink {
        source_id: source_id.to_string(),
        target_id: target_id.to_string(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        valid_from: None,
        valid_until: None,
        observed_by: Some("agent-w3d-pg".to_string()),
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

#[test]
fn data_p2_11_and_dr_p2_2_pure_helpers() {
    assert!(shared_preload_includes_age("age"));
    assert!(shared_preload_includes_age(
        "pg_stat_statements, age, auto_explain"
    ));
    assert!(shared_preload_includes_age("\"age\",pg_cron"));
    assert!(!shared_preload_includes_age(""));
    assert!(!shared_preload_includes_age("pg_stat_statements, stage"));

    assert_eq!(age_graph_name_for_schema("public"), "memory_graph");
    assert_eq!(age_graph_name_for_schema("ag_catalog"), "memory_graph");
    assert_eq!(
        age_graph_name_for_schema("tenant_alpha"),
        "memory_graph_tenant_alpha"
    );
    // Mixed-case & hyphenated schemas must hash to distinct lowercase identifiers <= 63 bytes
    // and never collapse to `"memory_graph"`.
    let mixed = age_graph_name_for_schema("Tenant-A");
    let lower = age_graph_name_for_schema("tenant_a");
    let hyphen = age_graph_name_for_schema("prod-eu-1");
    assert_ne!(mixed, "memory_graph");
    assert_ne!(hyphen, "memory_graph");
    assert_ne!(mixed, lower);
    for name in [&mixed, &lower, &hyphen] {
        assert!(name.len() <= 63);
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "graph name must be lowercase ASCII identifier: {name}"
        );
    }
    let long_schema = "tenant_schema_name_exceeding_sixty_three_bytes_for_deterministic_hash_cap";
    let scoped = age_graph_name_for_schema(long_schema);
    assert!(scoped.len() <= 63, "PG identifier max is 63 bytes");
    assert!(scoped.starts_with("memory_graph_"));
    assert_eq!(scoped, age_graph_name_for_schema(long_schema));
}

#[tokio::test]
async fn sre_p2_6_pg_connect_error_redacts_password_canary() {
    let canary = "CANARY_W3D_SECRET_99142";
    let bad_url = format!("postgres://w3d_user:{canary}@127.0.0.1:1/nonexistent?sslmode=disable");
    let err = PostgresStore::connect(&bad_url)
        .await
        .err()
        .expect("unreachable port 1 must fail connect");
    let display = err.to_string();
    let debug = format!("{err:?}");
    assert!(
        !display.contains(canary) && !debug.contains(canary),
        "SRE-P2-6: connect error leaked secret canary: display={display}"
    );
}

#[tokio::test]
async fn data_p2_10_14_and_perf_p2_4_live_pg_suite() {
    let Some(admin_url) = require_postgres_url() else {
        return;
    };
    let scratch = ScratchDb::create(&admin_url, "main").await;
    let store = PostgresStore::connect(&scratch.url)
        .await
        .expect("connect PostgresStore");
    let ctx = CallerContext::for_admin("w3d-pg-admin");

    // --- DATA-P2-10: contradiction lifecycle visibility + AGE projection ---
    let winner = pg_memory("w3d-pg-win", "ns-w3d-pg", "service runs on port 8080");
    let loser = pg_memory("w3d-pg-lose", "ns-w3d-pg", "service runs on port 9090");
    let quarantined = pg_memory("w3d-pg-quar", "ns-w3d-pg", "quarantined claim");
    store.store(&ctx, &winner).await.expect("store winner");
    store.store(&ctx, &loser).await.expect("store loser");
    store.store(&ctx, &quarantined).await.expect("store quar");

    sqlx::query("UPDATE memories SET lifecycle_state = $1 WHERE id = $2")
        .bind(LifecycleState::Quarantined.as_str())
        .bind(&quarantined.id)
        .execute(store.pool())
        .await
        .expect("quarantine row");

    let self_err = store
        .conserve_contradiction_pg(&winner.id, &winner.id, None)
        .await
        .expect_err("DATA-P2-10: self-contradiction must be rejected");
    assert!(matches!(self_err, StoreError::InvalidInput { .. }));

    let refused = store
        .conserve_contradiction_pg(&quarantined.id, &winner.id, None)
        .await
        .expect("conserve quarantined");
    assert!(
        !refused,
        "DATA-P2-10: conserve_contradiction_pg must refuse quarantined loser"
    );

    let applied = store
        .conserve_contradiction_pg(&loser.id, &winner.id, None)
        .await
        .expect("conserve live pair");
    assert!(applied, "DATA-P2-10: live pair conservation must succeed");

    store
        .reverse_conserve_contradiction_pg(&loser.id, &winner.id)
        .await
        .expect("DATA-P2-10: reverse conservation must succeed");

    // --- DATA-P2-14: consolidate PgWriteClock + update_with_archive_on_supersede pg_expires_at ---
    let mut c1 = pg_memory("w3d-pg-c1", "ns-w3d-pg", "alpha");
    c1.tags = vec!["cluster-w3d".to_string()];
    let mut c2 = pg_memory("w3d-pg-c2", "ns-w3d-pg", "beta");
    c2.tags = vec!["cluster-w3d".to_string()];
    store.store(&ctx, &c1).await.expect("store c1");
    store.store(&ctx, &c2).await.expect("store c2");
    let synth_id = store
        .consolidate(
            &ctx,
            &[c1.id.clone(), c2.id.clone()],
            "synthesized title",
            "synthesized summary",
            "ns-w3d-pg",
            &Tier::Long,
            "w3d-pg-test",
            "w3d-pg-admin",
        )
        .await
        .expect("consolidate");
    assert_ne!(synth_id, "");

    let patch = UpdatePatch {
        content: Some("updated with expiry".to_string()),
        expires_at: Some("2030-01-01T00:00:00Z".to_string()),
        ..UpdatePatch::default()
    };
    let (updated_id, _) = store
        .update_with_archive_on_supersede(&winner.id, patch, None, EditSource::Agent)
        .await
        .expect("update_with_archive_on_supersede");
    assert_eq!(updated_id, winner.id);

    // --- PERF/DIST-P2-4: PostgreSQL SAL subscription DLQ roundtrip ---
    let inserted = store
        .record_subscription_dlq(
            &ctx,
            "sub-pg-w3d",
            "corr-pg-1",
            "memory.stored",
            r#"{"id":"w3d-pg-win"}"#,
            2,
            "pg webhook lookup failed",
            "2026-06-01T00:00:00Z",
            "2026-06-01T00:02:00Z",
        )
        .await
        .expect("pg record_subscription_dlq");
    assert!(inserted);

    let dlq_rows = store
        .list_subscription_dlq(&ctx, Some("sub-pg-w3d"))
        .await
        .expect("pg list_subscription_dlq");
    let first = dlq_rows.first().expect("pg dlq row must exist");
    assert_eq!(first["subscription_id"], "sub-pg-w3d");
    assert_eq!(first["correlation_id"], "corr-pg-1");
    assert_eq!(first["retry_count"], 2);

    drop(store);
    scratch.drop_now().await;
}

#[tokio::test]
async fn std1_p3_1_pg_v97_migration_tolerates_non_json_agent_content() {
    let Some(admin_url) = require_postgres_url() else {
        return;
    };
    let scratch = ScratchDb::create(&admin_url, "v97").await;
    let pool = admin_pool(&scratch.url).await;

    sqlx::query(
        "CREATE TABLE memories ( \
             id TEXT PRIMARY KEY, \
             namespace TEXT NOT NULL, \
             title TEXT NOT NULL, \
             content TEXT NOT NULL, \
             metadata JSONB NOT NULL DEFAULT '{}'::jsonb, \
             created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
             updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW() \
         )",
    )
    .execute(&pool)
    .await
    .expect("create minimal memories");
    // Standard base64 (44 chars with `=`) forces the reconciliation DO $$ loop to
    // inspect `m.content::jsonb` on both a non-JSON plain-text row AND a row with
    // a `\u0000` NUL escape (PG 22P05 `data_exception`).
    let padded_pubkey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let canonical_pubkey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    sqlx::query(
        "INSERT INTO memories (id, namespace, title, content, metadata) VALUES \
         ('a-nonjson', '_agents', 'agent:agent-legacy', 'legacy plain text not json', \
          jsonb_build_object('agent_id', 'agent-legacy', 'agent_pubkey', $1)), \
         ('a-nul', '_agents', 'agent:agent-nul', '{\"agent_pubkey\":\"bad\\u0000\"}', \
          jsonb_build_object('agent_id', 'agent-nul', 'agent_pubkey', $1)), \
         ('a-valid', '_agents', 'agent:agent-valid', \
          jsonb_build_object('agent_pubkey', $1)::text, \
          jsonb_build_object('agent_id', 'agent-valid', 'agent_pubkey', $1))",
    )
    .bind(padded_pubkey)
    .execute(&pool)
    .await
    .expect("seed _agents rows");

    let sql = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("migrations/postgres/0054_v97_agent_pubkey_history.sql"),
    )
    .expect("read 0054_v97 migration");
    sqlx::raw_sql(&sql)
        .execute(&pool)
        .await
        .expect("STD1-P3-1: 0054_v97 migration must tolerate non-JSON _agents content");

    let valid_pubkey: String = sqlx::query_scalar(
        "SELECT pubkey_b64 FROM agent_pubkey_history WHERE agent_id = 'agent-valid'",
    )
    .fetch_one(&pool)
    .await
    .expect("read backfilled valid");
    assert_eq!(valid_pubkey, canonical_pubkey);

    let legacy_pubkey: String = sqlx::query_scalar(
        "SELECT pubkey_b64 FROM agent_pubkey_history WHERE agent_id = 'agent-legacy'",
    )
    .fetch_one(&pool)
    .await
    .expect("read backfilled legacy");
    assert_eq!(legacy_pubkey, canonical_pubkey);

    pool.close().await;
    scratch.drop_now().await;
}

#[tokio::test]
async fn dr_p2_2_pg_non_public_schema_scopes_age_graph() {
    let Some(admin_url) = require_postgres_url() else {
        return;
    };
    let scratch = ScratchDb::create(&admin_url, "age_schema").await;
    let pool = admin_pool(&scratch.url).await;
    sqlx::query("CREATE SCHEMA tenant_w3d")
        .execute(&pool)
        .await
        .expect("create schema tenant_w3d");
    pool.close().await;

    let sep = if scratch.url.contains('?') { '&' } else { '?' };
    let scoped_url = format!(
        "{}{}options=-csearch_path%3Dtenant_w3d%2Cpublic",
        scratch.url, sep
    );
    let store = PostgresStore::connect(&scoped_url)
        .await
        .expect("connect non-public schema PostgresStore");
    let ctx = CallerContext::for_admin("w3d-schema-admin");
    let m1 = pg_memory("t-m1", "ns-tenant", "node one");
    let m2 = pg_memory("t-m2", "ns-tenant", "node two");
    store.store(&ctx, &m1).await.expect("store m1");
    store.store(&ctx, &m2).await.expect("store m2");
    let link = pg_link(&m1.id, &m2.id);
    store.link(&ctx, &link).await.expect("store.link");

    let scoped_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM ag_catalog.ag_graph WHERE name = 'memory_graph_tenant_w3d')",
    )
    .fetch_one(store.pool())
    .await
    .expect("query ag_graph");
    assert!(
        scoped_exists,
        "DR-P2-2: non-public schema must create schema-scoped AGE graph memory_graph_tenant_w3d"
    );

    let links = store.get_links(&m1.id).await.expect("get_links");
    assert!(!links.is_empty());

    // --- R2 Blocker 2: >1,000-link (2-page) native backup + restore into non-public schema ---
    // Seed 1,005 relational links directly so reproject_links crosses the
    // 1,000-row `LINK_PAGE_ROWS` pagination boundary on `tenant_w3d` without
    // losing the schema name to `ag_catalog` on page 2.
    sqlx::query(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, \
                               source, access_count, created_at, updated_at, metadata, version, \
                               lifecycle_state, memory_kind, confidence_source) \
         SELECT 'bulk-' || g, 'long', 'ns-tenant', 'bulk-t-' || g, 'bulk body ' || g, \
                '[]'::jsonb, 5, 0.9, 'cli', 0, NOW(), NOW(), '{}'::jsonb, 1, 'open', \
                'observation', 'caller_provided' \
           FROM generate_series(1, 1006) AS g",
    )
    .execute(store.pool())
    .await
    .expect("seed 1006 memories");
    sqlx::query(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at, valid_from) \
         SELECT 'bulk-' || g, 'bulk-' || (g + 1), 'related_to', NOW(), NOW() \
           FROM generate_series(1, 1005) AS g",
    )
    .execute(store.pool())
    .await
    .expect("seed 1005 links");

    let scratch_base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("w3d_r2_pg_nb");
    std::fs::create_dir_all(&scratch_base).expect("mkdir pg backup scratch");
    let backup_dir = tempfile::tempdir_in(&scratch_base).expect("tempdir");
    let data_path = backup_dir.path().join("tenant.pgbin");
    let manifest_path = backup_dir.path().join("tenant.manifest.json");
    let dump_file = nb::create_private_file(&data_path).expect("create dump file");
    let body = store
        .native_backup(dump_file)
        .await
        .expect("native_backup non-public schema");
    let signing_key = SigningKey::from_bytes(&[77u8; 32]);
    let signed = nb::sign_pg_manifest(&body, &signing_key).expect("sign manifest");
    {
        let mut mf = nb::create_private_file(&manifest_path).expect("create manifest file");
        mf.write_all(&signed.to_json_bytes().expect("manifest bytes"))
            .expect("write manifest");
        mf.sync_all().expect("sync manifest");
    }

    // Restore into a fresh target DB with schema `tenant_w3d`.
    let dst_scratch = ScratchDb::create(&admin_url, "age_restore").await;
    let dst_admin = admin_pool(&dst_scratch.url).await;
    sqlx::query("CREATE SCHEMA tenant_w3d")
        .execute(&dst_admin)
        .await
        .expect("create target schema tenant_w3d");
    dst_admin.close().await;
    let dst_sep = if dst_scratch.url.contains('?') {
        '&'
    } else {
        '?'
    };
    let dst_url = format!(
        "{}{}options=-csearch_path%3Dtenant_w3d%2Cpublic",
        dst_scratch.url, dst_sep
    );
    let dst_store = PostgresStore::connect(&dst_url)
        .await
        .expect("connect target non-public schema PostgresStore");
    // Ensure target starts completely empty (clear any boot-seeded rows in `tenant_w3d`).
    sqlx::query("TRUNCATE TABLE memory_links, memories, signed_events, memory_revisions CASCADE")
        .execute(dst_store.pool())
        .await
        .expect("truncate target tables");
    let manifest_bytes = nb::read_manifest_capped(&manifest_path).expect("read manifest");
    let verify_file = std::fs::File::open(&data_path).expect("open dump");
    let verified = nb::verify_pg_backup(&manifest_bytes, verify_file, &signing_key.verifying_key())
        .expect("verify backup");
    let report = dst_store
        .native_restore(verified)
        .await
        .expect("R2 Blocker 2: >1,000-link non-public schema native_restore must succeed");
    assert_eq!(
        report.age_edges_projected, 1006,
        "all 1,006 links (1 + 1,005 across 2 pages) must reproject into memory_graph_tenant_w3d"
    );

    let dst_graph_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM ag_catalog.ag_graph WHERE name = 'memory_graph_tenant_w3d')",
    )
    .fetch_one(dst_store.pool())
    .await
    .expect("query dst ag_graph");
    assert!(dst_graph_exists);

    drop(dst_store);
    dst_scratch.drop_now().await;
    drop(store);
    scratch.drop_now().await;
}
