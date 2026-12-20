// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Boids Epic Wave 1D (`G-09b`, #10646):
//! 1. `kg_invalidate --cascade` (`cascade: true`) propagates `Contaminated`
//!    lifecycle taint to dependent memories across MCP, CLI, HTTP, SQLite,
//!    and PostgreSQL while keeping `cascade: false` exact-triple-only.
//! 2. Configurable `#3324` auto-contamination policy
//!    (`AI_MEMORY_AUTO_CONTAMINATE_LINKS` = `reflections` | `supersedes` |
//!    `all` | `off`) on both SQLite and PostgreSQL.

// consolidated: promoted inner attribute to parent module

use ai_memory::cli::CliOutput;
use ai_memory::cli::commands::kg_invalidate::{KgInvalidateArgs, cmd_kg_invalidate};
use ai_memory::db;
use ai_memory::mcp::{dispatch_handle_link_for_test, handle_kg_invalidate};
use ai_memory::models::{LifecycleState, Memory, MemoryKind, MemoryLinkRelation, Tier};
use serde_json::{Value, json};
use std::path::Path;

#[allow(unused_imports)]
use crate::common;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

const ENV_AUTO_CONTAMINATE_LINKS: &str = "AI_MEMORY_AUTO_CONTAMINATE_LINKS";

const FIXTURE_ROOT: &str = ".local-runs/boid-w1d-10646";
const TEST_NAMESPACE: &str = "boid-w1d";
const AGENT_A: &str = "ai:alice-w1d";
const AGENT_B: &str = "ai:bob-w1d";

fn scratch_dir(tag: &str) -> tempfile::TempDir {
    let root = std::env::current_dir().expect("cwd").join(FIXTURE_ROOT);
    std::fs::create_dir_all(&root).expect("create fixture root");
    tempfile::Builder::new()
        .prefix(&format!("{tag}-"))
        .tempdir_in(&root)
        .expect("tempdir under .local-runs")
}

fn seed_mem(conn: &rusqlite::Connection, title: &str, kind: MemoryKind, owner: &str) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        id: id.clone(),
        tier: Tier::Mid,
        namespace: TEST_NAMESPACE.to_string(),
        title: title.to_string(),
        content: format!("content for {title}"),
        created_at: now.clone(),
        updated_at: now,
        memory_kind: kind,
        metadata: json!({ "agent_id": owner }),
        ..Memory::default()
    };
    db::insert(conn, &mem).expect("insert memory");
    id
}

fn seed_link(
    conn: &rusqlite::Connection,
    source_id: &str,
    target_id: &str,
    relation: MemoryLinkRelation,
) {
    db::create_link(conn, source_id, target_id, relation.as_str()).expect("create link");
}

fn lifecycle_of(conn: &rusqlite::Connection, id: &str) -> LifecycleState {
    db::get_any(conn, id)
        .expect("get_any memory")
        .expect("memory exists")
        .lifecycle_state
}

#[test]
fn mcp_kg_invalidate_cascade_false_preserves_open_and_true_contaminates_dependents() {
    let _env_guard = common::MultiEnvVarGuard::apply(&[("AI_MEMORY_AGENT_ID", None)]);
    let _ = key_dir_sandbox::pin();
    let dir = scratch_dir("mcp-cascade");
    let db_path = dir.path().join("mem.db");
    let conn = db::open(&db_path).expect("open db");

    // Fact edge: claim_a --related_to--> target_b
    // Derived: child_of_a --derived_from--> claim_a; child_of_b --derived_from--> target_b
    let claim_a = seed_mem(&conn, "claim-a", MemoryKind::Observation, AGENT_A);
    let target_b = seed_mem(&conn, "target-b", MemoryKind::Observation, AGENT_A);
    let child_a = seed_mem(&conn, "child-a", MemoryKind::Observation, AGENT_A);
    let child_b = seed_mem(&conn, "child-b", MemoryKind::Observation, AGENT_A);
    seed_link(&conn, &claim_a, &target_b, MemoryLinkRelation::RelatedTo);
    seed_link(&conn, &child_a, &claim_a, MemoryLinkRelation::DerivedFrom);
    seed_link(&conn, &child_b, &target_b, MemoryLinkRelation::DerivedFrom);

    // 1. Default (cascade omitted / false): exact-triple only, dependents remain Open.
    let res_no_cascade = handle_kg_invalidate(
        &conn,
        &db_path,
        &json!({
            "source_id": claim_a,
            "target_id": target_b,
            "relation": "related_to",
        }),
    )
    .expect("kg_invalidate default");
    assert_eq!(res_no_cascade["found"], json!(true));
    assert!(res_no_cascade.get("cascade").is_none());
    assert_eq!(lifecycle_of(&conn, &child_a), LifecycleState::Open);
    assert_eq!(lifecycle_of(&conn, &child_b), LifecycleState::Open);

    // 2. cascade: true stamps descendants of both source and target as Contaminated.
    let res_cascade = handle_kg_invalidate(
        &conn,
        &db_path,
        &json!({
            "source_id": claim_a,
            "target_id": target_b,
            "relation": "related_to",
            "cascade": true,
        }),
    )
    .expect("kg_invalidate cascade");
    assert_eq!(res_cascade["found"], json!(true));
    assert_eq!(res_cascade["cascade"], json!(true));
    assert_eq!(res_cascade["contaminated_stamped"], json!(2));
    assert_eq!(lifecycle_of(&conn, &child_a), LifecycleState::Contaminated);
    assert_eq!(lifecycle_of(&conn, &child_b), LifecycleState::Contaminated);
}

#[test]
fn mcp_kg_invalidate_cascade_respects_caller_authority_for_foreign_descendants() {
    let _env_guard = common::MultiEnvVarGuard::apply(&[("AI_MEMORY_AGENT_ID", Some(AGENT_A))]);
    let _ = key_dir_sandbox::pin();
    let dir = scratch_dir("mcp-cascade-authz");
    let db_path = dir.path().join("mem.db");
    let conn = db::open(&db_path).expect("open db");

    let claim_a = seed_mem(&conn, "claim-a", MemoryKind::Observation, AGENT_A);
    let target_b = seed_mem(&conn, "target-b", MemoryKind::Observation, AGENT_B);
    let alice_child = seed_mem(&conn, "alice-child", MemoryKind::Observation, AGENT_A);
    let bob_child = seed_mem(&conn, "bob-child", MemoryKind::Observation, AGENT_B);
    seed_link(&conn, &claim_a, &target_b, MemoryLinkRelation::RelatedTo);
    seed_link(
        &conn,
        &alice_child,
        &claim_a,
        MemoryLinkRelation::DerivedFrom,
    );
    seed_link(&conn, &bob_child, &claim_a, MemoryLinkRelation::DerivedFrom);

    let res = handle_kg_invalidate(
        &conn,
        &db_path,
        &json!({
            "source_id": claim_a,
            "target_id": target_b,
            "relation": "related_to",
            "cascade": true,
        }),
    )
    .expect("kg_invalidate cascade under alice");
    assert_eq!(res["contaminated_stamped"], json!(1));
    assert_eq!(
        lifecycle_of(&conn, &alice_child),
        LifecycleState::Contaminated
    );
    assert_eq!(
        lifecycle_of(&conn, &bob_child),
        LifecycleState::Open,
        "non-admin caller must not contaminate another agent's owned descendant"
    );
}

#[test]
fn cli_kg_invalidate_cascade_stamps_dependents_and_prints_count() {
    let _env_guard = common::MultiEnvVarGuard::apply(&[("AI_MEMORY_AGENT_ID", None)]);
    let _ = key_dir_sandbox::pin();
    let dir = scratch_dir("cli-cascade");
    let db_path = dir.path().join("mem.db");
    let conn = db::open(&db_path).expect("open db");

    let src = seed_mem(&conn, "cli-src", MemoryKind::Observation, AGENT_A);
    let tgt = seed_mem(&conn, "cli-tgt", MemoryKind::Observation, AGENT_A);
    let dep = seed_mem(&conn, "cli-dep", MemoryKind::Observation, AGENT_A);
    seed_link(&conn, &src, &tgt, MemoryLinkRelation::RelatedTo);
    seed_link(&conn, &dep, &src, MemoryLinkRelation::DerivedFrom);
    drop(conn);

    let args = KgInvalidateArgs {
        source_id: src,
        target_id: tgt,
        relation: "related_to".into(),
        valid_until: None,
        agent_id: None,
        cascade: true,
        json: false,
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    {
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        cmd_kg_invalidate(&db_path, &args, &mut out).expect("cmd_kg_invalidate --cascade");
    }
    let text = String::from_utf8(stdout).expect("utf8");
    assert!(
        text.contains("contaminated_stamped=1"),
        "expected contaminated_stamped=1 in CLI text output, got: {text}"
    );
    let conn = db::open(&db_path).expect("reopen db");
    assert_eq!(lifecycle_of(&conn, &dep), LifecycleState::Contaminated);
}

fn link_via_mcp(
    conn: &rusqlite::Connection,
    db_path: &Path,
    source_id: &str,
    target_id: &str,
    relation: &str,
) -> Value {
    dispatch_handle_link_for_test(
        conn,
        db_path,
        &json!({
            "source_id": source_id,
            "target_id": target_id,
            "relation": relation,
        }),
        None,
    )
    .expect("handle_link")
}

#[test]
fn auto_contaminate_policy_default_reflections_does_not_stamp_non_reflection_sqlite() {
    let _env = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_AGENT_ID", None),
        (ENV_AUTO_CONTAMINATE_LINKS, None),
    ]);
    let _ = key_dir_sandbox::pin();
    let dir = scratch_dir("policy-default");
    let db_path = dir.path().join("mem.db");
    let conn = db::open(&db_path).expect("open db");
    let new_obs = seed_mem(&conn, "new-obs", MemoryKind::Observation, AGENT_A);
    let old_obs = seed_mem(&conn, "old-obs", MemoryKind::Observation, AGENT_A);
    let derived = seed_mem(&conn, "derived", MemoryKind::Observation, AGENT_A);
    seed_link(&conn, &derived, &old_obs, MemoryLinkRelation::DerivedFrom);

    let resp = link_via_mcp(&conn, &db_path, &new_obs, &old_obs, "supersedes");
    assert_eq!(resp["contaminated_stamped"], json!(0));
    assert_eq!(lifecycle_of(&conn, &derived), LifecycleState::Open);
}

#[test]
fn auto_contaminate_policy_supersedes_stamps_non_reflection_not_contradicts_sqlite() {
    let _env = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_AGENT_ID", None),
        (ENV_AUTO_CONTAMINATE_LINKS, Some("supersedes")),
    ]);
    let _ = key_dir_sandbox::pin();
    let dir = scratch_dir("policy-supersedes");
    let db_path = dir.path().join("mem.db");
    let conn = db::open(&db_path).expect("open db");
    let new_dec = seed_mem(&conn, "new-dec", MemoryKind::Decision, AGENT_A);
    let old_obs = seed_mem(&conn, "old-obs", MemoryKind::Observation, AGENT_A);
    let derived = seed_mem(&conn, "derived", MemoryKind::Observation, AGENT_A);
    seed_link(&conn, &derived, &old_obs, MemoryLinkRelation::DerivedFrom);

    let resp = link_via_mcp(&conn, &db_path, &new_dec, &old_obs, "supersedes");
    assert_eq!(resp["contaminated_stamped"], json!(1));
    assert_eq!(lifecycle_of(&conn, &derived), LifecycleState::Contaminated);

    let c_src = seed_mem(&conn, "c-src", MemoryKind::Observation, AGENT_A);
    let c_tgt = seed_mem(&conn, "c-tgt", MemoryKind::Observation, AGENT_A);
    let c_dep = seed_mem(&conn, "c-dep", MemoryKind::Observation, AGENT_A);
    seed_link(&conn, &c_dep, &c_tgt, MemoryLinkRelation::DerivedFrom);
    let resp_c = link_via_mcp(&conn, &db_path, &c_src, &c_tgt, "contradicts");
    assert_eq!(resp_c["contaminated_stamped"], json!(0));
    assert_eq!(lifecycle_of(&conn, &c_dep), LifecycleState::Open);
}

#[test]
fn auto_contaminate_policy_all_stamps_contradicts_sqlite() {
    let _env = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_AGENT_ID", None),
        (ENV_AUTO_CONTAMINATE_LINKS, Some("all")),
    ]);
    let _ = key_dir_sandbox::pin();
    let dir = scratch_dir("policy-all");
    let db_path = dir.path().join("mem.db");
    let conn = db::open(&db_path).expect("open db");
    let c_src = seed_mem(&conn, "c-src", MemoryKind::Observation, AGENT_A);
    let c_tgt = seed_mem(&conn, "c-tgt", MemoryKind::Observation, AGENT_A);
    let c_dep = seed_mem(&conn, "c-dep", MemoryKind::Observation, AGENT_A);
    seed_link(&conn, &c_dep, &c_tgt, MemoryLinkRelation::DerivedFrom);

    let resp = link_via_mcp(&conn, &db_path, &c_src, &c_tgt, "contradicts");
    assert_eq!(resp["contaminated_stamped"], json!(1));
    assert_eq!(lifecycle_of(&conn, &c_dep), LifecycleState::Contaminated);
}

#[test]
fn auto_contaminate_policy_off_skips_reflection_supersedes_sqlite() {
    let _env = common::MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_AGENT_ID", None),
        (ENV_AUTO_CONTAMINATE_LINKS, Some("off")),
    ]);
    let _ = key_dir_sandbox::pin();
    let dir = scratch_dir("policy-off");
    let db_path = dir.path().join("mem.db");
    let conn = db::open(&db_path).expect("open db");
    let new_ref = seed_mem(&conn, "new-ref", MemoryKind::Reflection, AGENT_A);
    let old_ref = seed_mem(&conn, "old-ref", MemoryKind::Reflection, AGENT_A);
    let dep = seed_mem(&conn, "dep-ref", MemoryKind::Observation, AGENT_A);
    seed_link(&conn, &dep, &old_ref, MemoryLinkRelation::DerivedFrom);

    let resp = link_via_mcp(&conn, &db_path, &new_ref, &old_ref, "supersedes");
    assert_eq!(resp["contaminated_stamped"], json!(0));
    assert_eq!(lifecycle_of(&conn, &dep), LifecycleState::Open);
}

#[cfg(feature = "sal-postgres")]
mod pg {
    use super::{AGENT_A, ENV_AUTO_CONTAMINATE_LINKS, TEST_NAMESPACE};
    use crate::common::{MultiEnvVarGuard, pg_barrier, pg_isolate};
    use ai_memory::models::{
        LifecycleState, Memory, MemoryKind, MemoryLink, MemoryLinkRelation, Tier,
    };
    use ai_memory::store::CallerContext;
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::{MemoryStoreCore, MemoryStoreIntrospectionKg, MemoryStoreSafety};
    use serde_json::json;

    const SCRATCH_PREFIX: &str = "boidw1d";
    const EXTENSIONS: &[&str] = &["age", "vector"];
    const EMBEDDING_DIM: u32 = 768;

    fn admin_url() -> Option<String> {
        let url = pg_isolate::isolated_url();
        if url.is_none() {
            assert_ne!(
                std::env::var("AI_MEMORY_TEST_PG_ISOLATE").ok().as_deref(),
                Some("1"),
                "AI_MEMORY_TEST_PG_ISOLATE=1 but no Postgres URL resolved"
            );
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        }
        url
    }

    async fn scratch_pg(admin: &str) -> (pg_barrier::ScratchDb, PostgresStore) {
        let db = pg_barrier::ScratchDb::create(admin, SCRATCH_PREFIX)
            .await
            .expect("create scratch database");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url())
            .await
            .expect("connect scratch database");
        for ext in EXTENSIONS {
            sqlx::raw_sql(&format!("CREATE EXTENSION IF NOT EXISTS {ext}"))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("CREATE EXTENSION {ext}: {e}"));
        }
        pool.close().await;
        let store = PostgresStore::connect_with_dim(&db.url(), EMBEDDING_DIM)
            .await
            .expect("connect store");
        (db, store)
    }

    async fn seed_pg(store: &PostgresStore, title: &str, kind: MemoryKind) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            id: id.clone(),
            tier: Tier::Mid,
            namespace: TEST_NAMESPACE.to_string(),
            title: title.to_string(),
            content: format!("pg content for {title}"),
            created_at: now.clone(),
            updated_at: now,
            memory_kind: kind,
            metadata: json!({ "agent_id": AGENT_A }),
            ..Memory::default()
        };
        let ctx = CallerContext::for_agent(AGENT_A);
        store.store(&ctx, &mem).await.expect("store pg memory");
        id
    }

    async fn link_pg(
        store: &PostgresStore,
        ctx: &CallerContext,
        source_id: &str,
        target_id: &str,
        relation: MemoryLinkRelation,
    ) {
        let link = MemoryLink {
            source_id: source_id.to_string(),
            target_id: target_id.to_string(),
            relation,
            created_at: chrono::Utc::now().to_rfc3339(),
            signature: None,
            observed_by: Some(AGENT_A.to_string()),
            valid_from: None,
            valid_until: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        store
            .link_signed(ctx, &link, None)
            .await
            .expect("link_signed pg");
    }

    #[test]
    fn pg_sal_stamp_contaminated_descendants_and_policy_all_parity() {
        let _env = MultiEnvVarGuard::apply(&[(ENV_AUTO_CONTAMINATE_LINKS, Some("all"))]);
        let Some(admin) = admin_url() else { return };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(async move {
                let (db, store) = scratch_pg(&admin).await;
                let ctx = CallerContext::for_agent(AGENT_A);

                // 1. Auto-contamination under `all`: non-reflection `contradicts` stamps dependent.
                let c_src = seed_pg(&store, "pg-c-src", MemoryKind::Observation).await;
                let c_tgt = seed_pg(&store, "pg-c-tgt", MemoryKind::Observation).await;
                let c_dep = seed_pg(&store, "pg-c-dep", MemoryKind::Observation).await;
                link_pg(
                    &store,
                    &ctx,
                    &c_dep,
                    &c_tgt,
                    MemoryLinkRelation::DerivedFrom,
                )
                .await;
                link_pg(
                    &store,
                    &ctx,
                    &c_src,
                    &c_tgt,
                    MemoryLinkRelation::Contradicts,
                )
                .await;

                let dep_row = store
                    .get_any(&c_dep)
                    .await
                    .expect("get_any dep after contradicts")
                    .expect("dep row exists");
                assert_eq!(dep_row.lifecycle_state, LifecycleState::Contaminated);

                // 2. Explicit SAL `stamp_contaminated_descendants` (used by HTTP kg_invalidate cascade).
                let k_src = seed_pg(&store, "pg-k-src", MemoryKind::Observation).await;
                let k_tgt = seed_pg(&store, "pg-k-tgt", MemoryKind::Observation).await;
                let k_dep = seed_pg(&store, "pg-k-dep", MemoryKind::Observation).await;
                link_pg(&store, &ctx, &k_src, &k_tgt, MemoryLinkRelation::RelatedTo).await;
                link_pg(
                    &store,
                    &ctx,
                    &k_dep,
                    &k_src,
                    MemoryLinkRelation::DerivedFrom,
                )
                .await;

                let inv = store
                    .invalidate_link(&k_src, &k_tgt, "related_to", None, Some(AGENT_A))
                    .await
                    .expect("invalidate_link pg");
                assert!(inv.found);
                let report = store
                    .stamp_contaminated_descendants(&ctx, &k_src, ai_memory::db::LINEAGE_MAX_DEPTH)
                    .await
                    .expect("stamp_contaminated_descendants pg");
                assert_eq!(report.stamped, 1);
                let k_dep_row = store
                    .get_any(&k_dep)
                    .await
                    .expect("get_any k_dep")
                    .expect("k_dep row exists");
                assert_eq!(k_dep_row.lifecycle_state, LifecycleState::Contaminated);

                store.pool().close().await;
                drop(store);
                drop(db);
            });
    }
}
