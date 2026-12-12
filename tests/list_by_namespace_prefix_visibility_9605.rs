// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9605 — `MemoryStore::list_by_namespace_prefix` visibility parity across
//! SQLite and PostgreSQL, plus #9487 PostgreSQL `restore_link` mirror-CID
//! mismatch refusal parity.

#![cfg(feature = "sal")]
#![allow(
    clippy::expect_used,
    clippy::missing_panics_doc,
    clippy::too_many_lines
)]

#[cfg(feature = "sal-postgres")]
#[path = "common/key_dir_sandbox.rs"]
mod key_dir_sandbox;

use ai_memory::models::{Memory, MemoryKind, Tier};
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{CallerContext, MemoryStore};
use serde_json::json;

fn make_mem(id: &str, ns: &str, title: &str, metadata: serde_json::Value) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!("body for {title}"),
        priority: 5,
        confidence: 1.0,
        source: "test-9605".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata,
        memory_kind: MemoryKind::Observation,
        version: 1,
        ..Memory::default()
    }
}

async fn assert_prefix_visibility_parity(store: &dyn MemoryStore) {
    let admin = CallerContext::for_admin("ops:admin-9605");
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let root = format!("pfx9605-{tag}");
    let ns_a = format!("{root}/a");
    let ns_b = format!("{root}/b");
    let ns_c = format!("{root}/c");

    // Seed Bob's private rows sorting BEFORE Alice's row so under-fill bugs
    // (LIMIT applied before visibility filter) are caught immediately.
    let bob_priv_1 = format!("b1-{tag}");
    let bob_priv_2 = format!("b2-{tag}");
    let bob_default = format!("b3-{tag}");
    let alice_priv = format!("a1-{tag}");
    let bob_collective = format!("c1-{tag}");

    let rows = [
        make_mem(
            &bob_priv_1,
            &ns_a,
            "bob-private-1",
            json!({ "agent_id": "ai:bob", "scope": "private" }),
        ),
        make_mem(
            &bob_priv_2,
            &ns_a,
            "bob-private-2",
            json!({ "agent_id": "ai:bob", "scope": "private" }),
        ),
        make_mem(
            &bob_default,
            &ns_a,
            "bob-absent-scope",
            json!({ "agent_id": "ai:bob" }),
        ),
        make_mem(
            &alice_priv,
            &ns_b,
            "alice-private",
            json!({ "agent_id": "ai:alice", "scope": "private" }),
        ),
        make_mem(
            &bob_collective,
            &ns_c,
            "bob-collective",
            json!({ "agent_id": "ai:bob", "scope": "collective" }),
        ),
    ];
    for row in &rows {
        store.store(&admin, row).await.expect("seed row");
    }

    // Team-scoped subtree rows: acme/eng/sub visible to acme/eng/bob, NOT to acme/sales/carol.
    let subtree_root = format!("acme-{tag}");
    let team_ns = format!("{subtree_root}/eng/sub");
    let team_id = format!("t1-{tag}");
    store
        .store(
            &admin,
            &make_mem(
                &team_id,
                &team_ns,
                "eng-team-secret",
                json!({
                    "agent_id": format!("{subtree_root}/eng/lead"),
                    "scope": "team"
                }),
            ),
        )
        .await
        .expect("seed team row");

    // Substrate row in `_agents` (must not surface on empty prefix for non-admin).
    let sub_id = format!("sub-{tag}");
    store
        .store(
            &admin,
            &make_mem(
                &sub_id,
                "_agents",
                &format!("agent-reg-{tag}"),
                json!({ "agent_id": "ai:bob", "scope": "collective" }),
            ),
        )
        .await
        .expect("seed substrate row");

    // 1. Non-admin Alice sees ONLY her own private row + collective row (never Bob's private/default).
    let alice = CallerContext::for_agent("ai:alice");
    let alice_rows = store
        .list_by_namespace_prefix(&alice, &root, 50)
        .await
        .expect("alice list_by_namespace_prefix");
    let alice_ids: Vec<&str> = alice_rows.iter().map(|m| m.id.as_str()).collect();
    assert!(
        alice_ids.contains(&alice_priv.as_str()),
        "#9605: alice must see her own private row: {alice_ids:?}"
    );
    assert!(
        alice_ids.contains(&bob_collective.as_str()),
        "#9605: alice must see collective row: {alice_ids:?}"
    );
    for forbidden in [&bob_priv_1, &bob_priv_2, &bob_default] {
        assert!(
            !alice_ids.contains(&forbidden.as_str()),
            "#9605: bob's private row {forbidden} leaked to alice via list_by_namespace_prefix: {alice_ids:?}"
        );
    }
    assert_eq!(alice_rows.len(), 2, "alice sees exactly 2 rows");

    // 2. Pagination under-fill: limit=1 for Alice must skip Bob's 3 preceding private rows
    //    and return 1 visible row (never empty!).
    let alice_one = store
        .list_by_namespace_prefix(&alice, &root, 1)
        .await
        .expect("alice limit=1");
    assert_eq!(
        alice_one.len(),
        1,
        "#9605: invisible preceding rows must not cause limit=1 under-fill"
    );
    assert!(
        alice_one[0].id == alice_priv || alice_one[0].id == bob_collective,
        "#9605: limit=1 returned an unreadable row: {}",
        alice_one[0].id
    );

    // 3. Team subtree visibility: teammate sees team row; outsider does not.
    let teammate = CallerContext::for_agent(format!("{subtree_root}/eng/bob"));
    let outsider = CallerContext::for_agent(format!("{subtree_root}/sales/carol"));
    let team_rows = store
        .list_by_namespace_prefix(&teammate, &subtree_root, 50)
        .await
        .expect("teammate prefix");
    assert!(
        team_rows.iter().any(|m| m.id == team_id),
        "teammate in same team subtree must see team-scoped row"
    );
    let outsider_rows = store
        .list_by_namespace_prefix(&outsider, &subtree_root, 50)
        .await
        .expect("outsider prefix");
    assert!(
        !outsider_rows.iter().any(|m| m.id == team_id),
        "#9605: outsider in sibling subtree must not see team-scoped row"
    );

    // 4. Empty prefix must NOT leak `_agents` substrate rows to non-admin.
    let ambient = store
        .list_by_namespace_prefix(&alice, "", 500)
        .await
        .expect("alice empty prefix");
    assert!(
        !ambient.iter().any(|m| m.id == sub_id),
        "#9605/#3348: empty prefix must not leak substrate `_agents` rows to non-admin"
    );

    // 5. Admin bypass sees all 5 rows under root.
    let admin_rows = store
        .list_by_namespace_prefix(&admin, &root, 50)
        .await
        .expect("admin prefix");
    assert_eq!(
        admin_rows.len(),
        5,
        "for_admin must see all 5 rows under root"
    );
}

#[tokio::test]
async fn sqlite_list_by_namespace_prefix_enforces_visibility_9605() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = SqliteStore::open(dir.path().join("pfx-9605.db")).expect("open sqlite");
    assert_prefix_visibility_parity(&store).await;
}

#[cfg(feature = "sal-postgres")]
mod pg_9605 {
    use super::*;
    use ai_memory::models::{MemoryLink, MemoryLinkRelation};
    use ai_memory::portability::link_restore::{
        LINK_SOURCE_CID_MISMATCH, LINK_TARGET_CID_MISMATCH, LinkAdmission, LinkRestoreGates,
        LinkRestoreOutcome,
    };
    use ai_memory::store::postgres::PostgresStore;
    use std::time::Duration;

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
    }

    impl OwnedScratchDb {
        async fn create(base_url: &str) -> (Self, String) {
            let sfx = &uuid::Uuid::new_v4().simple().to_string()[..8];
            let db_name = format!("ai_memory_9605_{}_{}", std::process::id(), sfx);
            let (admin_url, db_url) = pg_admin_and_target_urls(base_url, &db_name);
            let admin_pool = sqlx::PgPool::connect(&admin_url)
                .await
                .expect("connect admin db");
            sqlx::query(&format!("CREATE DATABASE {}", quote_ident(&db_name)))
                .execute(&admin_pool)
                .await
                .expect("create scratch db");
            admin_pool.close().await;

            let ext_pool = sqlx::PgPool::connect(&db_url)
                .await
                .expect("connect scratch db");
            sqlx::query("CREATE EXTENSION IF NOT EXISTS age")
                .execute(&ext_pool)
                .await
                .expect("enable age");
            sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
                .execute(&ext_pool)
                .await
                .expect("enable vector");
            ext_pool.close().await;
            (Self { admin_url, db_name }, db_url)
        }
    }

    impl Drop for OwnedScratchDb {
        fn drop(&mut self) {
            let admin_url = self.admin_url.clone();
            let db_name = self.db_name.clone();
            let _ = std::thread::spawn(move || {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    rt.block_on(async move {
                        if let Ok(admin_pool) = sqlx::PgPool::connect(&admin_url).await {
                            let drop_sql =
                                format!("DROP DATABASE IF EXISTS {}", quote_ident(&db_name));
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

    fn require_pg_url() -> Option<String> {
        let url = std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
            .ok()
            .filter(|s| !s.is_empty());
        let must_not_skip = std::env::var("CI").is_ok_and(|v| !v.is_empty())
            || std::env::var("AI_MEMORY_TEST_PG_ISOLATE").is_ok_and(|v| !v.is_empty());
        assert!(
            !(url.is_none() && must_not_skip),
            "CI / AI_MEMORY_TEST_PG_ISOLATE set but AI_MEMORY_TEST_POSTGRES_URL is unset"
        );
        url
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn postgres_list_by_namespace_prefix_enforces_visibility_9605() {
        let _sandbox = key_dir_sandbox::pin();
        let Some(base_url) = require_pg_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
            return;
        };
        let (_scratch, db_url) = OwnedScratchDb::create(&base_url).await;
        let store = PostgresStore::connect(&db_url)
            .await
            .expect("connect pg scratch");
        assert_prefix_visibility_parity(&store).await;
    }

    /// #9487 PostgreSQL twin: `PostgresStore::restore_link` must reject a
    /// bundle-carried `source_cid` or `target_cid` that disagrees with a
    /// present endpoint's stored `memories.cid`, and accept a matching CID.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn postgres_restore_link_rejects_mismatched_carried_cid_9487() {
        let _sandbox = key_dir_sandbox::pin();
        let Some(base_url) = require_pg_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
            return;
        };
        let (_scratch, db_url) = OwnedScratchDb::create(&base_url).await;
        let store = PostgresStore::connect(&db_url)
            .await
            .expect("connect pg scratch");
        let admin = CallerContext::for_admin("ops:admin-9487");
        let ns = "ns-9487-pg";
        let src_id = uuid::Uuid::new_v4().to_string();
        let tgt_id = uuid::Uuid::new_v4().to_string();
        store
            .store(
                &admin,
                &make_mem(
                    &src_id,
                    ns,
                    "src-9487",
                    json!({ "agent_id": "ai:alice", "scope": "collective" }),
                ),
            )
            .await
            .expect("store src");
        store
            .store(
                &admin,
                &make_mem(
                    &tgt_id,
                    ns,
                    "tgt-9487",
                    json!({ "agent_id": "ai:alice", "scope": "collective" }),
                ),
            )
            .await
            .expect("store tgt");
        let src_cid = store
            .get(&admin, &src_id)
            .await
            .unwrap()
            .cid
            .expect("src cid");
        let tgt_cid = store
            .get(&admin, &tgt_id)
            .await
            .unwrap()
            .cid
            .expect("tgt cid");

        let mut tally = LinkAdmission::default();
        let mut warnings = Vec::new();

        // 1. Mismatched source_cid -> Refused(LINK_SOURCE_CID_MISMATCH)
        let bad_src = MemoryLink {
            source_id: src_id.clone(),
            target_id: tgt_id.clone(),
            relation: MemoryLinkRelation::RelatedTo,
            created_at: "2026-06-01T00:00:00Z".to_string(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: Some("bafy-forged-source-9487".to_string()),
            target_cid: Some(tgt_cid.clone()),
        };
        let outcome = store
            .restore_link(
                &admin,
                &bad_src,
                LinkRestoreGates::Import,
                &mut tally,
                &mut warnings,
            )
            .await
            .expect("restore_link bad_src");
        assert_eq!(
            outcome,
            LinkRestoreOutcome::Refused(LINK_SOURCE_CID_MISMATCH)
        );

        // 2. Mismatched target_cid -> Refused(LINK_TARGET_CID_MISMATCH)
        let bad_tgt = MemoryLink {
            source_cid: Some(src_cid.clone()),
            target_cid: Some("bafy-forged-target-9487".to_string()),
            ..bad_src.clone()
        };
        let outcome = store
            .restore_link(
                &admin,
                &bad_tgt,
                LinkRestoreGates::Import,
                &mut tally,
                &mut warnings,
            )
            .await
            .expect("restore_link bad_tgt");
        assert_eq!(
            outcome,
            LinkRestoreOutcome::Refused(LINK_TARGET_CID_MISMATCH)
        );

        // 3. Matching CIDs -> Written
        let good = MemoryLink {
            source_cid: Some(src_cid.clone()),
            target_cid: Some(tgt_cid.clone()),
            ..bad_src
        };
        let outcome = store
            .restore_link(
                &admin,
                &good,
                LinkRestoreGates::Import,
                &mut tally,
                &mut warnings,
            )
            .await
            .expect("restore_link good");
        assert_eq!(outcome, LinkRestoreOutcome::Written);
    }
}
