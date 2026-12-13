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

    // 4. Empty prefix, single-char "_", and partial "_a" must NOT leak `_agents`
    //    or `_curator/reports` substrate rows to a non-admin caller (#9605 R2 / #3348).
    let curator_sub_id = format!("cur-{tag}");
    store
        .store(
            &admin,
            &make_mem(
                &curator_sub_id,
                "_curator/reports",
                &format!("curator-rep-{tag}"),
                json!({ "agent_id": "ai:bob", "scope": "collective" }),
            ),
        )
        .await
        .expect("seed curator substrate row");

    for partial in ["", "_", "_a", "_cur"] {
        let rows = store
            .list_by_namespace_prefix(&alice, partial, 500)
            .await
            .expect("alice partial substrate prefix");
        assert!(
            !rows
                .iter()
                .any(|m| m.id == sub_id || m.id == curator_sub_id),
            "#9605 R2/#3348: prefix {partial:?} must not leak substrate rows to non-admin"
        );
    }

    // Explicit substrate opt-in (`_agents` exact, `_curator` hierarchical ancestor)
    // obeys normal visibility: collective rows are readable, private rows of Bob are not.
    let bob_private_agent_id = format!("sub-priv-{tag}");
    store
        .store(
            &admin,
            &make_mem(
                &bob_private_agent_id,
                "_agents",
                &format!("bob-priv-agent-{tag}"),
                json!({ "agent_id": "ai:bob", "scope": "private" }),
            ),
        )
        .await
        .expect("seed bob private substrate row");

    let explicit_agents = store
        .list_by_namespace_prefix(&alice, "_agents", 500)
        .await
        .expect("alice explicit _agents");
    assert!(
        explicit_agents.iter().any(|m| m.id == sub_id),
        "explicit `_agents` opt-in must allow readable collective row"
    );
    assert!(
        !explicit_agents.iter().any(|m| m.id == bob_private_agent_id),
        "explicit `_agents` opt-in must still deny Bob's private row"
    );

    let explicit_curator = store
        .list_by_namespace_prefix(&alice, "_curator", 500)
        .await
        .expect("alice explicit _curator");
    assert!(
        explicit_curator.iter().any(|m| m.id == curator_sub_id),
        "hierarchical ancestor `_curator` opt-in must allow readable `_curator/reports` row"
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

#[test]
fn substrate_prefix_admits_row_truth_table_9605() {
    use ai_memory::visibility::substrate_prefix_admits_row;

    const CASES: &[(&str, &str, bool)] = &[
        // Partial / degenerate prefixes fail closed under #3348 / #9605 R2.
        ("", "_agents", false),
        ("", "_curator/reports", false),
        ("_", "_agents", false),
        ("_", "_agent_sessions", false),
        ("_", "_curator/reports", false),
        ("_", "_inbox/ai:alice", false),
        ("_", "_messages/ai:alice", false),
        ("_", "_subscriptions/sub-1", false),
        ("_", "_standard:foo", false),
        ("_", "_standards", false),
        ("_a", "_agents", false),
        ("_a", "_agent_sessions", false),
        ("_agent", "_agents", false),
        ("_agent", "_agent_sessions", false),
        ("_cur", "_curator/reports", false),
        ("_inb", "_inbox/ai:alice", false),
        ("_msg", "_messages/ai:alice", false),
        ("_sub", "_subscriptions/sub-1", false),
        ("_standard", "_standard:foo", false),
        ("_standard", "_standards", false),
        // Mismatched substrate prefix must never admit a different substrate row.
        ("_agents", "_curator/reports", false),
        ("_curator/", "_agents", false),
        ("_standard:", "_standards", false),
        // Non-substrate rows are never classified as substrate opt-in.
        ("work", "work/notes", false),
        ("_shared/a->b", "_shared/a->b", false),
        // Explicit exact substrate names and hierarchical ancestors admit matching rows.
        ("_agents", "_agents", true),
        ("_agent_sessions", "_agent_sessions", true),
        ("_standards", "_standards", true),
        ("_curator", "_curator/reports", true),
        ("_curator/", "_curator/reports", true),
        ("_curator/reports", "_curator/reports", true),
        ("_inbox", "_inbox/ai:alice", true),
        ("_inbox/", "_inbox/ai:alice", true),
        ("_messages", "_messages/ai:alice", true),
        ("_messages/", "_messages/ai:alice", true),
        ("_subscriptions", "_subscriptions/sub-1", true),
        ("_subscriptions/", "_subscriptions/sub-1", true),
        ("_standard:", "_standard:foo", true),
        ("_standard:foo", "_standard:foo", true),
    ];

    for &(prefix, row_ns, expected) in CASES {
        assert_eq!(
            substrate_prefix_admits_row(prefix, row_ns),
            expected,
            "substrate_prefix_admits_row({prefix:?}, {row_ns:?}) must be {expected}"
        );
    }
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
        let expected_source_cid = store
            .get(&admin, &src_id)
            .await
            .expect("get src")
            .cid
            .expect("src cid");
        let expected_target_cid = store
            .get(&admin, &tgt_id)
            .await
            .expect("get tgt")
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
            target_cid: Some(expected_target_cid.clone()),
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
            source_cid: Some(expected_source_cid.clone()),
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
            source_cid: Some(expected_source_cid.clone()),
            target_cid: Some(expected_target_cid.clone()),
            ..bad_src.clone()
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

        // 4. #9487 R2 PG twin: archiving `src_id` moves it into
        //    `archived_memories` (and snapshots the link into
        //    `archived_memory_links`). A `restore_link` targeting an archived
        //    endpoint must fail closed with exact `InvalidInput` on BOTH source
        //    and target positions (never writing an unchecked mirror CID).
        let archived_count = store
            .archive_by_ids(&admin, std::slice::from_ref(&src_id), Some("manual"))
            .await
            .expect("archive src_id");
        assert_eq!(archived_count, 1, "src_id must archive cleanly");

        let archived_forged_src = MemoryLink {
            source_id: src_id.clone(),
            target_id: tgt_id.clone(),
            source_cid: Some("bafy-forged-archived-src-pg-9487".to_string()),
            target_cid: Some(expected_target_cid.clone()),
            ..bad_src.clone()
        };
        let err = store
            .restore_link(
                &admin,
                &archived_forged_src,
                LinkRestoreGates::Import,
                &mut tally,
                &mut warnings,
            )
            .await
            .expect_err("#9487 R2 PG: archived source endpoint must fail closed");
        assert!(
            matches!(
                &err,
                ai_memory::store::StoreError::InvalidInput { detail }
                    if detail == &format!("source memory not found: {src_id}")
            ),
            "expected exact source memory not found InvalidInput, got: {err:?}"
        );

        let archived_forged_tgt = MemoryLink {
            source_id: tgt_id.clone(),
            target_id: src_id.clone(),
            source_cid: Some(expected_target_cid.clone()),
            target_cid: Some("bafy-forged-archived-tgt-pg-9487".to_string()),
            ..bad_src.clone()
        };
        let err = store
            .restore_link(
                &admin,
                &archived_forged_tgt,
                LinkRestoreGates::Import,
                &mut tally,
                &mut warnings,
            )
            .await
            .expect_err("#9487 R2 PG: archived target endpoint must fail closed");
        assert!(
            matches!(
                &err,
                ai_memory::store::StoreError::InvalidInput { detail }
                    if detail == &format!("target memory not found: {src_id}")
            ),
            "expected exact target memory not found InvalidInput, got: {err:?}"
        );

        // 5. #9487 R2 PG twin: `archive_restore` must never launder a tampered
        //    `archived_memory_links` CID into live `memory_links` (live
        //    `memories.cid` wins), while NULL snapshots stay NULL (#3250).
        let raw_pool = sqlx::PgPool::connect(&db_url)
            .await
            .expect("connect raw pg pool");
        let updated = sqlx::query(
            "UPDATE archived_memory_links \
             SET source_cid = 'bafy-tampered-pg-src', target_cid = 'bafy-tampered-pg-tgt' \
             WHERE source_id = $1 AND target_id = $2",
        )
        .bind(&src_id)
        .bind(&tgt_id)
        .execute(&raw_pool)
        .await
        .expect("tamper archived_memory_links")
        .rows_affected();
        assert_eq!(updated, 1, "archived link snapshot must exist to tamper");

        assert!(
            store
                .archive_restore(&admin, &src_id)
                .await
                .expect("archive_restore tampered"),
            "src_id must restore"
        );
        let (live_src_cid, live_tgt_cid): (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT source_cid, target_cid FROM memory_links \
             WHERE source_id = $1 AND target_id = $2",
        )
        .bind(&src_id)
        .bind(&tgt_id)
        .fetch_one(&raw_pool)
        .await
        .expect("read restored memory_links cids");
        assert_eq!(
            live_src_cid.as_deref(),
            Some(expected_source_cid.as_str()),
            "#9487 R2 PG: archive_restore must not launder tampered source_cid"
        );
        assert_eq!(
            live_tgt_cid.as_deref(),
            Some(expected_target_cid.as_str()),
            "#9487 R2 PG: archive_restore must not launder tampered target_cid"
        );

        // Pre-v91 NULL snapshot must continue to restore as NULL (#3250).
        assert_eq!(
            store
                .archive_by_ids(&admin, std::slice::from_ref(&src_id), Some("manual"))
                .await
                .expect("re-archive src_id"),
            1
        );
        sqlx::query(
            "UPDATE archived_memory_links SET source_cid = NULL, target_cid = NULL \
             WHERE source_id = $1 AND target_id = $2",
        )
        .bind(&src_id)
        .bind(&tgt_id)
        .execute(&raw_pool)
        .await
        .expect("null archived_memory_links cids");
        assert!(
            store
                .archive_restore(&admin, &src_id)
                .await
                .expect("archive_restore null snapshot"),
            "src_id must restore from NULL snapshot"
        );
        let (null_src_cid, null_tgt_cid): (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT source_cid, target_cid FROM memory_links \
             WHERE source_id = $1 AND target_id = $2",
        )
        .bind(&src_id)
        .bind(&tgt_id)
        .fetch_one(&raw_pool)
        .await
        .expect("read restored NULL memory_links cids");
        assert_eq!(
            null_src_cid, None,
            "#3250 PG: NULL source_cid must stay NULL"
        );
        assert_eq!(
            null_tgt_cid, None,
            "#3250 PG: NULL target_cid must stay NULL"
        );

        // 6. #9487 PG twin: a present endpoint row with NULL `memories.cid`
        //    (legacy pre-v74 row) must still reject any carried `source_cid`.
        let null_cid_id = uuid::Uuid::new_v4().to_string();
        store
            .store(
                &admin,
                &make_mem(
                    &null_cid_id,
                    ns,
                    "null-cid-src-9487",
                    json!({ "agent_id": "ai:alice", "scope": "collective" }),
                ),
            )
            .await
            .expect("store null_cid_id");
        sqlx::query("UPDATE memories SET cid = NULL WHERE id = $1")
            .bind(&null_cid_id)
            .execute(&raw_pool)
            .await
            .expect("clear cid on legacy row");
        let null_cid_link = MemoryLink {
            source_id: null_cid_id,
            target_id: tgt_id.clone(),
            source_cid: Some("bafy-forged-over-null-pg-9487".to_string()),
            target_cid: Some(expected_target_cid.clone()),
            ..bad_src
        };
        let outcome = store
            .restore_link(
                &admin,
                &null_cid_link,
                LinkRestoreGates::Import,
                &mut tally,
                &mut warnings,
            )
            .await
            .expect("restore_link null cid");
        assert_eq!(
            outcome,
            LinkRestoreOutcome::Refused(LINK_SOURCE_CID_MISMATCH),
            "#9487 PG: present endpoint with NULL cid must reject carried source_cid"
        );
        raw_pool.close().await;

        // #9220 PG twin: non-owner reclassify_memory_kind against another
        // principal's private row must return Ok(false) without mutating.
        let priv_id = uuid::Uuid::new_v4().to_string();
        store
            .store(
                &admin,
                &make_mem(
                    &priv_id,
                    ns,
                    "alice-priv-reclass-pg",
                    json!({ "agent_id": "ai:alice", "scope": "private" }),
                ),
            )
            .await
            .expect("store alice private row");
        let curator_ctx = CallerContext::for_agent("ai:curator-test");
        let changed = store
            .reclassify_memory_kind(&curator_ctx, &priv_id, MemoryKind::Decision)
            .await
            .expect("reclassify_memory_kind non-owner");
        assert!(
            !changed,
            "#9220 PG twin: non-owner reclassify_memory_kind must not mutate another owner's private row"
        );
        let back = store.get(&admin, &priv_id).await.expect("get back");
        assert_eq!(back.memory_kind, MemoryKind::Observation);
    }
}
