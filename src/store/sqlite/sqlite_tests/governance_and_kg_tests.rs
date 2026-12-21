// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::store::{
    MemoryStoreArchivePortability, MemoryStoreBatchEmbed, MemoryStoreCognition, MemoryStoreCore,
    MemoryStoreGovernance, MemoryStoreIdentity, MemoryStoreIntrospectionKg,
};

#[tokio::test]
async fn verify_link_resolves_unsigned_link() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let a = test_memory("vl-a", "content for vl a");
    let b = test_memory("vl-b", "content for vl b");
    let a_id = store.store(&ctx, &a).await.expect("a");
    let b_id = store.store(&ctx, &b).await.expect("b");
    let link = MemoryLink {
        source_id: a_id.clone(),
        target_id: b_id.clone(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    store.link(&ctx, &link).await.expect("insert link");
    let report = store
        .verify_link(VerifyFilter {
            source_id: Some(a_id.clone()),
            target_id: Some(b_id.clone()),
            link_id: None,
        })
        .await
        .expect("verify_link");
    assert_eq!(report.source_id, a_id);
    assert_eq!(report.target_id, b_id);
    // Unsigned link reports verified=true with signature_present=false.
    assert!(report.verified);
    assert!(!report.signature_present);
    assert_eq!(report.attest_level, "unsigned");
}

#[tokio::test]
async fn verify_link_source_only_resolves_first_outbound() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let a = test_memory("solo-source", "content for solo source");
    let b = test_memory("solo-target", "content for solo target");
    let a_id = store.store(&ctx, &a).await.expect("a");
    let b_id = store.store(&ctx, &b).await.expect("b");
    let link = MemoryLink {
        source_id: a_id.clone(),
        target_id: b_id,
        relation: crate::models::MemoryLinkRelation::Supersedes,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    store.link(&ctx, &link).await.expect("link");
    let report = store
        .verify_link(VerifyFilter {
            source_id: Some(a_id),
            ..Default::default()
        })
        .await
        .expect("source-only verify_link");
    assert!(report.verified);
}

#[tokio::test]
async fn find_paths_returns_empty_for_unknown_endpoints() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let paths = store
        .find_paths(
            &ctx,
            "88888888-8888-8888-8888-888888888888",
            "99999999-9999-9999-9999-999999999999",
            None,
            None,
        )
        .await
        .expect("find_paths");
    assert!(paths.is_empty());
}

#[tokio::test]
async fn notify_creates_inbox_row() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let id = store
        .notify(
            &ctx,
            "ai:notify-target",
            "hello",
            "payload body",
            None,
            None,
            None,
        )
        .await
        .expect("notify");
    let mem = store.get(&ctx, &id).await.expect("get notify");
    assert_eq!(mem.namespace, "_inbox/ai:notify-target");
    assert!(mem.tags.iter().any(|t| t == "notify"));
    let status = store
        .quota_status_ns(&ctx.agent_id, &mem.namespace)
        .await
        .expect("sender quota status");
    assert_eq!(status.current_memories_today, 1);
    assert!(status.current_storage_bytes > 0);
}

#[tokio::test]
async fn notify_refuses_sender_over_quota_without_writing_3358() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let target = "ai:notify-quota-target";
    let namespace = crate::inbox_namespace(target);
    {
        let conn = store.state.lock().await;
        crate::storage::quotas_sqlite::get_status(&conn, &ctx.agent_id, &namespace)
            .expect("seed quota row");
        conn.execute(
            "UPDATE agent_quotas SET max_memories_per_day = 0
             WHERE agent_id = ?1 AND namespace = ?2",
            rusqlite::params![ctx.agent_id, namespace],
        )
        .expect("tighten sender quota");
    }

    let err = store
        .notify(
            &ctx,
            target,
            "must be refused",
            "must not reach the inbox",
            None,
            None,
            None,
        )
        .await
        .expect_err("notify over quota must fail closed");

    assert!(matches!(
        err,
        StoreError::QuotaExceeded {
            agent_id,
            namespace: error_namespace,
            ..
        } if agent_id == ctx.agent_id && error_namespace == namespace
    ));
    let conn = store.state.lock().await;
    let inbox_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = ?1",
            [&namespace],
            |row| row.get(0),
        )
        .expect("count inbox rows");
    assert_eq!(inbox_rows, 0, "an over-quota notify must not materialise");
}

#[tokio::test]
async fn notify_distinct_recipient_flood_is_bound_per_sender_4359() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("flooder-4359");
    {
        let conn = store.state.lock().await;
        crate::storage::quotas_sqlite::get_status(
            &conn,
            &ctx.agent_id,
            quotas::NOTIFY_AGGREGATE_NAMESPACE,
        )
        .expect("seed aggregate row");
        conn.execute(
            "UPDATE agent_quotas SET max_memories_per_day = 3
             WHERE agent_id = ?1 AND namespace = ?2",
            rusqlite::params![ctx.agent_id, quotas::NOTIFY_AGGREGATE_NAMESPACE],
        )
        .expect("tighten aggregate");
    }
    for index in 0..3 {
        store
            .notify(&ctx, &format!("ai:d-{index}"), "t", "p", None, None, None)
            .await
            .expect("under the sender ceiling");
    }
    let err = store
        .notify(&ctx, "ai:d-3", "t", "p", None, None, None)
        .await
        .expect_err("4th distinct recipient refused");
    assert!(matches!(
        err,
        StoreError::QuotaExceeded { ref namespace, .. }
            if namespace == quotas::NOTIFY_AGGREGATE_NAMESPACE
    ));
    let conn = store.state.lock().await;
    let rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = '_inbox/ai:d-3'",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(rows, 0, "refused notify must not materialise");
    let agg = quotas::peek_status(&conn, &ctx.agent_id, quotas::NOTIFY_AGGREGATE_NAMESPACE)
        .expect("aggregate status");
    assert_eq!(agg.current_memories_today, 3);
}

#[tokio::test]
async fn consolidate_round_trips_two_sources() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    // Seed two memories that the consolidate path will merge.
    let a = test_memory("consolidate-source-a", "content a one two three four");
    let b = test_memory("consolidate-source-b", "content b one two three four");
    let a_id = store.store(&ctx, &a).await.expect("store a");
    let b_id = store.store(&ctx, &b).await.expect("store b");
    // The legacy db::consolidate accepts the call against the live
    // ids and produces a new memory id; the adapter simply forwards.
    let consolidated_id = store
        .consolidate(
            &ctx,
            &[a_id, b_id],
            "merged-title",
            "merged summary content for the consolidator",
            "sal-test",
            &Tier::Mid,
            "consolidate-test",
            "alice",
        )
        .await
        .expect("consolidate two sources");
    // The resulting memory must be retrievable.
    let mem = store
        .get(&ctx, &consolidated_id)
        .await
        .expect("get consolidated");
    assert_eq!(mem.title, "merged-title");
}

#[tokio::test]
async fn begin_transaction_stays_unsupported_1643() {
    // #1643 — the no-op SqliteTransaction placeholder is deleted;
    // pin that begin_transaction fails LOUDLY (Unsupported) until
    // a real implementation lands, so no caller can ever hold a
    // transaction handle that doesn't transact.
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let store = SqliteStore::open(tmp.path()).expect("open");
    let ctx = CallerContext::for_agent("alice");
    let err = match store.begin_transaction(&ctx).await {
        Ok(_) => panic!("begin_transaction must be unsupported"),
        Err(e) => e,
    };
    assert!(
        matches!(err, StoreError::UnsupportedCapability { .. }),
        "got: {err:?}"
    );
}

#[tokio::test]
async fn store_path_accessor_returns_open_path() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let path = tmp.path().to_path_buf();
    let store = SqliteStore::open(&path).expect("open");
    assert_eq!(store.path(), path.as_path());
}

#[tokio::test]
async fn pending_decide_false_when_no_row_matches() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let res = store
        .pending_decide(&ctx, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", true, "alice")
        .await
        .expect("pending_decide miss");
    assert!(!res, "pending_decide must return false for unknown id");
}

#[tokio::test]
async fn get_pending_returns_none_for_unknown() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let row = store
        .get_pending(&ctx, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
        .await
        .expect("get_pending miss");
    assert!(row.is_none());
}

// ===== v0.7.0 ARCH-2 followup (FX-C2-batch3) — trait unit tests ======
//
// Each new trait method gets a happy-path test + an empty/edge-case
// test. Postgres-side parity tests live under the
// `sqlite_postgres_parity` module gated on
// `AI_MEMORY_TEST_POSTGRES_URL`.

#[tokio::test]
async fn list_namespaces_groups_and_orders_by_count() {
    // FX-C2-batch3 — `list_namespaces` returns `(namespace, count)`
    // rows sorted by count desc with deterministic alphabetic
    // tie-break, mirroring `db::list_namespaces`.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    for (ns, n) in &[("alpha", 3usize), ("beta", 1usize), ("gamma", 2usize)] {
        for i in 0..*n {
            let mut m = test_memory(&format!("{ns}-{i}"), "content body for the namespace probe");
            m.namespace = (*ns).to_string();
            store.store(&ctx, &m).await.expect("store");
        }
    }
    let rows = store.list_namespaces().await.expect("list_namespaces");
    let alpha = rows.iter().find(|r| r.namespace == "alpha").expect("alpha");
    let beta = rows.iter().find(|r| r.namespace == "beta").expect("beta");
    let gamma = rows.iter().find(|r| r.namespace == "gamma").expect("gamma");
    assert_eq!(alpha.count, 3);
    assert_eq!(beta.count, 1);
    assert_eq!(gamma.count, 2);
    // Densest namespace surfaces first.
    let alpha_pos = rows
        .iter()
        .position(|r| r.namespace == "alpha")
        .expect("alpha pos");
    let beta_pos = rows
        .iter()
        .position(|r| r.namespace == "beta")
        .expect("beta pos");
    assert!(
        alpha_pos < beta_pos,
        "expected alpha (count=3) before beta (count=1)"
    );
}

#[tokio::test]
async fn list_namespaces_empty_store_returns_empty_vec() {
    let store = fresh_store();
    let rows = store
        .list_namespaces()
        .await
        .expect("list_namespaces on empty store");
    assert!(rows.is_empty(), "empty store must yield empty vec");
}

#[tokio::test]
async fn get_taxonomy_assembles_hierarchical_tree() {
    // FX-C2-batch3 — `get_taxonomy` projects a hierarchical tree
    // whose ancestor `subtree_count`s sum every descendant's count.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    for (ns, n) in &[
        ("alphaone", 1usize),
        ("alphaone/team", 2usize),
        ("alphaone/team/secrets", 1usize),
    ] {
        for i in 0..*n {
            let mut m = test_memory(&format!("{ns}-{i}"), "taxonomy fixture body content");
            m.namespace = (*ns).to_string();
            store.store(&ctx, &m).await.expect("store");
        }
    }
    let tax = store
        .get_taxonomy(Some("alphaone"), 8, 100)
        .await
        .expect("get_taxonomy");
    // 1 (alphaone) + 2 (alphaone/team) + 1 (alphaone/team/secrets) = 4
    assert_eq!(tax.total_count, 4, "total prefix count");
    assert_eq!(tax.tree.namespace, "alphaone");
    assert_eq!(tax.tree.subtree_count, 4);
    assert!(!tax.truncated);
}

#[tokio::test]
async fn get_taxonomy_empty_prefix_yields_empty_total() {
    let store = fresh_store();
    let tax = store
        .get_taxonomy(Some("nonexistent"), 8, 100)
        .await
        .expect("get_taxonomy");
    assert_eq!(tax.total_count, 0);
    assert!(tax.tree.children.is_empty());
}

#[tokio::test]
async fn list_agents_roundtrip_through_register() {
    // FX-C2-batch3 — `list_agents` enumerates the `_agents`
    // namespace and parses the metadata blob into the
    // `AgentRegistration` shape.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("daemon");
    let agent = AgentRegistration {
        agent_id: "ai:tester@host".to_string(),
        agent_type: "test".to_string(),
        capabilities: vec!["recall".to_string(), "store".to_string()],
        registered_at: String::new(),
        last_seen_at: String::new(),
    };
    store
        .register_agent(&ctx, &agent)
        .await
        .expect("register_agent");
    let listed = store
        .list_agents()
        .await
        .expect(crate::models::mcp_site_labels::LIST_AGENTS);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].agent_id, "ai:tester@host");
    assert_eq!(listed[0].agent_type, "test");
    assert!(listed[0].capabilities.contains(&"recall".to_string()));
    assert!(!listed[0].registered_at.is_empty());
}

#[tokio::test]
async fn list_agents_empty_store_returns_empty_vec() {
    let store = fresh_store();
    let listed = store
        .list_agents()
        .await
        .expect(crate::models::mcp_site_labels::LIST_AGENTS);
    assert!(listed.is_empty());
}

#[tokio::test]
async fn list_pending_actions_filters_by_status() {
    // FX-C2-batch3 — status filter passes through verbatim.
    use crate::models::GovernedAction;
    let store = fresh_store();
    {
        let conn = store.state.lock().await;
        db::queue_pending_action(
            &conn,
            GovernedAction::Store,
            "ns",
            None,
            "alice",
            &serde_json::json!({"title":"t","content":"c"}),
        )
        .expect("queue 1");
        db::queue_pending_action(
            &conn,
            GovernedAction::Store,
            "ns",
            None,
            "bob",
            &serde_json::json!({"title":"t2","content":"c2"}),
        )
        .expect("queue 2");
    }
    let all = store
        .list_pending_actions(None, 100)
        .await
        .expect("list all");
    assert_eq!(all.len(), 2);
    let pending = store
        .list_pending_actions(Some("pending"), 100)
        .await
        .expect("list pending");
    assert_eq!(pending.len(), 2, "both rows start pending");
    let approved = store
        .list_pending_actions(Some("approved"), 100)
        .await
        .expect("list approved");
    assert!(approved.is_empty(), "no approved rows yet");
}

#[tokio::test]
async fn entity_get_by_alias_resolves_canonical_record() {
    // FX-C2-batch3 — `entity_get_by_alias` returns the canonical
    // entity record (entity_id + canonical_name + namespace +
    // alias set).
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    // Stamp the metadata so the entity passes the kind=entity
    // CHECK in `db::entity_get_by_alias`.
    let mut m = test_memory("alphaone-co", "company entity row body fixture");
    m.namespace = "alphaone".to_string();
    m.metadata = serde_json::json!({
        "kind": "entity",
        "agent_id": "alice",
    });
    let id = store.store(&ctx, &m).await.expect("store");
    {
        let conn = store.state.lock().await;
        // SQLite `entity_aliases` table shape is
        // (entity_id, alias, created_at); namespace comes from the
        // JOIN with memories.
        conn.execute(
            "INSERT INTO entity_aliases (entity_id, alias, created_at) VALUES (?1, ?2, ?3)",
            rusqlite::params![&id, "AlphaOne", chrono::Utc::now().to_rfc3339()],
        )
        .expect("insert alias");
    }
    let rec = store
        .entity_get_by_alias("AlphaOne", Some("alphaone"))
        .await
        .expect("entity_get_by_alias");
    let rec = rec.expect("entity must resolve");
    assert_eq!(rec.entity_id, id);
    assert_eq!(rec.canonical_name, "alphaone-co");
    assert_eq!(rec.namespace, "alphaone");
    assert!(rec.aliases.iter().any(|a| a == "AlphaOne"));
}

#[tokio::test]
async fn entity_get_by_alias_returns_none_for_unknown() {
    let store = fresh_store();
    let rec = store
        .entity_get_by_alias("never-registered", None)
        .await
        .expect("entity_get_by_alias miss");
    assert!(rec.is_none());
}

#[tokio::test]
async fn entity_get_by_alias_empty_alias_returns_none() {
    // Empty / whitespace-only alias is rejected at the storage
    // layer — verify the SAL preserves the contract.
    let store = fresh_store();
    let rec = store
        .entity_get_by_alias("   ", None)
        .await
        .expect("entity_get_by_alias whitespace");
    assert!(rec.is_none());
}

#[tokio::test]
async fn health_check_returns_true_on_open_store() {
    let store = fresh_store();
    let ok = store.health_check().await.expect("health_check");
    assert!(ok);
}

#[tokio::test]
async fn stats_projects_full_shape() {
    // FX-C2-batch3 — `stats` projects total, per-tier, per-namespace,
    // expiring_soon, links_count, db_size_bytes for the open store.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    for i in 0..3 {
        let mut m = test_memory(
            &format!("title-{i}"),
            "stats fixture body content adequate length",
        );
        m.namespace = "alphaone".to_string();
        store.store(&ctx, &m).await.expect("store");
    }
    let s = store.stats().await.expect("stats");
    assert_eq!(s.total, 3);
    // by_namespace must include alphaone with count=3
    let alpha = s
        .by_namespace
        .iter()
        .find(|r| r.namespace == "alphaone")
        .expect("alphaone in stats.by_namespace");
    assert_eq!(alpha.count, 3);
    // db_size_bytes is best-effort — fresh DB is non-zero
    // (rusqlite at least writes the page header).
    assert!(s.db_size_bytes > 0, "expected non-zero db file size");
}

// ------------------------------------------------------------------
// FX-C2 batch-4 — parity tests for the new trait methods.
// ------------------------------------------------------------------

#[tokio::test]
async fn update_embedding_persists_via_set_embedding() {
    // FX-C2-batch4 — `SqliteStore::update_embedding` overrides the
    // default no-op and delegates to `db::set_embedding` so the
    // create.rs:475 embedding write is now SAL-routable.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mem = test_memory("with-embed", "embedding-fixture body content");
    let id = store.store(&ctx, &mem).await.expect("store");
    // Use a 4-d vector to keep the test cheap. The dim-mismatch
    // check inside `db::set_embedding` is keyed off the namespace's
    // first established dim, so a fresh store accepts any dim.
    let vec = vec![0.1_f32, 0.2, 0.3, 0.4];
    store
        .update_embedding(
            &ctx,
            &id,
            Some(&vec),
            &crate::embeddings::embedding_space_fingerprint("test-space"),
        )
        .await
        .expect("update_embedding");
    // Verify by re-reading the column. We deliberately read via
    // the lock since the SAL doesn't expose a `get_embedding`
    // surface yet (recall_hybrid is the consumer).
    let conn = store.state.lock().await;
    let blob: Vec<u8> = conn
        .query_row(
            "SELECT embedding FROM memories WHERE id = ?1",
            rusqlite::params![&id],
            |r| r.get(0),
        )
        .expect("read embedding");
    assert!(!blob.is_empty(), "embedding blob should be populated");
}

#[tokio::test]
async fn find_by_title_namespace_resolves_id() {
    // FX-C2-batch4 — `find_by_title_namespace` returns the live
    // row's id when `(title, namespace)` matches.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mem = test_memory("conflict-target", "find_by_title body");
    let id = store.store(&ctx, &mem).await.expect("store");
    let found = store
        .find_by_title_namespace(&mem.title, &mem.namespace, None)
        .await
        .expect("find_by_title_namespace");
    assert_eq!(found.as_deref(), Some(id.as_str()));
}

#[tokio::test]
async fn find_by_title_namespace_returns_none_for_unknown() {
    let store = fresh_store();
    let found = store
        .find_by_title_namespace("never-stored", "alphaone", None)
        .await
        .expect("find_by_title_namespace miss");
    assert!(found.is_none());
}

#[tokio::test]
async fn next_versioned_title_first_use_returns_base() {
    // FX-C2-batch4 — on a fresh store the base title is free.
    let store = fresh_store();
    let picked = store
        .next_versioned_title("My Title", "alphaone")
        .await
        .expect("next_versioned_title");
    assert_eq!(picked, "My Title");
}

#[tokio::test]
async fn next_versioned_title_appends_suffix_on_collision() {
    // FX-C2-batch4 — when the base title is taken, append `(2)`.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mut mem = test_memory("dup-title", "versioned body content");
    mem.namespace = "alphaone".to_string();
    store.store(&ctx, &mem).await.expect("store");
    let picked = store
        .next_versioned_title("dup-title", "alphaone")
        .await
        .expect("next_versioned_title");
    assert_eq!(picked, "dup-title (2)");
}

#[tokio::test]
async fn find_contradictions_returns_fts_matches() {
    // FX-C2-batch4 — `find_contradictions` returns FTS-similar
    // candidates in the same namespace.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mut a = test_memory("rust language semantics", "rust language safety guarantees");
    a.namespace = "alphaone".to_string();
    let mut b = test_memory(
        "completely unrelated cookbook",
        "fish stew recipe and instructions",
    );
    b.namespace = "alphaone".to_string();
    store.store(&ctx, &a).await.expect("store a");
    store.store(&ctx, &b).await.expect("store b");
    let hits = store
        .find_contradictions("rust language", "alphaone")
        .await
        .expect("find_contradictions");
    // The FTS5 match query must surface the "rust language" memory;
    // the recipe row should NOT trigger an FTS hit.
    assert!(
        hits.iter().any(|m| m.title.contains("rust language")),
        "FTS match should surface the rust-language row"
    );
    assert!(
        !hits.iter().any(|m| m.title.contains("cookbook")),
        "unrelated row must not appear"
    );
}

#[tokio::test]
async fn invalidate_link_marks_found_with_previous_value() {
    // FX-C2-batch4 — `invalidate_link` sets `valid_until` on the
    // matching `(source, target, relation)` triple and surfaces
    // `previous_valid_until` (None on first invalidation).
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let src = test_memory("src-row", "source memory body content");
    let dst = test_memory("dst-row", "destination memory body content");
    let src_id = store.store(&ctx, &src).await.expect("store src");
    let dst_id = store.store(&ctx, &dst).await.expect("store dst");
    let link = crate::models::MemoryLink {
        source_id: src_id.clone(),
        target_id: dst_id.clone(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    store.link(&ctx, &link).await.expect("create link");
    let row = store
        .invalidate_link(
            &src_id,
            &dst_id,
            "related_to",
            Some("2030-01-01T00:00:00Z"),
            None,
        )
        .await
        .expect("invalidate_link");
    assert!(row.found, "link must be marked found");
    assert_eq!(row.valid_until, "2030-01-01T00:00:00Z");
    assert!(row.previous_valid_until.is_none(), "no prior invalidation");
}

#[tokio::test]
async fn invalidate_link_returns_not_found_for_unknown_triple() {
    // FX-C2-batch4 — non-existent triple surfaces `found = false`,
    // not an error.
    let store = fresh_store();
    let row = store
        .invalidate_link("nope-src", "nope-dst", "related_to", None, None)
        .await
        .expect("invalidate_link miss");
    assert!(!row.found);
    assert!(row.valid_until.is_empty());
}

#[tokio::test]
async fn check_duplicate_with_text_exact_content_hash_short_circuits() {
    // FX-C2-batch4 — phase 1 SHA-256 short-circuit returns
    // `similarity=1.0` when `format!("{title} {content}")` is
    // byte-equal to an existing row's text.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mut mem = test_memory("dup-test-title", "dup-test body content");
    mem.namespace = "alphaone".to_string();
    store.store(&ctx, &mem).await.expect("store");
    let query_text = format!("{} {}", mem.title, mem.content);
    // Empty embedding is fine — phase 1 (hash) doesn't need it.
    let check = store
        .check_duplicate_with_text(&[], &query_text, Some("alphaone"), 0.8)
        .await
        .expect("check_duplicate_with_text");
    assert!(check.is_duplicate);
    let n = check.nearest.expect("nearest must be populated on dup");
    assert!((n.similarity - 1.0).abs() < f32::EPSILON);
}

#[tokio::test]
async fn check_duplicate_with_text_no_match_returns_false() {
    // FX-C2-batch4 — empty candidate pool surfaces non-dup with
    // candidates_scanned=0.
    let store = fresh_store();
    let check = store
        .check_duplicate_with_text(&[], "no-match text", Some("alphaone"), 0.8)
        .await
        .expect("check_duplicate_with_text empty");
    assert!(!check.is_duplicate);
    assert_eq!(check.candidates_scanned, 0);
}

// ------------------------------------------------------------------
// FX-C2-batch5 — parity tests for the final 6 trait methods.
// ------------------------------------------------------------------

#[tokio::test]
async fn fx_c2_batch5_decide_pending_action_alias_matches_pending_decide() {
    // The `decide_pending_action` trait method is a nominal alias
    // for `pending_decide`; the two surfaces must produce
    // identical results.
    use crate::models::GovernedAction;
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let pid = {
        let conn = store.state.lock().await;
        db::queue_pending_action(
            &conn,
            GovernedAction::Store,
            "ns-decide-alias",
            None,
            "alice",
            &serde_json::json!({"title":"t","content":"c"}),
        )
        .expect("queue")
    };
    let result = store
        .decide_pending_action(&ctx, &pid, true, "alice")
        .await
        .expect("decide_pending_action");
    assert!(result, "first decide must transition the row");
    let second = store
        .decide_pending_action(&ctx, &pid, true, "alice")
        .await
        .expect("decide_pending_action second");
    assert!(!second, "already-decided rows must be no-op");
}
