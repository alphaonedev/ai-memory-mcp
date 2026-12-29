// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Fix-round 4 — postgres SAL upsert / federation parity regressions
//! (#1629 / #1631 / #1632-pg-twin).
//!
//! Live-postgres gated tests following the skip-if-env-unset pattern of
//! `tests/pg_fix3_parity_tests.rs` / `tests/store_parity_gaps.rs`:
//! every postgres test self-skips with an eprintln when
//! `AI_MEMORY_TEST_POSTGRES_URL` is unset so a plain `cargo test` stays
//! green on nodes without postgres routing, and RUNS the real
//! assertions when the env var points at a live schema. The sqlite
//! `insert_if_newer` version pin runs unconditionally.
//!
//! ## How to run
//!
//! ```sh
//! AI_MEMORY_TEST_POSTGRES_URL=postgres://user:pwd@host:5432/db \
//!   cargo test --features sal,sal-postgres --test pg_fix4_parity_tests
//! ```

// consolidated: promoted inner attribute to parent module

use ai_memory::models::{Citation, ConfidenceSource, Memory, Tier};
use ai_memory::store::CallerContext;
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{MemoryStoreCore, MemoryStoreFederation};

async fn live_pg() -> Option<PostgresStore> {
    let url = std::env::var("AI_MEMORY_TEST_POSTGRES_URL").ok()?;
    match PostgresStore::connect(&url).await {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("skip: PostgresStore::connect failed: {e}");
            None
        }
    }
}

/// Memory builder stamped with `metadata.agent_id = owner` so the SAL
/// #1412 caller-owns gates pass for a `CallerContext::for_agent` built
/// from the same owner.
fn sample_memory(id: &str, namespace: &str, title: &str, tier: Tier, owner: &str) -> Memory {
    Memory {
        id: id.to_string(),
        tier,
        namespace: namespace.to_string(),
        title: title.to_string(),
        content: "fix4 parity test content".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 0.8,
        source: "test".to_string(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({ "agent_id": owner }),
        version: 1,
        ..Memory::default()
    }
}

fn sample_citation() -> Citation {
    Citation {
        uri: "https://example.com/evidence".to_string(),
        accessed_at: chrono::Utc::now().to_rfc3339(),
        hash: None,
        span: None,
    }
}

/// #1629 — the pg `(title, namespace)` upsert merge MUST follow the
/// sqlite `storage::insert` ON CONFLICT arms: a re-store of the same
/// `(title, namespace)` WITHOUT citations / confidence provenance /
/// with a lower priority must NOT wipe the stored provenance or
/// downgrade priority/confidence, MUST keep `entity_id` sticky, MUST
/// follow the incoming `source`, and (#1632 pg twin) MUST bump the
/// Gap-1 optimistic-concurrency `version` counter.
#[tokio::test]
async fn live_upsert_merge_preserves_provenance_1629() {
    let Some(pg) = live_pg().await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let owner = "fix4-1629-owner";
    let ctx = CallerContext::for_agent(owner);
    let run = uuid::Uuid::new_v4().simple().to_string();
    let ns = format!("fix4-1629-{run}");
    let title = format!("fix4-1629-title-{run}");

    // First write: rich provenance.
    let mut first = sample_memory(&format!("fix4-1629-a-{run}"), &ns, &title, Tier::Mid, owner);
    first.priority = 8;
    first.confidence = 0.9;
    first.citations = vec![sample_citation()];
    first.confidence_source = ConfidenceSource::AutoDerived;
    first.entity_id = Some("ent-1629".to_string());
    let id1 = pg.store(&ctx, &first).await.expect("store first");

    let stored1 = pg.get(&ctx, &id1).await.expect("get first");
    assert_eq!(stored1.version, 1, "fresh insert lands at version=1");

    // Second write: same (title, namespace), no provenance, lower
    // priority/confidence, different source + id.
    let mut second = sample_memory(&format!("fix4-1629-b-{run}"), &ns, &title, Tier::Mid, owner);
    second.priority = 3;
    second.confidence = 0.5;
    second.citations = Vec::new();
    second.confidence_source = ConfidenceSource::CallerProvided;
    second.entity_id = None;
    second.source = "import".to_string();
    second.content = "re-stored body".to_string();
    let id2 = pg.store(&ctx, &second).await.expect("store second (merge)");
    assert_eq!(
        id1, id2,
        "(title, namespace) collision merges onto the existing row"
    );

    let merged = pg.get(&ctx, &id1).await.expect("get merged");
    // Content follows the incoming row.
    assert_eq!(merged.content, "re-stored body");
    // #1629(1) — citations preserved when the incoming array is empty.
    assert_eq!(
        merged.citations.len(),
        1,
        "empty incoming citations must preserve the stored evidence"
    );
    assert_eq!(
        merged.citations.first().map(|c| c.uri.as_str()),
        Some("https://example.com/evidence"),
        "citations URI preserved across merge"
    );
    // #1629(2) — caller_provided default keeps the stored signal.
    assert_eq!(
        merged.confidence_source,
        ConfidenceSource::AutoDerived,
        "caller_provided re-store must not wipe the derived provenance"
    );
    // #1629(3) — MAX-merge: no downgrade.
    assert_eq!(merged.priority, 8, "priority must not downgrade on merge");
    assert!(
        (merged.confidence - 0.9).abs() < 1e-9,
        "confidence must not downgrade on merge (got {})",
        merged.confidence
    );
    // #1629(4) — source follows the incoming row (sqlite parity).
    assert_eq!(merged.source, "import");
    // #1629(7) — entity_id sticky: old wins.
    assert_eq!(merged.entity_id.as_deref(), Some("ent-1629"));
    // #1632 pg twin — upsert-merge bumps the version counter.
    assert_eq!(merged.version, 2, "#1632: upsert-merge must bump version");
}

/// #1631 — pg `apply_remote_memory` MUST converge with the sqlite
/// `insert_if_newer` total order: when two peers write the same
/// `(title, namespace)` with IDENTICAL `updated_at` but different
/// ids + content, the max-id content wins on every receiver,
/// regardless of arrival order.
#[tokio::test]
async fn live_federation_equal_timestamp_tiebreak_1631() {
    let Some(pg) = live_pg().await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let owner = "fix4-1631-owner";
    let ctx = CallerContext::for_agent(owner);
    let run = uuid::Uuid::new_v4().simple().to_string();
    let ns = format!("fix4-1631-{run}");
    let ts = chrono::Utc::now().to_rfc3339();

    // Case A: low id arrives first, high id second → high id content wins.
    let title_a = format!("fix4-1631-a-{run}");
    let mut low = sample_memory(
        &format!("a-fix4-1631-{run}"),
        &ns,
        &title_a,
        Tier::Mid,
        owner,
    );
    low.created_at.clone_from(&ts);
    low.updated_at.clone_from(&ts);
    low.content = "from-low-id".to_string();
    let mut high = low.clone();
    high.id = format!("z-fix4-1631-{run}");
    high.content = "from-high-id".to_string();

    let row_id = pg.apply_remote_memory(&ctx, &low).await.expect("apply low");
    pg.apply_remote_memory(&ctx, &high)
        .await
        .expect("apply high");
    let merged = pg.get(&ctx, &row_id).await.expect("get merged A");
    assert_eq!(
        merged.content, "from-high-id",
        "equal updated_at: the max-id write must win (sqlite total-order parity)"
    );

    // Case B: high id arrives first, low id second → high id content stays.
    let title_b = format!("fix4-1631-b-{run}");
    let mut high_b = sample_memory(
        &format!("z-fix4-1631b-{run}"),
        &ns,
        &title_b,
        Tier::Mid,
        owner,
    );
    high_b.created_at.clone_from(&ts);
    high_b.updated_at.clone_from(&ts);
    high_b.content = "from-high-id".to_string();
    let mut low_b = high_b.clone();
    low_b.id = format!("a-fix4-1631b-{run}");
    low_b.content = "from-low-id".to_string();

    let row_id_b = pg
        .apply_remote_memory(&ctx, &high_b)
        .await
        .expect("apply high b");
    pg.apply_remote_memory(&ctx, &low_b)
        .await
        .expect("apply low b");
    let merged_b = pg.get(&ctx, &row_id_b).await.expect("get merged B");
    assert_eq!(
        merged_b.content, "from-high-id",
        "equal updated_at: a lower-id late arrival must NOT overwrite the max-id winner"
    );
}

/// #1631(7) — the sqlite federation receive path (`db::insert_if_newer`)
/// MUST persist the remote row's `version` (the #1029 decide-once
/// contract: version IS replicated state, merged via MAX(local,
/// remote)). Pre-#1631 the column was absent from the bind list so a
/// remote row with version=7 landed at the SQL DEFAULT 1.
#[test]
fn sqlite_insert_if_newer_persists_remote_version_1631() {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("open sqlite");
    let mut mem = sample_memory(
        "sq-1631-a",
        "fix4-1631-sq",
        "sq-1631-title",
        Tier::Long,
        "sq-owner",
    );
    mem.version = 7;
    let id = ai_memory::db::insert_if_newer(&conn, &mem).expect("insert_if_newer fresh");
    let v: i64 = conn
        .query_row("SELECT version FROM memories WHERE id = ?1", [&id], |r| {
            r.get(0)
        })
        .expect("read version");
    assert_eq!(
        v, 7,
        "#1631: a remote row with version=7 must land version=7"
    );

    // MAX-merge: a stale remote version must not roll the local back.
    conn.execute("UPDATE memories SET version = 9 WHERE id = ?1", [&id])
        .expect("bump local version");
    let mut stale = mem.clone();
    stale.id = "sq-1631-b".to_string();
    stale.version = 2;
    stale.updated_at = chrono::Utc::now().to_rfc3339();
    stale.content = "newer content, stale version".to_string();
    let merged_id = ai_memory::db::insert_if_newer(&conn, &stale).expect("insert_if_newer merge");
    assert_eq!(merged_id, id);
    let v2: i64 = conn
        .query_row("SELECT version FROM memories WHERE id = ?1", [&id], |r| {
            r.get(0)
        })
        .expect("read merged version");
    // #4216: GREATEST(9, 2) = 9 (no rollback, #1631) and the merge replaced the
    // content (a user-data change), so the version moves one past it.
    assert_eq!(
        v2, 10,
        "#1631/#4216: version merges via GREATEST(local, remote) + 1 for a data change — no rollback"
    );
}

/// `#10816` Track B — live PostgreSQL 19 parity proof for
/// `PostgresStore::resolve_link_atomic`:
/// - `ResolveMode::Demote` atomically inserts `supersedes`, demotes loser
///   (`priority = 1, confidence = 0.1`, bumps `version`), and refreshes winner TTL.
/// - `ResolveMode::Archive` atomically snapshots `memory_links` into
///   `archived_memory_links` and deletes the live loser row.
/// - Cross-owner and forensic (`quarantined`) endpoints fail closed without
///   mutating the loser.
#[tokio::test]
async fn pg_resolve_link_atomic_demote_archive_and_guards_10816() {
    let Some(store) = live_pg().await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let ns = format!("resolve-10816-{}", uuid::Uuid::new_v4());
    let alice = CallerContext::for_agent("alice-10816");
    let bob = CallerContext::for_agent("bob-10816");

    // 1. Demote mode parity
    let w_dem = format!("w-dem-{}", uuid::Uuid::new_v4());
    let l_dem = format!("l-dem-{}", uuid::Uuid::new_v4());
    store
        .store(
            &alice,
            &sample_memory(&w_dem, &ns, "winner-dem", Tier::Mid, "alice-10816"),
        )
        .await
        .expect("store w_dem");
    store
        .store(
            &alice,
            &sample_memory(&l_dem, &ns, "loser-dem", Tier::Mid, "alice-10816"),
        )
        .await
        .expect("store l_dem");

    let dem = store
        .resolve_link_atomic(
            &alice,
            &w_dem,
            &l_dem,
            ai_memory::models::ResolveMode::Demote,
            None,
            ai_memory::models::SHORT_TTL_EXTEND_SECS,
            ai_memory::models::MID_TTL_EXTEND_SECS,
        )
        .await
        .expect("pg resolve demote succeeds");
    assert!(dem.loser_demoted);
    assert!(!dem.loser_archived);
    let loser_after = store.get(&alice, &l_dem).await.expect("get demoted loser");
    assert_eq!(loser_after.priority, 1);
    assert!((loser_after.confidence - 0.1).abs() < 1e-9);
    assert!(
        loser_after.version >= 2,
        "pg demote must bump optimistic-concurrency version"
    );
    let links = store.get_links(&w_dem).await.expect("get winner links");
    assert!(
        links.iter().any(|l| {
            l.source_id == w_dem
                && l.target_id == l_dem
                && l.relation == ai_memory::models::MemoryLinkRelation::Supersedes
        }),
        "winner supersedes loser link must be persisted"
    );

    // 2. Archive mode parity (preserves edges in archived_memory_links & deletes live loser)
    let w_arch = format!("w-arch-{}", uuid::Uuid::new_v4());
    let l_arch = format!("l-arch-{}", uuid::Uuid::new_v4());
    store
        .store(
            &alice,
            &sample_memory(&w_arch, &ns, "winner-arch", Tier::Long, "alice-10816"),
        )
        .await
        .expect("store w_arch");
    store
        .store(
            &alice,
            &sample_memory(&l_arch, &ns, "loser-arch", Tier::Long, "alice-10816"),
        )
        .await
        .expect("store l_arch");

    let arch = store
        .resolve_link_atomic(
            &alice,
            &w_arch,
            &l_arch,
            ai_memory::models::ResolveMode::Archive,
            None,
            ai_memory::models::SHORT_TTL_EXTEND_SECS,
            ai_memory::models::MID_TTL_EXTEND_SECS,
        )
        .await
        .expect("pg resolve archive succeeds");
    assert!(!arch.loser_demoted);
    assert!(arch.loser_archived);
    assert!(
        store.get(&alice, &l_arch).await.is_err(),
        "archived loser must be absent from live memories"
    );
    let archived_edges: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM archived_memory_links WHERE source_id = $1 AND target_id = $2",
    )
    .bind(&w_arch)
    .bind(&l_arch)
    .fetch_one(store.pool())
    .await
    .expect("query archived_memory_links");
    assert!(
        archived_edges >= 1,
        "Archive mode must snapshot supersedes edge into archived_memory_links"
    );

    // 3. Cross-owner fail-closed guard
    let l_bob = format!("l-bob-{}", uuid::Uuid::new_v4());
    store
        .store(
            &bob,
            &sample_memory(&l_bob, &ns, "loser-bob", Tier::Mid, "bob-10816"),
        )
        .await
        .expect("store l_bob");
    assert!(
        store
            .resolve_link_atomic(
                &alice,
                &w_dem,
                &l_bob,
                ai_memory::models::ResolveMode::Demote,
                None,
                ai_memory::models::SHORT_TTL_EXTEND_SECS,
                ai_memory::models::MID_TTL_EXTEND_SECS,
            )
            .await
            .is_err(),
        "cross-owner resolve must fail closed on PG"
    );
    assert_eq!(
        store.get(&bob, &l_bob).await.expect("get l_bob").priority,
        5,
        "refused cross-owner resolve must not mutate loser"
    );

    // 4. Forensic lifecycle guard (quarantined endpoint refused)
    let l_quar = format!("l-quar-{}", uuid::Uuid::new_v4());
    store
        .store(
            &alice,
            &sample_memory(&l_quar, &ns, "loser-quar", Tier::Long, "alice-10816"),
        )
        .await
        .expect("store l_quar");
    sqlx::query("UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = $1")
        .bind(&l_quar)
        .execute(store.pool())
        .await
        .expect("quarantine l_quar");
    assert!(
        store
            .resolve_link_atomic(
                &alice,
                &w_dem,
                &l_quar,
                ai_memory::models::ResolveMode::Demote,
                None,
                ai_memory::models::SHORT_TTL_EXTEND_SECS,
                ai_memory::models::MID_TTL_EXTEND_SECS,
            )
            .await
            .is_err(),
        "quarantined loser must fail closed on PG"
    );

    // Cleanup test namespace rows
    let _ = sqlx::query("DELETE FROM archived_memory_links WHERE source_id = $1 OR target_id = $2")
        .bind(&w_arch)
        .bind(&l_arch)
        .execute(store.pool())
        .await;
    let _ = sqlx::query("DELETE FROM archived_memories WHERE namespace = $1")
        .bind(&ns)
        .execute(store.pool())
        .await;
    let _ = sqlx::query("DELETE FROM memories WHERE namespace = $1")
        .bind(&ns)
        .execute(store.pool())
        .await;
}
