// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Issue #2514 — live PostgreSQL 19 regression twins of the SQLite `fbl20_*`
//! federation expiry lattice-join tests (`tests/it_sqlite_core/storage_chain_fbl.rs`).
//!
//! Verifies that `PostgresStore::apply_remote_memory`'s `GREATEST` expiry merge
//! (`crates/ai-memory-store-postgres/src/postgres/federation_ops.rs`) never lets
//! a stale or winning peer shorten a later local `expires_at` (the #1596/#2335
//! extension-floor lattice join), always extends local expiry when a peer
//! carries a later expiry, and clears `expires_at` to `NULL` whenever either
//! side is `Tier::Long`.
//!
//! R-203: reverting `GREATEST(...)` in `apply_remote_memory` to bare
//! `COALESCE(EXCLUDED.expires_at, memories.expires_at)` turns these tests red.

use ai_memory::models::{Memory, Tier};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, MemoryStoreCore, MemoryStoreFederation};

const OWNER_AGENT: &str = "pg-2514-owner";
const DAYS_EXTENDED: i64 = 7;
const DAYS_LATER_PEER: i64 = 3;
const DAYS_SHORTER_WINNING_PEER: i64 = 1;
const HOURS_LOCAL_SHORT: i64 = 2;
const HOURS_STALE_LOSER_OFFSET: i64 = 2;
const HOURS_STALE_LOSER_EXPIRY: i64 = 1;
const HOURS_LOCAL_OLDER_OFFSET: i64 = 1;
const HOURS_STALE_EXTEND_OFFSET: i64 = 3;

fn pg_url() -> Option<String> {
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

async fn live_pg() -> Option<PostgresStore> {
    let url = pg_url()?;
    Some(
        PostgresStore::connect(&url)
            .await
            .expect("PostgresStore::connect failed for #2514"),
    )
}

fn fed_mem(
    id: &str,
    namespace: &str,
    title: &str,
    content: &str,
    tier: Tier,
    updated_at: &str,
    expires_at: Option<&str>,
) -> Memory {
    Memory {
        id: id.to_string(),
        tier,
        namespace: namespace.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        created_at: updated_at.to_string(),
        updated_at: updated_at.to_string(),
        expires_at: expires_at.map(str::to_string),
        metadata: serde_json::json!({ "agent_id": OWNER_AGENT }),
        version: 1,
        ..Memory::default()
    }
}

fn parse_micros(rfc3339: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(rfc3339)
        .expect("expires_at must be valid RFC 3339")
        .timestamp_micros()
}

/// Mirror of `fbl20_stale_loser_push_cannot_shorten_local_expiry`:
/// a stale losing peer (older `updated_at`) with a much shorter expiry must
/// never shorten the local row's `expires_at` on PostgreSQL.
#[tokio::test]
async fn pg_fbl20_stale_loser_push_cannot_shorten_local_expiry_2514() {
    let Some(pg) = live_pg().await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let ctx = CallerContext::for_agent(OWNER_AGENT);
    let run = uuid::Uuid::new_v4().simple().to_string();
    let ns = format!("pg-2514-stale-{run}");
    let title = format!("fbl20-row-{run}");
    let now = chrono::Utc::now();

    let local_expiry = (now + chrono::Duration::days(DAYS_EXTENDED)).to_rfc3339();
    let local = fed_mem(
        &format!("pg-2514-local-{run}"),
        &ns,
        &title,
        "local fresher content",
        Tier::Mid,
        &now.to_rfc3339(),
        Some(&local_expiry),
    );
    let id = pg
        .apply_remote_memory(&ctx, &local)
        .await
        .expect("local apply_remote_memory");

    // Stale peer: same (title, namespace), older updated_at, much shorter expiry.
    let peer_updated = (now - chrono::Duration::hours(HOURS_STALE_LOSER_OFFSET)).to_rfc3339();
    let peer_expiry = (now + chrono::Duration::hours(HOURS_STALE_LOSER_EXPIRY)).to_rfc3339();
    let peer = fed_mem(
        &format!("pg-2514-peer-{run}"),
        &ns,
        &title,
        "stale peer content",
        Tier::Mid,
        &peer_updated,
        Some(&peer_expiry),
    );
    let merged_id = pg
        .apply_remote_memory(&ctx, &peer)
        .await
        .expect("stale peer apply_remote_memory");
    assert_eq!(merged_id, id, "(title, namespace) upsert must merge");

    let stored = pg.get(&ctx, &id).await.expect("get merged row");
    assert_eq!(
        stored.content, "local fresher content",
        "stale losing peer must not overwrite local content"
    );
    let stored_exp = stored.expires_at.as_deref().expect("expiry present");
    assert_eq!(
        parse_micros(stored_exp),
        parse_micros(&local_expiry),
        "stale losing peer must not shorten local expires_at (#1596/#2335/#2514)"
    );
}

/// Mirror of `fbl20_winning_peer_with_earlier_expiry_keeps_local_extension`:
/// even a winning peer (newer `updated_at`) carrying an earlier `expires_at`
/// must keep the local later extension floor while updating content.
#[tokio::test]
async fn pg_fbl20_winning_peer_with_earlier_expiry_keeps_local_extension_2514() {
    let Some(pg) = live_pg().await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let ctx = CallerContext::for_agent(OWNER_AGENT);
    let run = uuid::Uuid::new_v4().simple().to_string();
    let ns = format!("pg-2514-winner-{run}");
    let title = format!("fbl20-winner-{run}");
    let now = chrono::Utc::now();

    let extended = (now + chrono::Duration::days(DAYS_EXTENDED)).to_rfc3339();
    let local_updated = (now - chrono::Duration::hours(HOURS_LOCAL_OLDER_OFFSET)).to_rfc3339();
    let local = fed_mem(
        &format!("pg-2514-local-{run}"),
        &ns,
        &title,
        "older local content",
        Tier::Mid,
        &local_updated,
        Some(&extended),
    );
    let id = pg
        .apply_remote_memory(&ctx, &local)
        .await
        .expect("local apply_remote_memory");

    let peer_expiry = (now + chrono::Duration::days(DAYS_SHORTER_WINNING_PEER)).to_rfc3339();
    let peer = fed_mem(
        &format!("pg-2514-peer-{run}"),
        &ns,
        &title,
        "winning peer content",
        Tier::Mid,
        &now.to_rfc3339(),
        Some(&peer_expiry),
    );
    let merged_id = pg
        .apply_remote_memory(&ctx, &peer)
        .await
        .expect("winning peer apply_remote_memory");
    assert_eq!(merged_id, id, "(title, namespace) upsert must merge");

    let stored = pg.get(&ctx, &id).await.expect("get merged row");
    assert_eq!(
        stored.content, "winning peer content",
        "winning peer with newer updated_at must update content"
    );
    let stored_exp = stored.expires_at.as_deref().expect("expiry present");
    assert_eq!(
        parse_micros(stored_exp),
        parse_micros(&extended),
        "winning peer's earlier expiry must not roll back a local fold-extension (#2514)"
    );
}

/// Mirror of `fbl20_peer_with_later_expiry_extends_local`:
/// a peer carrying a later expiry extends the local row even when the peer
/// loses the `updated_at` content tiebreak (true CRDT lattice join).
#[tokio::test]
async fn pg_fbl20_peer_with_later_expiry_extends_local_2514() {
    let Some(pg) = live_pg().await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let ctx = CallerContext::for_agent(OWNER_AGENT);
    let run = uuid::Uuid::new_v4().simple().to_string();
    let ns = format!("pg-2514-extend-{run}");
    let title = format!("fbl20-extend-{run}");
    let now = chrono::Utc::now();

    let local_expiry = (now + chrono::Duration::hours(HOURS_LOCAL_SHORT)).to_rfc3339();
    let local = fed_mem(
        &format!("pg-2514-local-{run}"),
        &ns,
        &title,
        "fresher local content",
        Tier::Mid,
        &now.to_rfc3339(),
        Some(&local_expiry),
    );
    let id = pg
        .apply_remote_memory(&ctx, &local)
        .await
        .expect("local apply_remote_memory");

    let later = (now + chrono::Duration::days(DAYS_LATER_PEER)).to_rfc3339();
    let peer_updated = (now - chrono::Duration::hours(HOURS_STALE_EXTEND_OFFSET)).to_rfc3339();
    let peer = fed_mem(
        &format!("pg-2514-peer-{run}"),
        &ns,
        &title,
        "older peer content",
        Tier::Mid,
        &peer_updated,
        Some(&later),
    );
    let merged_id = pg
        .apply_remote_memory(&ctx, &peer)
        .await
        .expect("later-expiry peer apply_remote_memory");
    assert_eq!(merged_id, id, "(title, namespace) upsert must merge");

    let stored = pg.get(&ctx, &id).await.expect("get merged row");
    assert_eq!(
        stored.content, "fresher local content",
        "stale peer must not replace newer local content"
    );
    let stored_exp = stored.expires_at.as_deref().expect("expiry present");
    assert_eq!(
        parse_micros(stored_exp),
        parse_micros(&later),
        "merge must converge to the later expiry regardless of tiebreak (#2514)"
    );
}

/// Companion check for the `Tier::Long` arm of the `apply_remote_memory` expiry
/// `CASE`: promoting either side to `Long` clears `expires_at` to `None`.
#[tokio::test]
async fn pg_fbl20_long_tier_clears_expiry_both_directions_2514() {
    let Some(pg) = live_pg().await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let ctx = CallerContext::for_agent(OWNER_AGENT);
    let run = uuid::Uuid::new_v4().simple().to_string();
    let ns = format!("pg-2514-long-{run}");
    let now = chrono::Utc::now();
    let mid_expiry = (now + chrono::Duration::days(DAYS_EXTENDED)).to_rfc3339();

    // Case 1: local Mid with expiry, remote Long -> expires_at becomes None.
    let title_a = format!("fbl20-long-a-{run}");
    let local_mid = fed_mem(
        &format!("pg-2514-la-{run}"),
        &ns,
        &title_a,
        "local mid",
        Tier::Mid,
        &now.to_rfc3339(),
        Some(&mid_expiry),
    );
    let id_a = pg
        .apply_remote_memory(&ctx, &local_mid)
        .await
        .expect("local mid");
    let peer_long = fed_mem(
        &format!("pg-2514-pa-{run}"),
        &ns,
        &title_a,
        "stale peer long",
        Tier::Long,
        &(now - chrono::Duration::hours(HOURS_STALE_LOSER_OFFSET)).to_rfc3339(),
        None,
    );
    pg.apply_remote_memory(&ctx, &peer_long)
        .await
        .expect("peer long");
    let merged_a = pg.get(&ctx, &id_a).await.expect("get merged_a");
    assert_eq!(merged_a.tier, Tier::Long);
    assert_eq!(
        merged_a.expires_at, None,
        "Long tier on incoming peer must clear expires_at to None"
    );

    // Case 2: local Long (None), remote Mid with expiry -> expires_at stays None.
    let title_b = format!("fbl20-long-b-{run}");
    let local_long = fed_mem(
        &format!("pg-2514-lb-{run}"),
        &ns,
        &title_b,
        "local long",
        Tier::Long,
        &(now - chrono::Duration::hours(HOURS_LOCAL_OLDER_OFFSET)).to_rfc3339(),
        None,
    );
    let id_b = pg
        .apply_remote_memory(&ctx, &local_long)
        .await
        .expect("local long");
    let peer_mid = fed_mem(
        &format!("pg-2514-pb-{run}"),
        &ns,
        &title_b,
        "newer peer mid",
        Tier::Mid,
        &now.to_rfc3339(),
        Some(&mid_expiry),
    );
    pg.apply_remote_memory(&ctx, &peer_mid)
        .await
        .expect("peer mid");
    let merged_b = pg.get(&ctx, &id_b).await.expect("get merged_b");
    assert_eq!(merged_b.tier, Tier::Long);
    assert_eq!(
        merged_b.expires_at, None,
        "existing Long tier must keep expires_at = None against incoming Mid peer"
    );
}
