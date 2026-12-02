// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3272 / #3286 — Postgres restore-clears-tombstone and size-GC remanence
//! purge tests, extracted from `src/store/postgres.rs` for QUAL-10 module size
//! headroom (behaviour-neutral).

use super::*;

/// #3272 C-2 — a rollback restore via `restore_or_conflict` MUST clear the
/// FORGET tombstone so the restored original is federation-syncable again
/// (`apply_remote_memory` accepts it) rather than staying silently
/// federation-deaf.
#[tokio::test]
async fn restore_clears_forget_tombstone_so_restored_is_syncable_pg_3272() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("c2-restore-3272-{unique}");
    let id = format!("c2orig-{unique}");
    let m = sample_memory(&id, &ns, "orig", "durable original content");
    store.store(&ctx, &m).await.expect("store original");
    // Hard delete → tombstone written (#3192).
    store.delete(&ctx, &id).await.expect("delete");
    let (has_tomb,): (bool,) =
        sqlx::query_as("SELECT EXISTS(SELECT 1 FROM forget_tombstones WHERE memory_id = $1)")
            .bind(&id)
            .fetch_one(&store.pool)
            .await
            .expect("tombstone probe");
    assert!(has_tomb, "delete tombstones the id");
    // While tombstoned, a federation re-push is refused (resurrection guard).
    let mut premature = sample_memory(&id, &ns, "orig", "resurrection attempt");
    premature.updated_at = "2099-12-31T23:59:59Z".to_string();
    store
        .apply_remote_memory(&ctx, &premature)
        .await
        .expect("apply is an idempotent no-op while tombstoned");
    assert!(
        matches!(store.get(&ctx, &id).await, Err(StoreError::NotFound { .. })),
        "tombstone-wins: re-push refused while forgotten"
    );
    // Operator rollback restore via the sanctioned funnel.
    store
        .restore_or_conflict(&ctx, &m)
        .await
        .expect("restore_or_conflict");
    assert!(
        store.get(&ctx, &id).await.is_ok(),
        "restore brings the row back"
    );
    let (still_tomb,): (bool,) =
        sqlx::query_as("SELECT EXISTS(SELECT 1 FROM forget_tombstones WHERE memory_id = $1)")
            .bind(&id)
            .fetch_one(&store.pool)
            .await
            .expect("post-restore tombstone probe");
    assert!(
        !still_tomb,
        "#3272 C-2: restore must clear the forget tombstone"
    );
    // A later legitimate federation update of the restored row is ACCEPTED.
    let mut newer = sample_memory(&id, &ns, "orig", "updated after restore");
    newer.updated_at = "2099-12-31T23:59:59Z".to_string();
    store
        .apply_remote_memory(&ctx, &newer)
        .await
        .expect("apply_remote_memory after restore");
    let got = store
        .get(&ctx, &id)
        .await
        .expect("restored row is syncable");
    assert_eq!(
        got.content, "updated after restore",
        "#3272 C-2: apply_remote_memory now accepts an update to the restored id"
    );
    // Cleanup.
    let _ = sqlx::query("DELETE FROM forget_tombstones WHERE memory_id = $1")
        .bind(&id)
        .execute(&store.pool)
        .await;
}

/// #3286 — TTL/byte-cap eviction (`size_gc`, hard path via
/// `postgres_parity::evict_tombstone_and_erase_in_tx`) MUST purge the two
/// non-cascaded crypto-erase remanence tables. Pre-fix only the `delete`
/// twin purged, so an evicted encrypted row kept its `federation_push_dlq`
/// cleartext + `transcript_line_dedup` content-hash oracle.
#[tokio::test]
async fn size_gc_eviction_purges_dlq_and_dedup_remanence_pg_3286() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("c3-evict-3286-{unique}");
    let id = format!("c3victim-{unique}");
    let mut m = sample_memory(&id, &ns, "victim", "size gc eviction victim");
    m.tier = Tier::Short;
    store.store(&ctx, &m).await.expect("store victim");
    // Seed the two non-cascaded remanence rows for the victim id.
    sqlx::query(
        "INSERT INTO federation_push_dlq \
             (memory_id, peer_id, payload_json, attempt_count, last_error, failed_at) \
         VALUES ($1, 'peer-x', '{\"secret\":\"undelivered cleartext\"}', 1, 'boom', \
                 '2026-01-01T00:00:00Z')",
    )
    .bind(&id)
    .execute(&store.pool)
    .await
    .expect("seed dlq");
    sqlx::query(
        "INSERT INTO transcript_line_dedup \
             (sha256, memory_id, host_kind, recovered_at) \
         VALUES ($1, $2, 'claude-code', 1)",
    )
    .bind(vec![9u8; 32])
    .bind(&id)
    .execute(&store.pool)
    .await
    .expect("seed dedup");
    // Byte-cap just under the corpus → hard-evict the victim (archive=false).
    let corpus: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(\
             length(title) + length(content) + length(metadata::text)), 0)::bigint \
         FROM memories WHERE namespace = $1",
    )
    .bind(&ns)
    .fetch_one(&store.pool)
    .await
    .expect("corpus sum");
    assert!(corpus > 0, "precondition: the namespace has a corpus");
    let evicted = store
        .size_gc(&ns, corpus - 1, false)
        .await
        .expect("size_gc hard eviction");
    assert!(evicted >= 1, "size_gc must evict the victim");
    assert!(
        matches!(store.get(&ctx, &id).await, Err(StoreError::NotFound { .. })),
        "victim is hard-evicted from live memories"
    );
    let (dlq,): (i64,) =
        sqlx::query_as("SELECT COUNT(*)::bigint FROM federation_push_dlq WHERE memory_id = $1")
            .bind(&id)
            .fetch_one(&store.pool)
            .await
            .expect("dlq count");
    let (dedup,): (i64,) =
        sqlx::query_as("SELECT COUNT(*)::bigint FROM transcript_line_dedup WHERE memory_id = $1")
            .bind(&id)
            .fetch_one(&store.pool)
            .await
            .expect("dedup count");
    assert_eq!(
        dlq, 0,
        "#3286: eviction must purge federation_push_dlq cleartext"
    );
    assert_eq!(
        dedup, 0,
        "#3286: eviction must purge the transcript_line_dedup content-hash oracle"
    );
    // The resurrection guard (tombstone) is still written by the evict primitive.
    let (has_tomb,): (bool,) =
        sqlx::query_as("SELECT EXISTS(SELECT 1 FROM forget_tombstones WHERE memory_id = $1)")
            .bind(&id)
            .fetch_one(&store.pool)
            .await
            .expect("tombstone probe");
    assert!(
        has_tomb,
        "eviction still tombstones for the resurrection guard"
    );
    // Cleanup.
    let _ = sqlx::query("DELETE FROM forget_tombstones WHERE memory_id = $1")
        .bind(&id)
        .execute(&store.pool)
        .await;
}
