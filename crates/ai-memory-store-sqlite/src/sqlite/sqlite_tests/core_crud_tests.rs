// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::store::{
    MemoryStoreBatchEmbed, MemoryStoreCognition, MemoryStoreCoordination, MemoryStoreCore,
};

// FBL-08 (v1.0.0 pre-ship 3x7) — SqliteStore::delete_link removes the
// directional edge from the CONFIGURED store and reports removal
// truthfully. This is the trait method the postgres `DELETE
// /api/v1/links` handler now routes through instead of running
// `db::delete_link` against an unrelated local sqlite file.
#[tokio::test]
async fn fbl08_delete_link_removes_edge_and_reports_removal() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let store = SqliteStore::open(tmp.path()).expect("open");
    let ctx = CallerContext::for_agent("alice");
    let a = test_memory("fbl08-src", "source body");
    let b = test_memory("fbl08-dst", "target body");
    let src = store.store(&ctx, &a).await.expect("store a");
    let dst = store.store(&ctx, &b).await.expect("store b");
    let link = MemoryLink {
        source_id: src.clone(),
        target_id: dst.clone(),
        relation: crate::models::MemoryLinkRelation::default(),
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    store.link_signed(&ctx, &link, None).await.expect("link");
    let before = store.get_links_for_anchor(&src).await.expect("links");
    assert_eq!(before.len(), 1, "edge should exist before delete");
    // First delete removes it and reports true.
    let removed = store.delete_link(&ctx, &src, &dst).await.expect("delete");
    assert!(removed, "delete_link must report the edge was removed");
    let after = store.get_links_for_anchor(&src).await.expect("links");
    assert!(
        after.is_empty(),
        "edge must be gone from the configured store after delete"
    );
    // Re-deleting a gone edge reports false — never a lie.
    let again = store.delete_link(&ctx, &src, &dst).await.expect("delete");
    assert!(!again, "re-deleting a gone edge must report false");
}

#[tokio::test]
async fn inherited_trait_defaults_roundtrip_cov() {
    // Coverage: SqliteStore inherits the #2638 `store_with_embedding`
    // refuse (embeddings are written out-of-band; a success here would
    // drop the vector). #3181 — `store_batch` and `set_embeddings_batch`
    // are overrides (atomic batch / actual-row counts), pinned further
    // by `tests/sal_parity_batch_atomicity_3181.rs`. `list_unembedded`
    // is implemented (#2639) but admin-gated (#1586): a tenant context
    // still gets empty.
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let store = SqliteStore::open(tmp.path()).expect("open");
    let ctx = CallerContext::for_agent("alice");

    let m = test_memory("def-emb", "store_with_embedding must not drop the vector");
    match store
        .store_with_embedding(&ctx, &m, Some(&[0.1f32, 0.2, 0.3]), Some("test#none"))
        .await
    {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "STORE_WITH_EMBEDDING");
        }
        Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
        Ok(_) => {
            panic!("store_with_embedding must never report SUCCESS while dropping the vector")
        }
    }
    assert!(
        store.get(&ctx, &m.id).await.is_err(),
        "a refused write must not have persisted the row"
    );

    let batch = vec![
        test_memory("def-batch-1", "batch row one body"),
        test_memory("def-batch-2", "batch row two body"),
    ];
    let ids = store.store_batch(&ctx, &batch).await.expect("store_batch");
    assert_eq!(ids.len(), 2);

    // A row the remaining assertions can key on.
    store.store(&ctx, &m).await.expect("store");

    // v1.0.0 #2639 — `list_unembedded` is now IMPLEMENTED on this
    // adapter, but it is admin-only: a tenant context still gets an
    // empty result (the #1586 cross-tenant-content gate), never the
    // corpus. The real scan is covered by
    // `list_unembedded_scans_null_embedding_rows_for_admin_2639`.
    // `set_embeddings_batch` counts ROWS ACTUALLY UPDATED (#3181).
    let unembedded = store
        .list_unembedded(&ctx, 10)
        .await
        .expect("list_unembedded (tenant ctx)");
    assert!(
        unembedded.is_empty(),
        "a non-admin caller must never receive unembedded corpus rows"
    );
    // update_embedding writes `memories.embedding`;
    // set_embeddings_batch default loops it and counts.
    let written = store
        .set_embeddings_batch(
            &ctx,
            &[(m.id.clone(), vec![0.4f32, 0.5])],
            &crate::embeddings::embedding_space_fingerprint("test-space"),
        )
        .await
        .expect("set_embeddings_batch");
    assert_eq!(
        written, 1,
        "set_embeddings_batch counts the row it actually updated"
    );
}

/// v1.0.0 #2639 — `SqliteStore::list_unembedded` REALLY enumerates
/// `memories.embedding IS NULL` rows for an admin sweep context, so the
/// `serve`-boot backfill covers an HTTP-only sqlite daemon. Pre-#2639
/// the adapter inherited the `Ok(Vec::new())` trait default, so the
/// sweep read "nothing to embed" on EVERY boot and unembedded rows were
/// permanently invisible to semantic + hybrid recall.
#[tokio::test]
async fn list_unembedded_scans_null_embedding_rows_for_admin_2639() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let store = SqliteStore::open(tmp.path()).expect("open");
    let tenant = CallerContext::for_agent("alice");
    let admin = CallerContext::for_admin("test-backfill");

    let a = test_memory("unembedded-a", "alpha body text");
    let b = test_memory("unembedded-b", "beta body text");
    store.store(&tenant, &a).await.expect("store a");
    store.store(&tenant, &b).await.expect("store b");

    let rows = store
        .list_unembedded(&admin, 10)
        .await
        .expect("admin list_unembedded");
    let ids: Vec<&str> = rows.iter().map(|(id, _, _)| id.as_str()).collect();
    assert!(
        ids.contains(&a.id.as_str()) && ids.contains(&b.id.as_str()),
        "both NULL-embedding rows must be enumerated, got {ids:?}"
    );

    // The `limit` is honoured so the boot sweep stays bounded.
    let one = store
        .list_unembedded(&admin, 1)
        .await
        .expect("bounded scan");
    assert_eq!(one.len(), 1, "limit must bound the scan");

    // A row that gains a vector leaves the scan set — the sweep is
    // monotone and terminates.
    store
        .update_embedding(
            &admin,
            &a.id,
            Some(&[0.1f32, 0.2, 0.3]),
            &crate::embeddings::embedding_space_fingerprint("test-space"),
        )
        .await
        .expect("update_embedding");
    let after = store.list_unembedded(&admin, 10).await.expect("rescan");
    let after_ids: Vec<&str> = after.iter().map(|(id, _, _)| id.as_str()).collect();
    assert!(
        !after_ids.contains(&a.id.as_str()),
        "an embedded row must drop out of the unembedded scan, got {after_ids:?}"
    );
    assert!(
        after_ids.contains(&b.id.as_str()),
        "the still-unembedded row must remain enumerable"
    );
}

/// #3344 — an undecryptable sealed row is skipped, remembered in
/// `embed_skip`, omitted from a second scan, and retried after the
/// stored fingerprint goes stale (healing path).
#[tokio::test]
async fn list_unembedded_persists_skip_for_undecryptable_3344() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let path = tmp.path().to_path_buf();
    let store = SqliteStore::open(&path).expect("open");
    let admin = CallerContext::for_admin("test-3344");
    let unique = uuid::Uuid::new_v4();
    let sealed_id = format!("unemb3344-sealed-{unique}");
    let plain = test_memory("plain-3344", "plain unencrypted body");
    let plain_id = store.store(&admin, &plain).await.expect("store plain");
    {
        let conn = store.state.lock().await;
        conn.execute(
            "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
                 confidence, source, created_at, updated_at, metadata, encrypted_envelope) \
             VALUES (?1, 'mid', 'sal-test', 'sealed', '', '[]', 5, 1.0, 'test', \
                 datetime('now'), datetime('now'), '{\"agent_id\":\"ai:sal-test\"}', ?2)",
            rusqlite::params![&sealed_id, vec![3u8, 0xde, 0xad, 0xbe, 0xef]],
        )
        .expect("insert sealed");
    }
    let first = store
        .list_unembedded(&admin, 1_000)
        .await
        .expect("first scan");
    assert!(
        !first.iter().any(|(id, _, _)| id == &sealed_id),
        "ALLOWED: undecryptable sealed row must be skipped"
    );
    assert!(
        first
            .iter()
            .any(|(id, _, c)| id == &plain_id && c == "plain unencrypted body"),
        "ALLOWED: plain row is returned verbatim, got {first:?}"
    );
    let skip_count: i64 = {
        let conn = store.state.lock().await;
        conn.query_row(
            "SELECT COUNT(*) FROM embed_skip WHERE memory_id = ?1",
            rusqlite::params![&sealed_id],
            |r| r.get(0),
        )
        .expect("skip count")
    };
    assert_eq!(skip_count, 1, "first scan must persist a skip marker");

    let tenant = CallerContext::for_agent("alice");
    let denied = store
        .list_unembedded(&tenant, 1_000)
        .await
        .expect("DENIED scan");
    assert!(
        denied.is_empty(),
        "DENIED: non-admin list_unembedded must be empty"
    );

    {
        let conn = store.state.lock().await;
        conn.execute(
            "UPDATE embed_skip SET key_fingerprint = 'stale-fp' WHERE memory_id = ?1",
            rusqlite::params![&sealed_id],
        )
        .expect("stale the skip");
    }
    // Planting a stale stored fingerprint is not a live-key change.
    // A fresh store instance is the amortisation reset (no process-global).
    drop(store);
    let store = SqliteStore::open(&path).expect("reopen");
    let retried = store
        .list_unembedded(&admin, 1_000)
        .await
        .expect("retry scan");
    assert!(
        !retried.iter().any(|(id, _, _)| id == &sealed_id),
        "retry still cannot decrypt, so the row stays omitted"
    );
    let fp: String = {
        let conn = store.state.lock().await;
        conn.query_row(
            "SELECT key_fingerprint FROM embed_skip WHERE memory_id = ?1",
            rusqlite::params![&sealed_id],
            |r| r.get(0),
        )
        .expect("fp after retry")
    };
    assert_ne!(
        fp, "stale-fp",
        "healing must re-record under the live key fingerprint, got {fp}"
    );
}

#[tokio::test]
async fn list_by_namespace_prefix_finds_matches_beyond_first_page_1625() {
    // #1625 — the old trait default applied `limit` BEFORE the
    // prefix filter, so matches sorting after the first `limit`
    // rows were invisible. Seed 260 high-priority non-matching
    // rows (crossing the 256-row page) + 2 LOW-priority matching
    // rows that sort last; the paged adapter impl must find both.
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let store = SqliteStore::open(tmp.path()).expect("open");
    let ctx = CallerContext::for_agent("alice");
    for i in 0..260 {
        let mut m = test_memory(&format!("bulk-{i}"), "filler row");
        m.namespace = "bulk/noise".to_string();
        m.priority = 9;
        store.store(&ctx, &m).await.expect("store bulk");
    }
    for i in 0..2 {
        let mut m = test_memory(&format!("pfx-{i}"), "target row");
        m.namespace = "pfx/sub".to_string();
        m.priority = 1;
        store.store(&ctx, &m).await.expect("store pfx");
    }
    let got = store
        .list_by_namespace_prefix(&ctx, "pfx", 10)
        .await
        .expect("prefix list");
    assert_eq!(
        got.len(),
        2,
        "#1625: both prefix matches must surface despite 260 noise rows sorting first"
    );
    assert!(got.iter().all(|m| m.namespace.starts_with("pfx")));
}

#[tokio::test]
async fn trait_update_threads_expires_at_1634() {
    // #1634 — the sqlite adapter passed a literal None into the
    // expires_at slot (the pg twin honored it per #1423), so any
    // trait caller setting it had the field silently dropped.
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let store = SqliteStore::open(tmp.path()).expect("open");
    let ctx = CallerContext::for_agent("alice");
    let m = test_memory("exp-1634", "expiry-thread fixture body");
    store.store(&ctx, &m).await.expect("store");
    let caller_input = "2027-01-01T00:00:00+00:00";
    let patch = UpdatePatch {
        expires_at: Some(caller_input.to_string()),
        ..Default::default()
    };
    store.update(&ctx, &m.id, patch).await.expect("update");
    let got = store.get(&ctx, &m.id).await.expect("get");
    // #2332 (FBL-02): the update funnel canonicalizes expires_at to the
    // fixed-UTC rendering, so the row holds the canonical form of the
    // caller's instant — same instant, canonical bytes.
    let want = crate::validate::canonicalize_valid_time(caller_input)
        .expect("caller input is valid RFC3339");
    assert_eq!(
        got.expires_at.as_deref(),
        Some(want.as_str()),
        "#1634: patch.expires_at must reach the row (canonicalized per #2332)"
    );
}

#[tokio::test]
async fn trait_update_threads_lifecycle_state_1726() {
    // #1726 — the SAL `update` path enforces the lifecycle transition
    // machine via `patch.lifecycle_state`. Legal `open → active` persists;
    // illegal `open → done` (skips active) is rejected with the typed
    // `StoreError::InvalidTransition` (→ HTTP 409). Pre-#1726 the gate had
    // zero callers and any edge was silently written.
    use crate::models::LifecycleState;
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");

    // Legal: open -> active.
    let m = test_memory("lc-1726-legal", "lifecycle trait fixture body");
    store.store(&ctx, &m).await.expect("store legal");
    let legal = UpdatePatch {
        lifecycle_state: Some(LifecycleState::Active),
        ..Default::default()
    };
    store
        .update(&ctx, &m.id, legal)
        .await
        .expect("open->active");
    assert_eq!(
        store.get(&ctx, &m.id).await.expect("get").lifecycle_state,
        LifecycleState::Active,
        "a legal transition through the trait update path must persist"
    );

    // Illegal: open -> done on a fresh row.
    let m2 = test_memory("lc-1726-illegal", "lifecycle trait fixture body two");
    store.store(&ctx, &m2).await.expect("store illegal");
    let illegal = UpdatePatch {
        lifecycle_state: Some(LifecycleState::Done),
        ..Default::default()
    };
    let err = store
        .update(&ctx, &m2.id, illegal)
        .await
        .expect_err("open->done must be rejected");
    assert!(
        matches!(err, StoreError::InvalidTransition { .. }),
        "expected StoreError::InvalidTransition, got: {err:?}"
    );
    assert_eq!(
        store.get(&ctx, &m2.id).await.expect("get").lifecycle_state,
        LifecycleState::Open,
        "a rejected transition must leave the row untouched"
    );
}

#[tokio::test]
async fn roundtrip_store_get() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let store = SqliteStore::open(tmp.path()).expect("open");
    let ctx = CallerContext::for_agent("alice");
    let mem = test_memory("hello", "world one two three four five six seven");
    let stored_id = store.store(&ctx, &mem).await.expect("store");
    let loaded = store.get(&ctx, &stored_id).await.expect("get");
    assert_eq!(loaded.title, "hello");
}

#[tokio::test]
async fn get_missing_returns_not_found() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let store = SqliteStore::open(tmp.path()).expect("open");
    let ctx = CallerContext::for_agent("alice");
    let err = store
        .get(&ctx, "00000000-0000-0000-0000-000000000000")
        .await
        .expect_err("should be NotFound");
    assert!(matches!(err, StoreError::NotFound { .. }));
}

#[tokio::test]
async fn capabilities_declare_sqlite_reality() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let store = SqliteStore::open(tmp.path()).expect("open");
    let caps = store.capabilities();
    assert!(caps.contains(Capabilities::DURABLE));
    assert!(caps.contains(Capabilities::FULLTEXT));
    assert!(caps.contains(Capabilities::STRONG_CONSISTENCY));
    // NATIVE_VECTOR is intentionally NOT set — semantic search
    // happens above this layer via crate::hnsw, not inside the
    // adapter.
    assert!(!caps.contains(Capabilities::NATIVE_VECTOR));
    // #1670 — TRANSACTIONS stays WITHHELD (no caller-facing
    // `begin_transaction()` handle), but ATOMIC_MULTI_WRITE IS set:
    // the adapter's multi-write ops run as a single BEGIN IMMEDIATE
    // atom. The two bits name different properties; sqlite holds one.
    assert!(!caps.contains(Capabilities::TRANSACTIONS));
    assert!(caps.contains(Capabilities::ATOMIC_MULTI_WRITE));
}

/// #1670 — capability-bit ↔ runtime cross-check (extends the #1052
/// wire-honesty family): the adapter advertises ATOMIC_MULTI_WRITE, and
/// a multi-row write that fails partway genuinely leaves NO partial
/// commit. `consolidate` over one real + one missing id errors, and the
/// `BEGIN IMMEDIATE` ROLLBACK must mean the merged row never lands —
/// proving the advertised property at runtime, not just on the wire.
#[tokio::test]
async fn atomic_multi_write_bit_matches_consolidate_rollback_1670() {
    let store = fresh_store();
    assert!(
        store
            .capabilities()
            .contains(Capabilities::ATOMIC_MULTI_WRITE),
        "ATOMIC_MULTI_WRITE must be advertised"
    );
    let ctx = CallerContext::for_agent("ai:consolidator");
    // Seed one real source (test_memory lands in the `sal-test` ns).
    let real = store
        .store(&ctx, &test_memory("src-a", "content a"))
        .await
        .expect("seed store");
    let ns_filter = {
        let mut __f = Filter::default();
        __f.namespace = Some("sal-test".to_string());
        __f.limit = 100;
        __f
    };
    let before = store
        .list(&ctx, &ns_filter)
        .await
        .expect("list before")
        .len();

    // One valid + one MISSING id → the BEGIN IMMEDIATE block must roll
    // back, so the `merged` row is never committed.
    let res = store
        .consolidate(
            &ctx,
            &[real, "does-not-exist".to_string()],
            "merged",
            "summary",
            "sal-test",
            &Tier::Long,
            "test",
            "ai:consolidator",
        )
        .await;
    assert!(res.is_err(), "consolidate over a missing id must error");

    let after = store.list(&ctx, &ns_filter).await.expect("list after");
    assert_eq!(
        before,
        after.len(),
        "ATOMIC_MULTI_WRITE: a partially-failed consolidate must leave NO new row"
    );
    assert!(
        !after.iter().any(|m| m.title == "merged"),
        "the rolled-back `merged` consolidation row must not exist"
    );
}

/// `verify` flags a row whose `metadata.agent_id` is missing — the
/// integrity check `super::integrity_findings` exists for exactly this
/// corruption class (direct on-disk tampering / a legacy pre-covenant
/// row), so the corrupt state MUST be established via a RAW write.
///
/// #2106 (covenant clause 2, PR #2101) closed the omission-erasure hole:
/// `update_with_expected_version` now overlays the OLD row's immutable
/// provenance keys (`agent_id` / `derived_from` /
/// `consolidated_from_agents`) back onto any patch that omits them, so a
/// caller `update(metadata: {})` can NO LONGER wipe authorship — erasure
/// being strictly worse than the rewrite the clause-2 gate already
/// refuses. The former version of this test corrupted agent_id via that
/// very `update(metadata: {})` path; post-#2106 that path preserves
/// agent_id, so this test now (a) asserts the covenant preservation and
/// (b) exercises the real `verify` detection via a raw metadata wipe.
#[tokio::test]
async fn verify_flags_missing_agent_id_update_preserves_2106() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let store = SqliteStore::open(tmp.path()).expect("open");
    let ctx = CallerContext::for_agent("alice");
    let mut mem = test_memory("hello", "x content long enough to pass validate");
    mem.content = "nonempty for store".to_string();
    let id = store.store(&ctx, &mem).await.expect("store");

    // #2106 — a full-object metadata patch that OMITS agent_id must NOT
    // erase the stored author; the provenance overlay preserves it, so
    // `verify` still sees a clean row.
    store
        .update(
            &ctx,
            &id,
            UpdatePatch {
                metadata: Some(serde_json::json!({})),
                ..Default::default()
            },
        )
        .await
        .expect("update");
    let preserved = store.verify(&ctx, &id).await.expect("verify");
    assert!(
        preserved.integrity_ok,
        "#2106: an omitting metadata patch must PRESERVE agent_id, not erase it"
    );

    // Raw on-disk corruption (bypassing the caller preservation overlay)
    // wipes agent_id — the tampering class the integrity check detects.
    // Scope the connection guard so it is released before `verify` re-locks.
    {
        let conn = store.state.lock().await;
        conn.execute(
            "UPDATE memories SET metadata = '{}' WHERE id = ?1",
            rusqlite::params![id],
        )
        .expect("raw metadata wipe");
    }
    // #910 / #1624 — tenant verify folds a now-invisible row to
    // NotFound (empty owner vs named caller). The integrity finding
    // is an admin/bypass scan; using the tenant ctx here returned
    // NotFound and the SAL-only gate failed closed on that unwrap.
    match store.verify(&ctx, &id).await {
        Err(StoreError::NotFound { .. }) => {}
        other => panic!("tenant verify after authorship wipe must be NotFound, got {other:?}"),
    }
    let admin = CallerContext::for_admin("test-verify-2106");
    let report = store.verify(&admin, &id).await.expect("admin verify");
    assert!(!report.integrity_ok);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.contains("metadata.agent_id"))
    );
}

// ---------------------------------------------------------------------
// L0.7-6 Tier E coverage — round-trip every trait method on a tempfile
// SQLite store so the adapter's plumbing (the bulk of the lines this
// file owns) is exercised without a live process. Each test uses a
// fresh tempfile DB so cross-test isolation is guaranteed.
// ---------------------------------------------------------------------

#[tokio::test]
async fn sweep_pending_action_timeouts_delegates_and_returns_pairs_fbl22() {
    // FBL-22 — the SAL sqlite delegate must flip a stale pending row to
    // `status='expired'` and return its `(id, namespace)` pair (the free-fn
    // internals are exhaustively covered in `storage/mod.rs`; this pins the
    // trait-surface wiring). A non-positive default disables the sweep.
    let store = fresh_store();
    {
        let conn = store.state.lock().await;
        conn.execute(
            "INSERT INTO pending_actions
                 (id, action_type, namespace, payload, requested_by, requested_at,
                  status, default_timeout_seconds)
             VALUES (?1, 'store', ?2, '{}', 'tester', ?3, 'pending', NULL)",
            rusqlite::params![
                "stale-sal-1",
                "ns/sal",
                (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339()
            ],
        )
        .expect("insert stale pending row");
    }
    let expired = store
        .sweep_pending_action_timeouts(crate::SECS_PER_HOUR)
        .await
        .expect("sweep");
    assert_eq!(
        expired,
        vec![("stale-sal-1".to_string(), "ns/sal".to_string())],
        "the stale pending row is returned as an (id, namespace) pair"
    );
    let status: String = {
        let conn = store.state.lock().await;
        conn.query_row(
            "SELECT status FROM pending_actions WHERE id = ?1",
            rusqlite::params!["stale-sal-1"],
            |r| r.get(0),
        )
        .expect("fetch swept row")
    };
    assert_eq!(status, "expired", "row transitioned to expired");
    let none = store
        .sweep_pending_action_timeouts(0)
        .await
        .expect("sweep disabled");
    assert!(none.is_empty(), "non-positive default sweeps nothing");
}

#[tokio::test]
async fn schema_version_returns_nonzero_after_open() {
    let store = fresh_store();
    let v = store.schema_version().await.expect("schema_version");
    // db::open runs the migration ladder; schema_version should be
    // strictly positive after open. (The exact value tracks the
    // CURRENT_SCHEMA_VERSION constant which moves; assert >0 only.)
    assert!(v > 0, "expected positive schema_version, got {v}");
}

#[tokio::test]
async fn list_returns_stored_memories() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mem = test_memory("listme", "content for list query");
    let id = store.store(&ctx, &mem).await.expect("store");
    let filter = {
        let mut __f = Filter::default();
        __f.namespace = Some("sal-test".to_string());
        __f.limit = 10;
        __f
    };
    let rows = store.list(&ctx, &filter).await.expect("list");
    assert!(rows.iter().any(|m| m.id == id), "list omitted stored id");
}

#[tokio::test]
async fn list_default_limit_when_zero() {
    // Filter.limit == 0 should be treated as "100" by the adapter
    // (per the implementation comment). Verify by storing one row
    // and confirming a zero-limit list still returns it.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mem = test_memory("default-limit", "needs sufficient content for fts");
    store.store(&ctx, &mem).await.expect("store");
    let filter = {
        let mut __f = Filter::default();
        __f.namespace = Some("sal-test".to_string());
        __f.limit = 0;
        __f
    };
    let rows = store.list(&ctx, &filter).await.expect("list zero-limit");
    assert!(
        !rows.is_empty(),
        "zero-limit should fall back to default 100"
    );
}

#[tokio::test]
async fn search_finds_keyword_match() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mem = test_memory("searchable", "fts5 token jellyfish for unique grep");
    store.store(&ctx, &mem).await.expect("store");
    let filter = {
        let mut __f = Filter::default();
        __f.limit = 10;
        __f
    };
    let hits = store
        .search(&ctx, "jellyfish", &filter)
        .await
        .expect("search");
    assert!(
        hits.iter().any(|m| m.title == "searchable"),
        "fts search missed the unique token"
    );
}

#[tokio::test]
async fn update_missing_returns_not_found() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let err = store
        .update(
            &ctx,
            "11111111-1111-1111-1111-111111111111",
            UpdatePatch {
                title: Some("never".to_string()),
                ..Default::default()
            },
        )
        .await
        .expect_err("update missing id");
    assert!(matches!(err, StoreError::NotFound { .. }));
}

#[tokio::test]
async fn delete_missing_returns_not_found() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let err = store
        .delete(&ctx, "22222222-2222-2222-2222-222222222222")
        .await
        .expect_err("delete missing");
    assert!(matches!(err, StoreError::NotFound { .. }));
}

#[tokio::test]
async fn delete_then_get_chain() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mem = test_memory("ephemeral", "stored briefly for delete test");
    let id = store.store(&ctx, &mem).await.expect("store");
    store.delete(&ctx, &id).await.expect("delete existing");
    let err = store.get(&ctx, &id).await.expect_err("get after delete");
    assert!(matches!(err, StoreError::NotFound { .. }));
}

#[tokio::test]
async fn verify_missing_returns_not_found() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let err = store
        .verify(&ctx, "33333333-3333-3333-3333-333333333333")
        .await
        .expect_err("verify missing");
    assert!(matches!(err, StoreError::NotFound { .. }));
}

#[tokio::test]
async fn link_and_list_links_round_trip() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let a = test_memory("source-mem", "content for link source");
    let b = test_memory("target-mem", "content for link target");
    let a_id = store.store(&ctx, &a).await.expect("store a");
    let b_id = store.store(&ctx, &b).await.expect("store b");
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
    store.link(&ctx, &link).await.expect("link insert");
    let listed = store.list_links(None).await.expect("list_links");
    assert!(
        listed
            .iter()
            .any(|l| l.source_id == a_id && l.target_id == b_id),
        "list_links missed the just-inserted row"
    );
    // namespace-filtered: same namespace produces the row.
    let same_ns = store
        .list_links(Some("sal-test"))
        .await
        .expect("list_links by ns");
    assert!(
        same_ns
            .iter()
            .any(|l| l.source_id == a_id && l.target_id == b_id),
        "namespace filter dropped a same-ns link"
    );
    // namespace-filtered: missing namespace produces no row.
    let missing_ns = store
        .list_links(Some("nonexistent"))
        .await
        .expect("list_links missing ns");
    assert!(
        !missing_ns
            .iter()
            .any(|l| l.source_id == a_id && l.target_id == b_id),
        "namespace filter must exclude links whose source lives elsewhere"
    );
}
