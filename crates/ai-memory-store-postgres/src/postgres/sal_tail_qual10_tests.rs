// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Tail PostgresStore unit tests (#2195/#2196/#2317/#1859/#3272/#3286),
//! extracted from `src/store/postgres.rs` for QUAL-10 module size headroom
//! (behaviour-neutral).

#[cfg(test)]
mod tests {
    use super::super::tests::{postgres_url, sample_memory};
    use super::super::*;
    use ai_memory_sal::MemoryStoreBatchEmbed;

    /// #2317 — the pg backfill scan must never hand the embedder the
    /// at-rest seal PLACEHOLDER. A row whose `encrypted_envelope` is
    /// present but undecryptable (key absent / corrupt) is SKIPPED (pg
    /// twin of the sqlite #1779 `resolve_embeddable_content` posture) —
    /// pre-fix `list_unembedded` returned its empty `content` verbatim and
    /// the sweep wrote a title-only vector that permanently left the scan
    /// set. A plain unencrypted row in the same pass must still be
    /// returned verbatim. Skips without AI_MEMORY_TEST_POSTGRES_URL.
    #[tokio::test]
    async fn list_unembedded_skips_undecryptable_sealed_rows_2317() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let unique = uuid::Uuid::new_v4();
        let ns = format!("unemb-2317-{unique}");
        let sealed_id = format!("unemb2317-sealed-{unique}");
        let plain_id = format!("unemb2317-plain-{unique}");
        // Sealed row: content holds the EMPTY placeholder, the (here
        // deliberately undecryptable) envelope carries the ciphertext, no
        // embedding — the exact post-#2288 at-rest shape the sweep scans.
        sqlx::query(
            "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
                 confidence, source, access_count, created_at, updated_at, metadata, \
                 encrypted_envelope) \
             VALUES ($1, 'mid', $2, 'sealed row', '', '[]', 5, 1.0, 'test', 0, now(), \
                 now(), '{\"agent_id\":\"ai:sal-test\"}', $3)",
        )
        .bind(&sealed_id)
        .bind(&ns)
        .bind(vec![3u8, 0xde, 0xad, 0xbe, 0xef])
        .execute(&store.pool)
        .await
        .expect("insert sealed row");
        sqlx::query(
            "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
                 confidence, source, access_count, created_at, updated_at, metadata) \
             VALUES ($1, 'mid', $2, 'plain row', 'plain unencrypted body', '[]', 5, 1.0, \
                 'test', 0, now(), now(), '{\"agent_id\":\"ai:sal-test\"}')",
        )
        .bind(&plain_id)
        .bind(&ns)
        .execute(&store.pool)
        .await
        .expect("insert plain row");

        let admin = CallerContext::for_admin("ai:sal-test");
        let scanned = store
            .list_unembedded(&admin, 1_000_000)
            .await
            .expect("list_unembedded");
        assert!(
            !scanned.iter().any(|(id, _, _)| id == &sealed_id),
            "an undecryptable sealed row must be SKIPPED, never returned as the placeholder"
        );
        let plain = scanned.iter().find(|(id, _, _)| id == &plain_id);
        assert!(
            matches!(plain, Some((_, _, content)) if content == "plain unencrypted body"),
            "a plain row in the same pass is returned with its verbatim content"
        );

        // Cleanup.
        let _ = sqlx::query("DELETE FROM memories WHERE namespace = $1")
            .bind(&ns)
            .execute(&store.pool)
            .await;
    }

    /// #2196 (data-integrity archive-parity) — postgres twin of the sqlite
    /// `archive_lifecycle_state_survives_restore_parity_2196`. A memory
    /// archived in a non-`open` lifecycle_state must restore in THAT state.
    /// FAILS on the pre-fix postgres archive INSERT (forget / run_gc /
    /// archive_by_ids) that omitted lifecycle_state so restore COALESCEd the
    /// NULL to `open`. Skips cleanly when `AI_MEMORY_TEST_POSTGRES_URL` unset.
    #[tokio::test]
    async fn archive_lifecycle_state_survives_restore_parity_2196() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let ctx = CallerContext::for_agent("ai:sal-test");
        let unique = uuid::Uuid::new_v4();
        let ns = format!("archive-lifecycle-2196-{unique}");
        let id = format!("lc-2196-{unique}");
        let mut mem = sample_memory(&id, &ns, "lifecycle-roundtrip-2196", "content");
        mem.lifecycle_state = ai_memory_core::models::LifecycleState::Blocked;
        store.store(&ctx, &mem).await.expect("store");

        let moved = store
            .archive_by_ids(&ctx, &[id.clone()], Some("manual"))
            .await
            .expect("archive_by_ids");
        assert_eq!(moved, 1);

        let restored = store
            .archive_restore(&ctx, &id)
            .await
            .expect("archive_restore");
        assert!(restored, "restore must succeed");

        let got = store.get(&ctx, &id).await.expect("get restored");
        assert_eq!(
            got.lifecycle_state,
            ai_memory_core::models::LifecycleState::Blocked,
            "lifecycle_state must survive the archive->restore round-trip on postgres",
        );

        // #2195 (F1 audit pin) - delete-on-restore parity: the archive copy must
        // be gone after a successful restore, so a second restore of the same id
        // is a no-op (Ok(false)). If the pg restore RETAINED the copy, this second
        // call would surface it (the now-active row -> Conflict) and .expect would
        // panic - pins the delete-on-restore disposition no prior test covered.
        let second = store
            .archive_restore(&ctx, &id)
            .await
            .expect("second restore");
        assert!(
            !second,
            "archive copy must be deleted on restore (second restore is a no-op) on postgres",
        );
    }

    /// #2195 (data-integrity archive-parity) — postgres twin of the sqlite
    /// `archive_rearchive_is_last_wins_parity_2195`. Re-archiving the SAME id
    /// whose payload changed must be LAST-WINS. FAILS on the pre-fix postgres
    /// `ON CONFLICT (id) DO UPDATE` that refreshed only archived_at /
    /// archive_reason (first-payload-wins). Skips cleanly when the env is unset.
    #[tokio::test]
    async fn archive_rearchive_is_last_wins_parity_2195() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let ctx = CallerContext::for_agent("ai:sal-test");
        let unique = uuid::Uuid::new_v4();
        let ns = format!("archive-lastwins-2195-{unique}");
        let id = format!("lw-2195-{unique}");
        let m1 = sample_memory(&id, &ns, "rearchive-lastwins-2195", "content-v1");
        store.store(&ctx, &m1).await.expect("store v1");

        let moved = store
            .archive_by_ids(&ctx, &[id.clone()], Some("manual"))
            .await
            .expect("archive v1");
        assert_eq!(moved, 1);

        // Re-seed the SAME id into `memories` with changed content through the
        // LOCAL write path, then re-archive so the archive INSERT hits the ON
        // CONFLICT (id) path. (#9149: the federation `merge_inbound` funnel now
        // drops a push of an archived id, so it can no longer re-seed it.)
        let mut m2 = m1.clone();
        m2.content = "content-v2".to_string();
        m2.updated_at = (chrono::Utc::now() + chrono::Duration::seconds(5)).to_rfc3339();
        let reseeded = store.store(&ctx, &m2).await.expect("store v2");
        assert_eq!(reseeded, id, "the local re-seed keeps the archived id");

        let moved = store
            .archive_by_ids(&ctx, &[id.clone()], Some("manual"))
            .await
            .expect("archive v2");
        assert_eq!(moved, 1);

        let restored = store
            .archive_restore(&ctx, &id)
            .await
            .expect("archive_restore");
        assert!(restored, "restore must succeed");

        let got = store.get(&ctx, &id).await.expect("get restored");
        assert_eq!(
            got.content, "content-v2",
            "re-archive must be last-wins (newest payload) on postgres, not first-wins",
        );

        // #2195 (F1 audit pin) - delete-on-restore parity: the archive copy must
        // be gone after the restore, so a second restore of the same id is a no-op
        // (Ok(false)). Retention would leave the copy present and .expect would
        // panic on the resulting conflict - pins the disposition no prior test
        // covered (reverting the pg DELETE would fail this).
        let second = store
            .archive_restore(&ctx, &id)
            .await
            .expect("second restore");
        assert!(
            !second,
            "archive copy must be deleted on restore (second restore is a no-op) on postgres",
        );
    }

    // ============================================================    // v0.9.0 coverage uplift — live-PG exercise of large `MemoryStore`
    // methods that had no direct in-module coverage: batch write + hybrid
    // recall, consolidate, forget (guard + archive), link listing +
    // verification, the audit-trail verifier, the AGE find-paths /
    // kg-projection-outbox drain, and the optimistic-concurrency +
    // append-and-archive update paths. Each runs ONLY when a live
    // Postgres URL is configured (mirrors every `live_*` test above) and
    // uuid-randomises its namespace so a shared DB can't cross-collide.
    //
    // Rust rules applied: `test-tokio-async` (`#[tokio::test]`),
    // `test-descriptive-names`, `test-arrange-act-assert`, and
    // M-MOCKABLE-SYSCALLS / M-TAUTOLOGICAL-TESTS (assert observable
    // round-trip behaviour against the real backend, not restated
    // constants).
    // ============================================================
    #[tokio::test]
    async fn live_cov1859_store_batch_then_recall_hybrid() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let ctx = CallerContext::for_agent("ai:sal-test");
        let ns = format!("cov1859-batch-{}", uuid::Uuid::new_v4());
        let mems: Vec<Memory> = (0..3)
            .map(|i| {
                sample_memory(
                    &format!("batch-{i}-{}", uuid::Uuid::new_v4()),
                    &ns,
                    &format!("batch title {i}"),
                    "distinctive corpus token qwertyzz for batch hybrid recall",
                )
            })
            .collect();
        let ids = store.store_batch(&ctx, &mems).await.expect("store_batch");
        assert_eq!(ids.len(), 3, "store_batch returns one id per memory");
        for id in &ids {
            assert!(!id.is_empty(), "each batched id is non-empty");
        }
        let filter = {
            let mut __f = Filter::default();
            __f.namespace = Some(ns.clone());
            __f.limit = 10;
            __f
        };
        let hits = store
            .recall_hybrid(&ctx, "qwertyzz", None, &filter)
            .await
            .expect("recall_hybrid");
        assert!(!hits.is_empty(), "hybrid recall surfaces the batched rows");
        assert!(
            hits.iter()
                .all(|(m, score)| m.namespace == ns && score.is_finite()),
            "hits are namespace-scoped with finite scores"
        );
    }

    #[tokio::test]
    async fn live_cov1859_consolidate_merges_sources_into_new_row() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let ctx = CallerContext::for_agent("ai:sal-test");
        let ns = format!("cov1859-consol-{}", uuid::Uuid::new_v4());
        let a = sample_memory(
            &format!("consol-a-{}", uuid::Uuid::new_v4()),
            &ns,
            "source alpha",
            "alpha body about ownership",
        );
        let b = sample_memory(
            &format!("consol-b-{}", uuid::Uuid::new_v4()),
            &ns,
            "source beta",
            "beta body about borrowing",
        );
        let id_a = store.store(&ctx, &a).await.expect("store a");
        let id_b = store.store(&ctx, &b).await.expect("store b");
        let new_id = store
            .consolidate(
                &ctx,
                &[id_a.clone(), id_b.clone()],
                "consolidated summary",
                "a durable digest of alpha and beta",
                &ns,
                &Tier::Long,
                "sal-cov-consolidate",
                "ai:sal-test",
            )
            .await
            .expect("consolidate");
        assert!(!new_id.is_empty(), "consolidate mints a new row id");
        let got = store.get(&ctx, &new_id).await.expect("get consolidated");
        assert_eq!(got.title, "consolidated summary");
        assert!(matches!(got.tier, Tier::Long), "consolidated tier honoured");
    }

    #[tokio::test]
    async fn live_cov1859_forget_requires_filter_then_archives_namespace() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let ctx = CallerContext::for_agent("ai:sal-test");
        // Guard: an all-`None` filter is rejected (never a table-wipe).
        let err = store
            .forget(&ctx, None, None, None, false)
            .await
            .expect_err("all-None forget must be rejected");
        assert!(
            matches!(err, StoreError::InvalidInput { .. }),
            "empty forget filter is InvalidInput, got {err:?}"
        );
        // Seed a namespace then forget it with archival.
        let ns = format!("cov1859-forget-{}", uuid::Uuid::new_v4());
        for i in 0..2 {
            let m = sample_memory(
                &format!("forget-{i}-{}", uuid::Uuid::new_v4()),
                &ns,
                &format!("forget title {i}"),
                "ephemeral body destined for archival",
            );
            store.store(&ctx, &m).await.expect("store");
        }
        let removed = store
            .forget(&ctx, Some(&ns), None, None, true)
            .await
            .expect("forget by namespace");
        assert!(
            removed >= 2,
            "forgot at least the two seeded rows, got {removed}"
        );
        let listed = store
            .list(&ctx, &{
                let mut __f = Filter::default();
                __f.namespace = Some(ns.clone());
                __f.limit = 10;
                __f
            })
            .await
            .expect("list after forget");
        assert!(listed.is_empty(), "namespace is emptied after forget");
    }

    #[tokio::test]
    async fn live_cov1859_link_list_and_verify() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let ctx = CallerContext::for_agent("ai:sal-test");
        let ns = format!("cov1859-links-{}", uuid::Uuid::new_v4());
        let a = sample_memory(
            &format!("lk-a-{}", uuid::Uuid::new_v4()),
            &ns,
            "link-a",
            "body a",
        );
        let b = sample_memory(
            &format!("lk-b-{}", uuid::Uuid::new_v4()),
            &ns,
            "link-b",
            "body b",
        );
        let a_id = store.store(&ctx, &a).await.expect("store a");
        let b_id = store.store(&ctx, &b).await.expect("store b");
        let link = ai_memory_core::models::MemoryLink {
            source_id: a_id.clone(),
            target_id: b_id.clone(),
            relation: ai_memory_core::models::MemoryLinkRelation::RelatedTo,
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
        // list_links scoped to the source memory's namespace surfaces it.
        let listed = store.list_links(Some(&ns)).await.expect("list_links");
        assert!(
            listed
                .iter()
                .any(|l| l.source_id == a_id && l.target_id == b_id),
            "list_links returns the freshly-created edge"
        );
        // verify_link over the source id reports on the edge; an empty
        // filter is rejected.
        let report = store
            .verify_link(VerifyFilter {
                source_id: Some(a_id.clone()),
                ..VerifyFilter::default()
            })
            .await
            .expect("verify_link by source");
        assert_eq!(
            report.source_id, a_id,
            "verify_link resolves the source edge"
        );
        assert_eq!(
            report.target_id, b_id,
            "verify_link resolves the target edge"
        );
        let empty = store.verify_link(VerifyFilter::default()).await;
        assert!(
            matches!(empty, Err(StoreError::InvalidInput { .. })),
            "verify_link with no selectors is InvalidInput"
        );
    }

    #[tokio::test]
    async fn live_cov1859_verify_audit_trail_reports_a_head() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        // The verifier walks the whole signed_events chain and recomputes
        // each row's hash. It must return a coherent report whether the
        // chain is empty or populated; both the unbounded and the
        // since-windowed calls exercise the recompute loop.
        let full = store
            .verify_audit_trail(None, None)
            .await
            .expect("verify full trail");
        assert!(
            full.head_sequence >= 0,
            "head_sequence is non-negative, got {}",
            full.head_sequence
        );
        let windowed = store
            .verify_audit_trail(Some("2000-01-01T00:00:00Z"), None)
            .await
            .expect("verify windowed trail");
        assert!(windowed.head_sequence >= 0, "windowed report is coherent");
    }

    #[tokio::test]
    async fn live_cov1859_find_paths_and_drain_kg_outbox() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let ctx = CallerContext::for_agent("ai:sal-test");
        let ns = format!("cov1859-paths-{}", uuid::Uuid::new_v4());
        let a = sample_memory(
            &format!("p-a-{}", uuid::Uuid::new_v4()),
            &ns,
            "path-a",
            "body a",
        );
        let b = sample_memory(
            &format!("p-b-{}", uuid::Uuid::new_v4()),
            &ns,
            "path-b",
            "body b",
        );
        let a_id = store.store(&ctx, &a).await.expect("store a");
        let b_id = store.store(&ctx, &b).await.expect("store b");
        store
            .link(
                &ctx,
                &ai_memory_core::models::MemoryLink {
                    source_id: a_id.clone(),
                    target_id: b_id.clone(),
                    relation: ai_memory_core::models::MemoryLinkRelation::RelatedTo,
                    created_at: chrono::Utc::now().to_rfc3339(),
                    signature: None,
                    observed_by: None,
                    valid_from: None,
                    valid_until: None,
                    attest_level: None,
                    source_cid: None,
                    target_cid: None,
                },
            )
            .await
            .expect("link a->b");
        // Drain any pending AGE projection work (no-op-safe): exercises the
        // outbox scan + projection loop and returns rows processed.
        let drained = store
            .drain_kg_projection_outbox(100)
            .await
            .expect("drain kg projection outbox");
        assert!(drained <= 100, "drain honours the batch ceiling");
        // #2613 — exercise the `find_paths` DISPATCHER (what production
        // serves), not the deleted `find_paths_cypher`. Since #2582 the
        // dispatcher routes to the relational recursive-CTE over the durable
        // `memory_links` on BOTH `KgBackend` values, so this is the true
        // AGE-fixture path-finding path even though no Cypher is invoked.
        // The source==target shortcut is a trivial one-node path...
        let trivial = store
            .find_paths(&a_id, &a_id, Some(2), Some(5))
            .await
            .expect("find_paths self");
        assert_eq!(
            trivial,
            vec![vec![a_id.clone()]],
            "self path is the single node"
        );
        // ...and a real two-node query walks the A->B edge via the CTE.
        // The link was written to `memory_links` above, so the CTE returns
        // it deterministically regardless of AGE projection state; assert
        // any returned path spans both endpoints.
        match store.find_paths(&a_id, &b_id, Some(3), Some(10)).await {
            Ok(paths) => assert!(
                paths.iter().all(|p| p.len() >= 2),
                "any returned path spans at least the two endpoints"
            ),
            Err(StoreError::BackendUnavailable { .. }) => {}
            Err(other) => panic!("unexpected find_paths error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn live_cov1859_update_with_expected_version_cas() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let ctx = CallerContext::for_agent("ai:sal-test");
        let ns = format!("cov1859-cas-{}", uuid::Uuid::new_v4());
        let id = format!("cas-{}", uuid::Uuid::new_v4());
        let mem = sample_memory(&id, &ns, "cas title", "cas body v1");
        store.store(&ctx, &mem).await.expect("store");
        let base = store.get(&ctx, &id).await.expect("get").version;
        // If-Match with the correct version succeeds and advances it.
        let next = store
            .update_with_expected_version(
                &ctx,
                &id,
                UpdatePatch {
                    content: Some("cas body v2".to_string()),
                    ..UpdatePatch::default()
                },
                Some(base),
            )
            .await
            .expect("expected-version update");
        assert!(
            next > base,
            "version advances past the base, {next} > {base}"
        );
        // A stale If-Match (the now-superseded base version) must not win.
        let stale = store
            .update_with_expected_version(
                &ctx,
                &id,
                UpdatePatch {
                    content: Some("cas body stale".to_string()),
                    ..UpdatePatch::default()
                },
                Some(base),
            )
            .await;
        assert!(stale.is_err(), "a stale If-Match update is rejected");
        let got = store.get(&ctx, &id).await.expect("get after cas");
        assert_eq!(got.content, "cas body v2", "the winning write persists");
    }

    #[tokio::test]
    async fn live_cov1859_update_with_archive_on_supersede() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let ctx = CallerContext::for_agent("ai:sal-test");
        let ns = format!("cov1859-supersede-{}", uuid::Uuid::new_v4());
        let id = format!("sup-{}", uuid::Uuid::new_v4());
        let mem = sample_memory(&id, &ns, "supersede title", "original body");
        store.store(&ctx, &mem).await.expect("store");
        // Append-and-archive: mint a NEW row, archive the OLD one, and wire
        // the supersedes link. Returns (new_id, superseded_old_id).
        let (old_id, new_id) = store
            .update_with_archive_on_supersede(
                &id,
                UpdatePatch {
                    content: Some("revised body".to_string()),
                    ..UpdatePatch::default()
                },
                None,
                ai_memory_core::models::EditSource::Llm,
            )
            .await
            .expect("supersede update");
        assert_eq!(old_id, id, "the superseded row is the original id");
        assert_ne!(new_id, id, "supersede mints a distinct new row id");
        let fresh = store.get(&ctx, &new_id).await.expect("get superseding row");
        assert_eq!(
            fresh.content, "revised body",
            "new row carries the revision"
        );
    }

    #[tokio::test]
    async fn live_cov1859_apply_remote_memory_is_idempotent() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        // Admin ctx: a federation apply is a substrate-privileged write.
        let ctx = CallerContext::for_admin("ai:sal-test");
        let ns = format!("cov1859-remote-{}", uuid::Uuid::new_v4());
        let mem = sample_memory(
            &format!("remote-{}", uuid::Uuid::new_v4()),
            &ns,
            "remote-origin title",
            "remote-origin body from a peer push",
        );
        // First apply INSERTs the row and clears the governance pre-write gate.
        let first = store
            .apply_remote_memory(&ctx, &mem)
            .await
            .expect("apply_remote_memory insert");
        assert!(!first.is_empty(), "insert returns the new id");
        let fetched = store.get(&ctx, &first).await.expect("get applied");
        assert_eq!(fetched.title, "remote-origin title");
        // Re-applying the same (equal updated_at) row is an insert_if_newer
        // NOOP that returns the existing id rather than duplicating.
        let again = store
            .apply_remote_memory(&ctx, &mem)
            .await
            .expect("apply_remote_memory idempotent re-apply");
        assert_eq!(again, first, "idempotent re-apply returns the existing id");
    }

    #[tokio::test]
    async fn live_cov1859_merge_inbound_and_apply_remote_link() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let ctx = CallerContext::for_admin("ai:sal-test");
        let ns = format!("cov1859-merge-{}", uuid::Uuid::new_v4());
        let a = sample_memory(
            &format!("mi-a-{}", uuid::Uuid::new_v4()),
            &ns,
            "merge-a",
            "body a",
        );
        let b = sample_memory(
            &format!("mi-b-{}", uuid::Uuid::new_v4()),
            &ns,
            "merge-b",
            "body b",
        );
        // merge_inbound persists an inbound peer memory and returns its id.
        let a_id = store
            .merge_inbound(&ctx, &a, false)
            .await
            .expect("merge_inbound a");
        let b_id = store
            .merge_inbound(&ctx, &b, false)
            .await
            .expect("merge_inbound b");
        assert!(!a_id.is_empty() && !b_id.is_empty());
        assert_eq!(store.get(&ctx, &a_id).await.expect("get a").namespace, ns);
        // apply_remote_link lands a peer-origin edge with an attest level.
        let link = ai_memory_core::models::MemoryLink {
            source_id: a_id.clone(),
            target_id: b_id.clone(),
            relation: ai_memory_core::models::MemoryLinkRelation::RelatedTo,
            created_at: chrono::Utc::now().to_rfc3339(),
            signature: None,
            observed_by: Some("ai:peer".to_string()),
            valid_from: None,
            valid_until: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        // The `memory_links_attest_signature_atomic_ck` DB constraint ties
        // attest-level and signature together: an unsigned edge carries no
        // signature (which this link has), so we apply it at Unsigned.
        store
            .apply_remote_link(
                &ctx,
                &link,
                ai_memory_core::models::AttestLevel::Unsigned.as_str(),
            )
            .await
            .expect("apply_remote_link");
        let links = store.list_links(Some(&ns)).await.expect("list_links");
        assert!(
            links
                .iter()
                .any(|l| l.source_id == a_id && l.target_id == b_id),
            "the applied remote edge is listed"
        );
    }

    #[tokio::test]
    async fn live_cov1859_reclassify_memory_kind() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let ctx = CallerContext::for_agent("ai:sal-test");
        let ns = format!("cov1859-reclass-{}", uuid::Uuid::new_v4());
        let id = format!("reclass-{}", uuid::Uuid::new_v4());
        // sample_memory defaults to MemoryKind::Observation.
        let mem = sample_memory(&id, &ns, "reclass title", "reclass body");
        store.store(&ctx, &mem).await.expect("store");
        let changed = store
            .reclassify_memory_kind(&ctx, &id, ai_memory_core::models::MemoryKind::Concept)
            .await
            .expect("reclassify_memory_kind");
        assert!(changed, "reclassify reports the row was changed");
        let got = store.get(&ctx, &id).await.expect("get reclassified");
        assert_eq!(
            got.memory_kind,
            ai_memory_core::models::MemoryKind::Concept,
            "the persisted memory_kind is updated"
        );
    }

    // ── #2059 / #2060 — TRACT covenant clauses 1+2, postgres twins ──
    //
    // `consult_why_trace_gate_pg` / `consult_authorship_immutable_gate_pg`
    // are private (module-scoped, no `pub`) thin downcast-and-map wrappers
    // over the shared `crate::storage` gate — the SAME shape as the
    // pre-existing `consult_governance_pre_write_pg`, which likewise has no
    // dedicated in-module unit test (its coverage is transitive via the
    // live-PG `#[tokio::test]` suite above). A direct unit test here would
    // need to mutate the process-global `AI_MEMORY_REQUIRE_WHY_TRACE` /
    // `AI_MEMORY_REQUIRE_IMMUTABLE_AUTHORSHIP` env vars, which is unsafe in
    // this shared multi-threaded `cargo test --lib` binary (see the
    // sqlite-side note in `storage::tests`); the underlying shared gate
    // logic is exhaustively covered by the isolated integration-test
    // process `tests/issue_2059_2060_covenant_write_gates.rs` instead.

    // ---- #3272 / #3286 erasure-primitive data-integrity pins (live PG) -----

    /// #3272 C-1 — `apply_remote_deletion` of an id whose live row is ALREADY
    /// GONE but whose `namespace_meta.standard_id` still dangles at it (#1642)
    /// MUST still sever the pointer to the #2503 severed floor. Pre-fix
    /// `pg_hard_delete_in_tx` returned before the sever when the leaf was None.
    #[tokio::test]
    async fn apply_remote_deletion_of_gone_id_still_severs_namespace_meta_pg_3272() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let ctx = CallerContext::for_agent("ai:sal-test");
        let unique = uuid::Uuid::new_v4();
        let ns = format!("c1-sever-3272-{unique}");
        let sid = format!("c1std-{unique}");
        let standard = sample_memory(&sid, &ns, "std", "namespace governance standard");
        store.store(&ctx, &standard).await.expect("store standard");
        store
            .set_namespace_standard(&ctx, &ns, &sid, None)
            .await
            .expect("set standard");
        // Create the #1642 dangling state: drop the memories row WITHOUT the
        // sever funnel, leaving namespace_meta.standard_id pointing at it.
        sqlx::query("DELETE FROM memories WHERE id = $1")
            .bind(&sid)
            .execute(&store.pool)
            .await
            .expect("raw delete memories row");
        let (dangling,): (bool,) = sqlx::query_as(
            "SELECT EXISTS(SELECT 1 FROM namespace_meta WHERE namespace = $1 AND standard_id = $2)",
        )
        .bind(&ns)
        .bind(&sid)
        .fetch_one(&store.pool)
        .await
        .expect("dangling probe");
        assert!(
            dangling,
            "precondition: pointer dangles at the already-gone id"
        );
        // The federated deletions[] lane for an already-gone id.
        let removed = store
            .apply_remote_deletion(&ctx, &sid)
            .await
            .expect("apply_remote_deletion");
        assert!(!removed, "no live row remained to delete");
        let (still_points,): (bool,) = sqlx::query_as(
            "SELECT EXISTS(SELECT 1 FROM namespace_meta WHERE namespace = $1 AND standard_id = $2)",
        )
        .bind(&ns)
        .bind(&sid)
        .fetch_one(&store.pool)
        .await
        .expect("post-sever probe");
        assert!(
            !still_points,
            "#3272 C-1: sever must run unconditionally even when the row is gone"
        );
        // Cleanup.
        let _ = sqlx::query("DELETE FROM namespace_meta WHERE namespace = $1")
            .bind(&ns)
            .execute(&store.pool)
            .await;
    }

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
        let (dedup,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*)::bigint FROM transcript_line_dedup WHERE memory_id = $1",
        )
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

    /// #2315 — AGE projection integrity across the manual archive round
    /// trip. (a) `archive_by_ids` must UNPROJECT the archived memories
    /// (pre-fix it was the only hard-delete path skipping
    /// `unproject_memory_from_age`, leaving ghost `:Memory` nodes/edges
    /// AGE-routed kg_query kept returning); (b) `archive_restore` must
    /// RE-PROJECT the restored edges (pre-fix the relational rows returned
    /// but the AGE current view permanently missed them). Requires an
    /// AGE-enabled postgres (`AI_MEMORY_TEST_AGE_URL`); skips cleanly
    /// otherwise, including when the target resolves to the CTE backend.
    #[tokio::test]
    async fn archive_round_trip_keeps_age_projection_consistent_2315() {
        let Some(url) = std::env::var("AI_MEMORY_TEST_AGE_URL").ok() else {
            eprintln!("skip: AI_MEMORY_TEST_AGE_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        if !matches!(store.kg_backend, KgBackend::Age) {
            eprintln!("skip: AI_MEMORY_TEST_AGE_URL target did not resolve KgBackend::Age");
            return;
        }
        let ctx = CallerContext::for_agent("ai:sal-test");
        let unique = uuid::Uuid::new_v4();
        let ns = format!("age-2315-{unique}");
        let a_id = format!("age2315-a-{unique}");
        let b_id = format!("age2315-b-{unique}");
        let a = sample_memory(&a_id, &ns, "age-a", "age projection endpoint a");
        let b = sample_memory(&b_id, &ns, "age-b", "age projection endpoint b");
        store.store(&ctx, &a).await.expect("store a");
        store.store(&ctx, &b).await.expect("store b");
        let link = ai_memory_core::models::MemoryLink {
            source_id: a_id.clone(),
            target_id: b_id.clone(),
            relation: ai_memory_core::models::MemoryLinkRelation::RelatedTo,
            created_at: chrono::Utc::now().to_rfc3339(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        store.link(&ctx, &link).await.expect("link a->b");
        let before = store.kg_query(&a_id, 2).await.expect("kg_query before");
        assert!(
            before.iter().any(|r| r.target_id == b_id),
            "sanity: the A->B edge is AGE-visible after link()"
        );

        // (a) archive both endpoints — the AGE view must go EMPTY (no
        // ghost node/edge for a non-live memory).
        let moved = store
            .archive_by_ids(&ctx, &[a_id.clone(), b_id.clone()], Some("test-2315"))
            .await
            .expect("archive_by_ids");
        assert_eq!(moved, 2);
        let ghost = store.kg_query(&a_id, 2).await.expect("kg_query archived");
        assert!(
            ghost.is_empty(),
            "archive_by_ids must unproject — no ghost AGE edges for archived rows"
        );

        // (b) restore both — the edge returns relationally AND in the AGE
        // current view (re-projection).
        assert!(store.archive_restore(&ctx, &a_id).await.expect("restore a"));
        assert!(store.archive_restore(&ctx, &b_id).await.expect("restore b"));
        let after = store.kg_query(&a_id, 2).await.expect("kg_query restored");
        assert!(
            after.iter().any(|r| r.target_id == b_id),
            "archive_restore must re-project the restored A->B edge into AGE"
        );

        // Cleanup.
        let _ = sqlx::query("DELETE FROM memories WHERE namespace = $1")
            .bind(&ns)
            .execute(&store.pool)
            .await;
        let _ =
            sqlx::query("DELETE FROM archived_memory_links WHERE source_id = $1 OR target_id = $1")
                .bind(&a_id)
                .execute(&store.pool)
                .await;
    }
}
