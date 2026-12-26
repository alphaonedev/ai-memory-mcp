// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::store::{
    MemoryStoreArchivePortability, MemoryStoreBatchEmbed, MemoryStoreCognition,
    MemoryStoreCoordination, MemoryStoreCore, MemoryStoreFederation, MemoryStoreGovernance,
    MemoryStoreIdentity, MemoryStoreIntrospectionKg, MemoryStoreSafety,
};

#[tokio::test]
async fn fx_c2_batch5_approve_with_approver_type_matches_governance_path() {
    // The `approve_with_approver_type` trait method is a nominal
    // alias for `governance_approve_with_consensus`; under Human
    // approver_type the result is identical.
    use crate::models::GovernedAction;
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let pid = {
        let conn = store.state.lock().await;
        let pid = db::queue_pending_action(
            &conn,
            GovernedAction::Store,
            "ns-approve-alias",
            None,
            "alice",
            &serde_json::json!({"title":"t","content":"c"}),
        )
        .expect("queue");
        // #1787 — the Human arm now gates under the multi-tenant opt-in
        // (reject self-approval + require a registered approver). Register
        // the (non-requester) approver so this test is deterministic
        // regardless of a leaked AI_MEMORY_AGENT_ID from a concurrent test.
        db::register_agent(&conn, "approver", "ai:generic", &[]).ok();
        pid
    };
    let outcome = store
        .approve_with_approver_type(&ctx, &pid, "approver")
        .await
        .expect("approve_with_approver_type");
    assert!(matches!(outcome, crate::store::ApproveOutcome::Approved));
}

// =================================================================
// v1.0.0 #3448 — SAL port of the #3388 approver-gated reject.
//
// The store trait surface is the multi-tenant daemon, so the gate is
// UNCONDITIONAL here (`ApproveSurface::Http`), exactly as the
// `approve_with_approver_type` override above. These pin sqlite's half
// of the backend parity the postgres suite
// (`tests/reject_approver_gate_3448_pg.rs`) pins for the other half.
// =================================================================

/// #3448 DENIED — the requester may not veto their own action through the
/// store surface, exactly as `approve_with_approver_type` refuses them.
#[tokio::test]
async fn reject_with_approver_type_refuses_requester_self_veto_3448() {
    use crate::models::GovernedAction;
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice3448");
    let pid = {
        let conn = store.state.lock().await;
        let pid = db::queue_pending_action(
            &conn,
            GovernedAction::Store,
            "ns-reject-self-3448",
            None,
            "alice3448",
            &serde_json::json!({"title":"t","content":"c"}),
        )
        .expect("queue");
        // Registered, so only the separation-of-duties rule can refuse.
        db::register_agent(&conn, "alice3448", "ai:generic", &[]).ok();
        pid
    };
    let outcome = store
        .reject_with_approver_type(&ctx, &pid, "alice3448")
        .await
        .expect("reject_with_approver_type");
    match outcome {
        crate::store::RejectOutcome::Refused(reason) => assert!(
            reason.contains("self-approval"),
            "expected the self-veto refusal, got: {reason}"
        ),
        other => panic!("expected Refused, got {other:?}"),
    }
    let conn = store.state.lock().await;
    let pa = db::get_pending_action(&conn, &pid)
        .expect("read")
        .expect("row present");
    assert_eq!(pa.status, "pending", "a refused veto must not decide");
    assert!(pa.decided_by.is_none(), "no decider may be recorded");
}

/// #3448 DENIED — an unregistered non-requester may not veto.
#[tokio::test]
async fn reject_with_approver_type_refuses_unregistered_approver_3448() {
    use crate::models::GovernedAction;
    let store = fresh_store();
    let ctx = CallerContext::for_agent("mallory3448");
    let pid = {
        let conn = store.state.lock().await;
        db::queue_pending_action(
            &conn,
            GovernedAction::Store,
            "ns-reject-unreg-3448",
            None,
            "alice3448",
            &serde_json::json!({"title":"t","content":"c"}),
        )
        .expect("queue")
    };
    let outcome = store
        .reject_with_approver_type(&ctx, &pid, "mallory3448")
        .await
        .expect("reject_with_approver_type");
    match outcome {
        crate::store::RejectOutcome::Refused(reason) => assert!(
            reason.contains("is not a registered agent"),
            "expected the unregistered-approver refusal, got: {reason}"
        ),
        other => panic!("expected Refused, got {other:?}"),
    }
    let conn = store.state.lock().await;
    let pa = db::get_pending_action(&conn, &pid)
        .expect("read")
        .expect("row present");
    assert_eq!(pa.status, "pending", "a refused veto must not decide");
}

/// #3448 ALLOWED — a registered non-requester approver still vetoes, and
/// an absent id stays a `NotFound` no-op rather than becoming a refusal.
#[tokio::test]
async fn reject_with_approver_type_allows_registered_approver_3448() {
    use crate::models::GovernedAction;
    let store = fresh_store();
    let ctx = CallerContext::for_agent("bob3448");
    let pid = {
        let conn = store.state.lock().await;
        let pid = db::queue_pending_action(
            &conn,
            GovernedAction::Store,
            "ns-reject-ok-3448",
            None,
            "alice3448",
            &serde_json::json!({"title":"t","content":"c"}),
        )
        .expect("queue");
        db::register_agent(&conn, "bob3448", "ai:generic", &[]).ok();
        pid
    };
    let outcome = store
        .reject_with_approver_type(&ctx, &pid, "bob3448")
        .await
        .expect("reject_with_approver_type");
    assert_eq!(outcome, crate::store::RejectOutcome::Rejected);
    {
        let conn = store.state.lock().await;
        let pa = db::get_pending_action(&conn, &pid)
            .expect("read")
            .expect("row present");
        assert_eq!(pa.status, "rejected");
        assert_eq!(pa.decided_by.as_deref(), Some("bob3448"));
    }
    // Second call: already decided collapses to NotFound (the handlers'
    // existing 404 envelope), never to a refusal.
    let repeat = store
        .reject_with_approver_type(&ctx, &pid, "bob3448")
        .await
        .expect("reject_with_approver_type second");
    assert_eq!(repeat, crate::store::RejectOutcome::NotFound);
}

#[tokio::test]
async fn fx_c2_batch5_execute_pending_action_sqlite_override() {
    // Before FX-C2-batch5 the SqliteStore relied on the trait
    // default (UnsupportedCapability); this test pins the new
    // override.
    use crate::models::GovernedAction;
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let memory_payload = serde_json::to_value(test_memory("fx-c2-b5-exec", "executed payload"))
        .expect("serialize memory");
    let pid = {
        let conn = store.state.lock().await;
        let pid = db::queue_pending_action(
            &conn,
            GovernedAction::Store,
            "alphaone",
            None,
            "alice",
            &memory_payload,
        )
        .expect("queue");
        // #1787 — register a non-requester approver ("alice" is the
        // requester here) so the Human-arm opt-in gate (reject self-approval
        // + require a registered approver) cannot reject this approval under
        // a leaked AI_MEMORY_AGENT_ID from a concurrent test.
        db::register_agent(&conn, "approver", "ai:generic", &[]).ok();
        // #1796 — Http surface enforces unconditionally; a registered
        // non-requester approver ("approver" != requester "alice") approves
        // deterministically regardless of any leaked AI_MEMORY_AGENT_ID.
        db::approve_with_approver_type(&conn, &pid, "approver", db::ApproveSurface::Http)
            .expect("approve");
        pid
    };
    let executed = store
        .execute_pending_action(&ctx, &pid)
        .await
        .expect("execute_pending_action");
    // Store action returns the resulting memory id.
    assert!(executed.is_some(), "store action must return a memory id");
}

#[tokio::test]
async fn fx_c2_batch5_kg_query_returns_outbound_neighbors() {
    // Insert a source memory + a target + a related_to link; the
    // trait method must surface the neighbor through the CTE
    // traversal.
    use crate::models::{MemoryLink, MemoryLinkRelation};
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let src = store
        .store(&ctx, &test_memory("kg-src", "source body"))
        .await
        .expect("src");
    let dst = store
        .store(&ctx, &test_memory("kg-dst", "target body"))
        .await
        .expect("dst");
    let now = chrono::Utc::now().to_rfc3339();
    let link = MemoryLink {
        source_id: src.clone(),
        target_id: dst.clone(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: now.clone(),
        valid_from: Some(now.clone()),
        valid_until: None,
        observed_by: Some("alice".to_string()),
        attest_level: Some("unsigned".to_string()),
        signature: None,
        source_cid: None,
        target_cid: None,
    };
    store.link(&ctx, &link).await.expect("link");
    let rows = store.kg_query(&src, 2, false).await.expect("kg_query");
    assert_eq!(rows.len(), 1, "exactly one neighbor expected");
    assert_eq!(rows[0].target_id, dst);
    assert_eq!(rows[0].depth, 1);
}

#[tokio::test]
async fn fx_c2_batch5_kg_timeline_orders_by_valid_from() {
    // Two outbound assertions with explicit valid_from; the
    // timeline must surface them in ASC order. We write the
    // memory_links rows directly so we can pin valid_from
    // explicitly (the `link` trait method does not surface a
    // valid_from override).
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let src = store
        .store(&ctx, &test_memory("tl-src", "tl source body"))
        .await
        .expect("src");
    let dst_old = store
        .store(&ctx, &test_memory("tl-dst-old", "tl old body"))
        .await
        .expect("dst-old");
    let dst_new = store
        .store(&ctx, &test_memory("tl-dst-new", "tl new body"))
        .await
        .expect("dst-new");
    {
        let conn = store.state.lock().await;
        conn.execute(
            "INSERT INTO memory_links \
             (source_id, target_id, relation, created_at, valid_from, attest_level) \
             VALUES (?1, ?2, 'related_to', ?3, ?4, 'unsigned')",
            rusqlite::params![
                &src,
                &dst_new,
                "2030-01-02T00:00:01Z",
                "2030-01-02T00:00:00Z"
            ],
        )
        .expect("insert new link");
        conn.execute(
            "INSERT INTO memory_links \
             (source_id, target_id, relation, created_at, valid_from, attest_level) \
             VALUES (?1, ?2, 'related_to', ?3, ?4, 'unsigned')",
            rusqlite::params![
                &src,
                &dst_old,
                "2030-01-01T00:00:01Z",
                "2030-01-01T00:00:00Z"
            ],
        )
        .expect("insert old link");
    }
    let events = store
        .kg_timeline(&src, None, None, None)
        .await
        .expect("kg_timeline");
    assert_eq!(events.len(), 2, "two timeline events expected");
    assert_eq!(events[0].target_id, dst_old, "older event first");
    assert_eq!(events[1].target_id, dst_new, "newer event second");
}

#[tokio::test]
async fn fx_c2_batch5_entity_register_creates_new_entity() {
    // Idempotent registration creates a new row on first call.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let reg = store
        .entity_register(
            &ctx,
            "Acme Corp",
            "alphaone-test",
            &["ACME".to_string(), "acme-corp".to_string()],
            &serde_json::json!({"website":"https://acme.example"}),
            Some("alice"),
        )
        .await
        .expect("entity_register");
    assert!(reg.created, "first registration must create the entity row");
    assert_eq!(reg.canonical_name, "Acme Corp");
    assert_eq!(reg.namespace, "alphaone-test");
    assert!(reg.aliases.iter().any(|a| a == "ACME"));
}

#[tokio::test]
async fn fx_c2_batch5_entity_register_unions_aliases_on_reregister() {
    // Second call with new aliases merges into the existing row.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    store
        .entity_register(
            &ctx,
            "BetaCo",
            "alphaone-test",
            &["beta".to_string()],
            &serde_json::json!({}),
            Some("alice"),
        )
        .await
        .expect("first");
    let reg = store
        .entity_register(
            &ctx,
            "BetaCo",
            "alphaone-test",
            &["BETA-CORP".to_string()],
            &serde_json::json!({}),
            Some("alice"),
        )
        .await
        .expect("reregister");
    assert!(!reg.created, "re-registration must NOT create a new row");
    assert!(reg.aliases.iter().any(|a| a == "beta"));
    assert!(reg.aliases.iter().any(|a| a == "BETA-CORP"));
}

#[tokio::test]
async fn fx_c2_batch5_list_archived_returns_archived_rows() {
    // Insert + archive a memory; list_archived must surface it.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let id = store
        .store(&ctx, &test_memory("archived-row", "to be archived"))
        .await
        .expect("store");
    // Forget with archive=true so the row lands on archived_memories.
    let archived = store
        .forget(&ctx, Some("sal-test"), None, None, true)
        .await
        .expect("forget");
    assert!(archived > 0, "forget must archive at least one row");
    let listed = store
        .list_archived(Some("sal-test"), 100, 0)
        .await
        .expect("list_archived");
    assert_eq!(listed.len(), 1, "one archived row expected");
    let row = &listed[0];
    assert_eq!(
        row.get("id").and_then(|v| v.as_str()),
        Some(id.as_str()),
        "archived row id must match"
    );
}

#[tokio::test]
async fn fx_c2_batch5_list_archived_namespace_filter_excludes_other_tenants() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mut m = test_memory("ns-a-row", "body");
    m.namespace = "tenant-a".to_string();
    store.store(&ctx, &m).await.expect("store-a");
    let mut m2 = test_memory("ns-b-row", "body");
    m2.namespace = "tenant-b".to_string();
    store.store(&ctx, &m2).await.expect("store-b");
    store
        .forget(&ctx, Some("tenant-a"), None, None, true)
        .await
        .expect("forget-a");
    store
        .forget(&ctx, Some("tenant-b"), None, None, true)
        .await
        .expect("forget-b");
    let tenant_a = store
        .list_archived(Some("tenant-a"), 100, 0)
        .await
        .expect("list a");
    assert_eq!(tenant_a.len(), 1);
    assert_eq!(
        tenant_a[0].get("namespace").and_then(|v| v.as_str()),
        Some("tenant-a")
    );
    let global = store.list_archived(None, 100, 0).await.expect("list all");
    assert_eq!(global.len(), 2, "global list must surface both tenants");
}

#[test]
fn phase2_run_write_op_ok_err_panic_and_open_tx_rollback() {
    let mut conn = crate::db::open(std::path::Path::new(":memory:")).expect("open mem");
    let val = run_write_op(&mut conn, |_| Ok(7_u32)).expect("ok write");
    assert_eq!(val, 7);

    let err = run_write_op::<()>(&mut conn, |_| {
        Err(StoreError::NotFound {
            id: "missing".to_string(),
        })
    })
    .unwrap_err();
    assert!(matches!(err, StoreError::NotFound { .. }));

    let str_panic = run_write_op::<()>(&mut conn, |_| panic!("boom-str")).unwrap_err();
    assert!(str_panic.to_string().contains("boom-str"), "{str_panic}");
    assert!(conn.is_autocommit());

    let owned_panic = run_write_op::<()>(&mut conn, |_| panic!("{}", "boom-owned")).unwrap_err();
    assert!(
        owned_panic.to_string().contains("boom-owned"),
        "{owned_panic}"
    );

    let non_str_panic =
        run_write_op::<()>(&mut conn, |_| std::panic::panic_any(42_usize)).unwrap_err();
    assert!(
        non_str_panic.to_string().contains("non-string panic"),
        "{non_str_panic}"
    );

    let leaked_tx = run_write_op(&mut conn, |c| {
        c.execute_batch("BEGIN IMMEDIATE").map_err(box_err)?;
        Ok(())
    })
    .unwrap_err();
    assert!(
        leaked_tx.to_string().contains("open transaction"),
        "{leaked_tx}"
    );
    assert!(
        conn.is_autocommit(),
        "run_write_op must sweep open transaction back to autocommit"
    );
}

#[test]
fn phase2_run_read_op_ok_err_and_panics() {
    assert_eq!(run_read_op(|| Ok(9_u32)).expect("ok read"), 9);
    assert!(matches!(
        run_read_op::<()>(|| Err(StoreError::NotFound {
            id: "missing".to_string(),
        })),
        Err(StoreError::NotFound { .. })
    ));
    let p1 = run_read_op::<()>(|| panic!("read-boom")).unwrap_err();
    assert!(p1.to_string().contains("read-boom"), "{p1}");
    let p2 = run_read_op::<()>(|| panic!("{}", "read-owned")).unwrap_err();
    assert!(p2.to_string().contains("read-owned"), "{p2}");
    let p3 = run_read_op::<()>(|| std::panic::panic_any(7_u32)).unwrap_err();
    assert!(p3.to_string().contains("non-string panic"), "{p3}");
}

#[tokio::test]
async fn phase2_map_worker_join_covers_ok_err_panic_and_abort() {
    let ok = map_worker_join(Ok(Ok(11_u32)), "write").expect("ok");
    assert_eq!(ok, 11);
    assert!(matches!(
        map_worker_join::<()>(
            Ok(Err(StoreError::NotFound {
                id: "missing".to_string(),
            })),
            "read",
        ),
        Err(StoreError::NotFound { .. })
    ));

    let panicked: Result<StoreResult<()>, tokio::task::JoinError> = tokio::spawn(async {
        panic!("join-boom");
    })
    .await;
    let err = map_worker_join(panicked, "write").unwrap_err();
    assert!(
        err.to_string().contains("sqlite write worker join error"),
        "{err}"
    );

    let handle = tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        Ok::<(), StoreError>(())
    });
    handle.abort();
    let aborted = handle.await;
    let abort_err = map_worker_join(aborted, "read").unwrap_err();
    assert!(
        abort_err
            .to_string()
            .contains("sqlite read worker join error"),
        "{abort_err}"
    );
}

#[tokio::test]
async fn phase2_sqlite_store_pool_helpers_and_read_only_open() {
    assert!(SqliteStore::is_in_memory(std::path::Path::new("")));
    assert!(SqliteStore::is_in_memory(std::path::Path::new(":memory:")));
    assert!(SqliteStore::is_in_memory(std::path::Path::new(
        "file:memdb1?mode=memory"
    )));
    assert!(SqliteStore::is_in_memory(std::path::Path::new(
        "file::memory:?cache=shared"
    )));
    assert!(!SqliteStore::is_in_memory(std::path::Path::new(
        "regular.db"
    )));

    assert!(SqliteStore::open_read_pool(std::path::Path::new(":memory:")).is_none());
    let missing = std::path::PathBuf::from("nonexistent-dir-10749/missing.db");
    assert!(SqliteStore::open_read_pool(&missing).is_none());
    assert!(SqliteStore::open_existing_read_only(&missing).is_err());

    let mem_store = SqliteStore::open(":memory:").expect("open mem");
    assert_eq!(mem_store.read_pool_size(), 0);
    assert_eq!(mem_store.path(), std::path::Path::new(":memory:"));

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let store = SqliteStore::open(tmp.path()).expect("open file store");
    assert!(
        store.read_pool_size() > 0,
        "file-backed store must open WAL read pool"
    );
    assert_eq!(store.path(), tmp.path());

    let ctx = CallerContext::for_agent("alice");
    let id = store
        .store(&ctx, &test_memory("ro-title", "ro-body"))
        .await
        .expect("store row");

    let ro = SqliteStore::open_existing_read_only(tmp.path()).expect("open read-only");
    assert_eq!(ro.read_pool_size(), 0);
    assert_eq!(ro.path(), tmp.path());
    let fetched = ro.get(&ctx, &id).await.expect("ro get");
    assert_eq!(fetched.title, "ro-title");
}

#[tokio::test]
async fn phase2_with_write_and_with_read_cover_wal_pool_and_memory_fallback() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let file_store = SqliteStore::open(tmp.path()).expect("open file");
    let mem_store = SqliteStore::open(":memory:").expect("open mem");

    for store in [&file_store, &mem_store] {
        let v = store.with_write(|_| Ok(1_u32)).await.expect("write ok");
        assert_eq!(v, 1);
        assert!(matches!(
            store
                .with_write::<(), _>(|_| Err(StoreError::NotFound {
                    id: "missing".to_string(),
                }))
                .await,
            Err(StoreError::NotFound { .. })
        ));
        let wp = store
            .with_write::<(), _>(|_| panic!("with-write-panic"))
            .await
            .unwrap_err();
        assert!(wp.to_string().contains("with-write-panic"), "{wp}");
        let wl = store
            .with_write(|c| {
                c.execute_batch("BEGIN IMMEDIATE").map_err(box_err)?;
                Ok(())
            })
            .await
            .unwrap_err();
        assert!(wl.to_string().contains("open transaction"), "{wl}");
        // Subsequent write still succeeds cleanly after panic and rollback.
        assert_eq!(store.with_write(|_| Ok(2_u32)).await.expect("post-heal"), 2);

        let rv = store.with_read(|_| Ok(3_u32)).await.expect("read ok");
        assert_eq!(rv, 3);
        assert!(matches!(
            store
                .with_read::<(), _>(|_| Err(StoreError::NotFound {
                    id: "missing".to_string(),
                }))
                .await,
            Err(StoreError::NotFound { .. })
        ));
        let rp = store
            .with_read::<(), _>(|_| panic!("with-read-panic"))
            .await
            .unwrap_err();
        assert!(rp.to_string().contains("with-read-panic"), "{rp}");
    }
}

#[tokio::test]
async fn phase2_with_write_auth_bridges_allow_deny_and_contain_panics() {
    let store = SqliteStore::open(":memory:").expect("open mem");

    let allowed = store
        .with_write_ns_auth(&|ns| ns == "allowed-ns", |_conn, auth| {
            Ok(auth("allowed-ns"))
        })
        .await
        .expect("ns auth allow");
    assert!(allowed);

    let denied = store
        .with_write_ns_auth(&|ns| ns == "allowed-ns", |_conn, auth| Ok(auth("other-ns")))
        .await
        .expect("ns auth deny");
    assert!(!denied);

    let ns_panic = store
        .with_write_ns_auth::<(), _>(&|_| true, |_conn, _auth| panic!("ns-auth-panic"))
        .await
        .unwrap_err();
    assert!(ns_panic.to_string().contains("ns-auth-panic"), "{ns_panic}");

    let by_id_ok = store
        .with_write_by_id_auth(&|id, ns| id == "m-1" && ns == "ns-1", |_conn, auth| {
            Ok((auth("m-1", "ns-1"), auth("m-2", "ns-1")))
        })
        .await
        .expect("by-id auth");
    assert_eq!(by_id_ok, (true, false));

    let by_id_panic = store
        .with_write_by_id_auth::<(), _>(&|_, _| true, |_conn, _auth| panic!("by-id-auth-panic"))
        .await
        .unwrap_err();
    assert!(
        by_id_panic.to_string().contains("by-id-auth-panic"),
        "{by_id_panic}"
    );
}

#[tokio::test]
async fn phase2_with_vector_index_recall_hybrid_covers_allowlist_unfiltered_and_none() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let base_store = SqliteStore::open(tmp.path()).expect("open file");
    let ctx = CallerContext::for_agent("alice");
    let mut m = test_memory("vec-title", "vector searchable content");
    m.namespace = "vec-ns".to_string();
    let emb = vec![1.0_f32, 0.0, 0.0, 0.0];
    let id = base_store.store(&ctx, &m).await.expect("store row");
    base_store
        .update_embedding(&ctx, &id, Some(&emb), "test-space:4")
        .await
        .expect("update_embedding");

    // SharedVectorIndex(None) falls back to linear scan cleanly.
    let none_vi: SharedVectorIndex = Arc::new(tokio::sync::RwLock::new(None));
    let none_store = SqliteStore::open(tmp.path())
        .expect("reopen")
        .with_vector_index(none_vi);
    let filter_ns = {
        let mut __f = Filter::default();
        __f.namespace = Some("vec-ns".to_string());
        __f.limit = 5;
        __f
    };
    let hits_none = none_store
        .recall_hybrid(&ctx, "unrelated-fts-query", Some(&emb), &filter_ns)
        .await
        .expect("recall with None vi");
    assert!(hits_none.iter().any(|(row, _)| row.id == id));

    // SharedVectorIndex(Some(idx)) with namespace allowlist + unfiltered + bypass.
    let idx = crate::hnsw::VectorIndex::build(vec![(id.clone(), emb.clone())]);
    let some_vi: SharedVectorIndex = Arc::new(tokio::sync::RwLock::new(Some(Box::new(idx))));
    let wired = SqliteStore::open(tmp.path())
        .expect("reopen wired")
        .with_vector_index(some_vi);
    let hits_ns = wired
        .recall_hybrid(&ctx, "unrelated-fts-query", Some(&emb), &filter_ns)
        .await
        .expect("recall wired ns");
    assert!(hits_ns.iter().any(|(row, _)| row.id == id));

    let mut bypass_ctx = CallerContext::for_agent("admin");
    bypass_ctx.bypass_visibility = true;
    let filter_all = {
        let mut __f = Filter::default();
        __f.namespace = None;
        __f.limit = 0;
        __f
    };
    let hits_all = wired
        .recall_hybrid(&bypass_ctx, "unrelated-fts-query", Some(&emb), &filter_all)
        .await
        .expect("recall wired unfiltered");
    assert!(hits_all.iter().any(|(row, _)| row.id == id));

    // Capabilities + get_any sanity on file-backed WAL pool.
    let caps = wired.capabilities();
    assert!(caps.contains(Capabilities::FULLTEXT));
    let fetched_any = wired.get_any(&id).await.expect("get_any");
    assert!(fetched_any.is_some());
}

#[tokio::test]
async fn phase2_sqlite_store_sal_read_and_write_wrappers() {
    let store = SqliteStore::open(":memory:").expect("open mem");
    let ctx = CallerContext::for_agent("alice");
    let older = (chrono::Utc::now() - chrono::Duration::seconds(10)).to_rfc3339();
    let newer = chrono::Utc::now().to_rfc3339();

    let mut src = test_memory("sal-src", "source memory body");
    src.created_at = newer.clone();
    src.updated_at = newer;
    let mut dst = test_memory("sal-dst", "target memory body");
    dst.metadata = serde_json::json!({"agent_id": "alice", "scope": "collective"});
    dst.created_at = older.clone();
    dst.updated_at = older;
    let dst_id = store.store(&ctx, &dst).await.expect("store dst");
    let src_id = store.store(&ctx, &src).await.expect("store src");

    let link = MemoryLink {
        source_id: src_id.clone(),
        target_id: dst_id.clone(),
        relation: crate::models::MemoryLinkRelation::ReflectsOn,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        observed_by: Some("alice".to_string()),
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    store.link(&ctx, &link).await.expect("link reflects_on");
    let outbound = store
        .list_outbound_reflects_on(&src_id)
        .await
        .expect("list_outbound_reflects_on");
    assert_eq!(outbound.len(), 1);
    assert_eq!(outbound[0].target_id, dst_id);

    assert!(
        store
            .fetch_transcript_content("missing-transcript-id")
            .await
            .expect("fetch_transcript_content")
            .is_none()
    );

    let nonce = uuid::Uuid::new_v4().to_string();
    let nonce_key = crate::identity::replay::NonceClaimKey::for_unverified_peer("peer-a", &nonce)
        .expect("nonce key");
    let first_claim = store
        .federation_nonce_claim(&nonce_key)
        .await
        .expect("first nonce claim");
    assert_eq!(first_claim, crate::identity::replay::NonceClaim::Claimed);
    let dup_claim = store
        .federation_nonce_claim(&nonce_key)
        .await
        .expect("dup nonce claim");
    assert_eq!(
        dup_claim,
        crate::identity::replay::NonceClaim::AlreadyClaimed
    );

    assert!(matches!(
        store.list_memories_after_seq(-1, 10).await,
        Err(StoreError::InvalidInput { .. })
    ));
    let page = store
        .list_memories_after_seq(0, 10)
        .await
        .expect("list_memories_after_seq");
    assert!(page.memories.len() >= 2);

    let _anc = store
        .namespace_governing_ancestor("sal-test/child")
        .await
        .expect("namespace_governing_ancestor");

    let nss = store
        .forget_distinct_namespaces(Some("sal"), Some(&Tier::Mid))
        .await
        .expect("forget_distinct_namespaces");
    assert!(nss.contains(&"sal-test".to_string()));

    assert!(
        store
            .action_list(&ctx, Some("sal-test"), None, 10)
            .await
            .expect("action_list")
            .is_empty()
    );
    assert!(
        store
            .signal_thread(&ctx, "corr-none")
            .await
            .expect("signal_thread")
            .is_empty()
    );
    assert!(
        store
            .checkpoint_list(&ctx, "sal-test", None, 10)
            .await
            .expect("checkpoint_list")
            .is_empty()
    );
    assert!(
        store
            .checkpoint_query(&ctx, "sal-test", None, None, 10)
            .await
            .expect("checkpoint_query")
            .is_empty()
    );
    assert!(
        store
            .routine_run_get(&ctx, "run-none")
            .await
            .expect("routine_run_get")
            .is_none()
    );
    assert!(
        store
            .routine_runs_for(&ctx, "routine-none", 10)
            .await
            .expect("routine_runs_for")
            .is_empty()
    );

    let _decontam = store
        .decontaminate_subtree(&ctx, &src_id, 4, true, None)
        .await
        .expect("decontaminate_subtree dry-run");
    let _rewind = store
        .swarm_rewind_with_auto_freeze(&ctx, &src_id, 4, "all", &[], false, true)
        .await
        .expect("swarm_rewind_with_auto_freeze dry-run");

    let corr = store
        .corroborate_memory(
            &ctx,
            &crate::corroboration::CorroborateInput {
                memory_id: dst_id.clone(),
                writer_id: "bob".to_string(),
                model_family: Some("claude".to_string()),
                evidence: Some("verified".to_string()),
                source_memory_id: None,
                operator_endorsed: false,
            },
            crate::corroboration::ResolvedCorroborationConfig::default(),
        )
        .await
        .expect("corroborate_memory");
    assert_eq!(corr.memory_id, dst_id);
}
