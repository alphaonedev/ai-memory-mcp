// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::store::{
    MemoryStoreArchivePortability, MemoryStoreCognition, MemoryStoreCore, MemoryStoreFederation,
    MemoryStoreGovernance, MemoryStoreIdentity,
};

#[tokio::test]
async fn get_links_for_anchor_returns_inbound_and_outbound() {
    // v0.7.0 ARCH-2 followup (FX-C2) — per-anchor probe must
    // return BOTH the outbound (source==anchor) and inbound
    // (target==anchor) edges, mirroring `db::get_links`. Pins the
    // SQLite half of the cross-backend parity contract.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let a = test_memory("anchor", "central memory for the probe");
    let b = test_memory("downstream", "memory that anchor points to");
    let c = test_memory("upstream", "memory that points to anchor");
    let a_id = store.store(&ctx, &a).await.expect("store anchor");
    let b_id = store.store(&ctx, &b).await.expect("store downstream");
    let c_id = store.store(&ctx, &c).await.expect("store upstream");
    // anchor -> downstream
    store
        .link(
            &ctx,
            &MemoryLink {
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
            },
        )
        .await
        .expect("link a->b");
    // upstream -> anchor
    store
        .link(
            &ctx,
            &MemoryLink {
                source_id: c_id.clone(),
                target_id: a_id.clone(),
                relation: crate::models::MemoryLinkRelation::Contradicts,
                created_at: chrono::Utc::now().to_rfc3339(),
                valid_from: None,
                valid_until: None,
                observed_by: None,
                signature: None,
                attest_level: None,
                source_cid: None,
                target_cid: None,
            },
        )
        .await
        .expect("link c->a");
    let edges = store
        .get_links_for_anchor(&a_id)
        .await
        .expect("get_links_for_anchor");
    assert_eq!(edges.len(), 2, "expected exactly 2 edges for the anchor");
    assert!(
        edges
            .iter()
            .any(|l| l.source_id == a_id && l.target_id == b_id),
        "missing outbound edge anchor->downstream"
    );
    assert!(
        edges
            .iter()
            .any(|l| l.source_id == c_id && l.target_id == a_id),
        "missing inbound edge upstream->anchor"
    );
}

#[tokio::test]
async fn get_links_for_anchor_empty_for_unlinked_id() {
    // Unlinked id must yield Ok(empty). Pins the "no rows" branch of
    // the FX-C2 trait addition so downstream consumers can rely on
    // empty-vec semantics rather than `NotFound`.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let m = test_memory("alone", "no edges from or to this memory");
    let id = store.store(&ctx, &m).await.expect("store");
    let edges = store
        .get_links_for_anchor(&id)
        .await
        .expect("get_links_for_anchor on unlinked id");
    assert!(edges.is_empty(), "unlinked id must yield empty vec");
}

#[tokio::test]
async fn get_links_for_anchor_projects_attest_level_and_temporal() {
    // FX-C2 wire-shape contract: the per-anchor probe MUST project
    // the temporal-validity columns (`valid_from`, `valid_until`,
    // `observed_by`) + `attest_level` because the
    // `memory_get_links` MCP tool docstring promises them. This
    // test inserts a signed-ish link with explicit temporal anchors
    // and verifies all three round-trip.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let a = test_memory("anchor-temp", "anchor for temporal-fields probe");
    let b = test_memory("target-temp", "target for temporal-fields probe");
    let a_id = store.store(&ctx, &a).await.expect("store a");
    let b_id = store.store(&ctx, &b).await.expect("store b");
    // Use the raw SQLite path to set valid_from/valid_until/observed_by
    // since the simple `link` trait method doesn't expose them. The
    // schema CHECK requires `attest_level=self_signed/peer_attested`
    // to carry a 64-byte signature; `unsigned` lets us round-trip
    // the temporal-validity fields without composing a real
    // signature blob (the verifier surface — exercised in dedicated
    // tests).
    {
        let conn = store.state.lock().await;
        conn.execute(
            "INSERT INTO memory_links (source_id, target_id, relation, created_at,
                                       valid_from, valid_until, observed_by, attest_level)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                &a_id,
                &b_id,
                "related_to",
                chrono::Utc::now().to_rfc3339(),
                "2026-01-01T00:00:00Z",
                "2026-12-31T23:59:59Z",
                "ai:tester@host",
                "unsigned",
            ],
        )
        .expect("temporal insert");
    }
    let edges = store
        .get_links_for_anchor(&a_id)
        .await
        .expect("get_links_for_anchor");
    let row = edges
        .iter()
        .find(|l| l.source_id == a_id && l.target_id == b_id)
        .expect("just-inserted edge");
    assert_eq!(row.valid_from.as_deref(), Some("2026-01-01T00:00:00Z"));
    assert_eq!(row.valid_until.as_deref(), Some("2026-12-31T23:59:59Z"));
    assert_eq!(row.observed_by.as_deref(), Some("ai:tester@host"));
    assert_eq!(row.attest_level.as_deref(), Some("unsigned"));
}

#[tokio::test]
async fn link_signed_unsigned_falls_through() {
    // link_signed with None keypair must land "unsigned" attest.
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let a = test_memory("ls-a", "content for ls a");
    let b = test_memory("ls-b", "content for ls b");
    let a_id = store.store(&ctx, &a).await.expect("a");
    let b_id = store.store(&ctx, &b).await.expect("b");
    let link = MemoryLink {
        source_id: a_id,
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
    let attest = store
        .link_signed(&ctx, &link, None)
        .await
        .expect("link_signed unsigned path");
    assert_eq!(attest, "unsigned");
}

#[tokio::test]
async fn register_agent_then_is_registered() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let agent = AgentRegistration {
        agent_id: "ai:tester@host".to_string(),
        agent_type: "ai".to_string(),
        capabilities: vec!["memory.read".to_string()],
        registered_at: chrono::Utc::now().to_rfc3339(),
        last_seen_at: chrono::Utc::now().to_rfc3339(),
    };
    store
        .register_agent(&ctx, &agent)
        .await
        .expect("register_agent");
    let yes = store
        .is_registered_agent("ai:tester@host")
        .await
        .expect("is_registered yes");
    assert!(yes, "registered agent must be detected");
    let no = store
        .is_registered_agent("ai:unknown@host")
        .await
        .expect("is_registered no");
    assert!(!no, "unknown agent must be unregistered");
}

#[tokio::test]
async fn apply_remote_memory_is_idempotent() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mem = test_memory("remote", "remote content for apply path");
    let id1 = store
        .apply_remote_memory(&ctx, &mem)
        .await
        .expect("apply 1");
    let id2 = store
        .apply_remote_memory(&ctx, &mem)
        .await
        .expect("apply 2 idempotent");
    assert_eq!(id1, id2, "insert_if_newer must be idempotent on same row");
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // intentional: serialise the global permissions-mode window across the await
async fn apply_remote_link_attest_threading() {
    // Serialise against the a3 governance tests that flip the global
    // permissions mode to Enforce + install a deny-all link rule, whose
    // window would otherwise race this apply_remote_link call. #626 QC.
    let _gate = crate::config::lock_permissions_mode_for_test();
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let a = test_memory("rl-a", "content rl a");
    let b = test_memory("rl-b", "content rl b");
    let a_id = store.store(&ctx, &a).await.expect("a");
    let b_id = store.store(&ctx, &b).await.expect("b");
    let link = MemoryLink {
        source_id: a_id,
        target_id: b_id,
        relation: crate::models::MemoryLinkRelation::DerivedFrom,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    // attest_level threads through; "unsigned" is the safe default.
    store
        .apply_remote_link(&ctx, &link, "unsigned")
        .await
        .expect("apply_remote_link");
}

#[tokio::test]
async fn apply_remote_deletion_returns_false_for_missing() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let gone = store
        .apply_remote_deletion(&ctx, "44444444-4444-4444-4444-444444444444")
        .await
        .expect("apply_remote_deletion missing");
    assert!(
        !gone,
        "apply_remote_deletion must return false for missing id"
    );
}

#[tokio::test]
async fn recall_hybrid_keyword_fallback_no_embedding() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mem = test_memory(
        "recall-target",
        "indigo elephant chess fts5 token recall test",
    );
    store.store(&ctx, &mem).await.expect("store");
    let filter = Filter {
        limit: 10,
        ..Filter::default()
    };
    let hits = store
        .recall_hybrid(&ctx, "elephant", None, &filter)
        .await
        .expect("recall_hybrid keyword fallback");
    assert!(
        !hits.is_empty(),
        "recall_hybrid keyword fallback returned nothing"
    );
    assert!(hits[0].1 > 0.0, "score must be positive");
}

#[tokio::test]
async fn recall_hybrid_skip_access_ledger_writes_nothing() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mem = test_memory(
        "skip-ledger-target",
        "indigo elephant chess fts5 token skip ledger",
    );
    store.store(&ctx, &mem).await.expect("store");
    let recorded = store
        .recall_hybrid(
            &ctx,
            "elephant",
            None,
            &Filter {
                limit: 10,
                ..Filter::default()
            },
        )
        .await
        .expect("default recall records the ledger");
    assert!(!recorded.is_empty(), "default recall must hit the row");
    let after_default = store
        .list_recall_observations(
            crate::observations::ObservationScope::All,
            None,
            None,
            None,
            None,
            100,
        )
        .await
        .expect("list after default");
    assert_eq!(
        after_default.len(),
        recorded.len(),
        "default recall_hybrid writes one observation per returned row"
    );
    store
        .recall_hybrid(
            &ctx,
            "elephant",
            None,
            &Filter {
                limit: 10,
                skip_access_ledger: true,
                ..Filter::default()
            },
        )
        .await
        .expect("skipped recall");
    let after_skip = store
        .list_recall_observations(
            crate::observations::ObservationScope::All,
            None,
            None,
            None,
            None,
            100,
        )
        .await
        .expect("list after skip");
    assert_eq!(
        after_skip.len(),
        after_default.len(),
        "skip_access_ledger must not append a second observation set"
    );
}

#[tokio::test]
async fn touch_after_recall_is_noop_on_empty_ids() {
    let store = fresh_store();
    store
        .touch_after_recall(&[])
        .await
        .expect("touch_after_recall empty");
}

#[tokio::test]
async fn touch_after_recall_warn_path_on_missing_id() {
    // touch_after_recall logs-and-swallows touch errors; verify the
    // bulk-path returns Ok even when an id is unknown.
    let store = fresh_store();
    let unknown = vec!["55555555-5555-5555-5555-555555555555".to_string()];
    store
        .touch_after_recall(&unknown)
        .await
        .expect("touch must tolerate unknown ids");
}

#[tokio::test]
async fn forget_invalid_input_without_filter() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let err = store
        .forget(&ctx, None, None, None, false)
        .await
        .expect_err("forget without filter");
    assert!(matches!(err, StoreError::InvalidInput { .. }));
}

#[tokio::test]
async fn forget_by_namespace_succeeds_even_on_empty() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    // No matching rows yet → count is 0 but no error.
    let n = store
        .forget(&ctx, Some("nonexistent-ns"), None, None, false)
        .await
        .expect("forget by ns");
    assert_eq!(n, 0);
}

#[tokio::test]
async fn run_gc_returns_zero_on_empty_db() {
    let store = fresh_store();
    let n = store.run_gc(false).await.expect("gc empty");
    assert_eq!(n, 0);
}

#[tokio::test]
async fn archive_purge_empty_archive_purges_nothing() {
    let store = fresh_store();
    // Admin context — full owner-blind wipe (the operator path).
    // The non-admin owner-scoped path is exercised by the
    // regression test in `tests/archive_purge_owner_gate.rs`.
    let admin = CallerContext::for_admin("ops:admin");
    // Empty archive ⇒ 0 purged.
    let n = store
        .archive_purge(&admin, crate::validate::RetentionDays::new(1).unwrap())
        .await
        .expect("archive_purge");
    assert_eq!(n, 0);
    // The explicit purge-all (#9945) — still zero on empty archive.
    let n = store
        .archive_purge_all(&admin)
        .await
        .expect("archive_purge_all");
    assert_eq!(n, 0);
}

#[tokio::test]
async fn archive_by_ids_is_zero_for_unknown_ids() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let moved = store
        .archive_by_ids(
            &ctx,
            &["66666666-6666-6666-6666-666666666666".to_string()],
            Some("manual"),
        )
        .await
        .expect("archive_by_ids unknown");
    assert_eq!(moved, 0);
}

#[tokio::test]
async fn archive_restore_returns_false_for_missing() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let restored = store
        .archive_restore(&ctx, "77777777-7777-7777-7777-777777777777")
        .await
        .expect("archive_restore missing");
    assert!(!restored);
}

/// v1.0.0 #3271 — the SAL `archive_restore` trait method honours the
/// caller-owns contract on THIS adapter too (pre-fix it discarded `_ctx`
/// and called the owner-blind `db::restore_archived`). A non-owner gets
/// `Ok(false)` — the SAME disposition a missing id gives, so there is no
/// enumeration oracle over another tenant's archived ids. The owner can
/// still restore.
#[tokio::test]
async fn archive_restore_refuses_non_owner_3271() {
    let store = fresh_store();
    let alice = CallerContext::for_agent("alice");
    let mut mem = test_memory("owned-by-alice-3271", "secret");
    mem.metadata = serde_json::json!({ "agent_id": "alice" });
    let id = store.store(&alice, &mem).await.expect("store");
    let moved = store
        .archive_by_ids(&alice, &[id.clone()], None)
        .await
        .expect("archive");
    assert_eq!(moved, 1);

    // A different tenant must NOT restore alice's archived row.
    let bob = CallerContext::for_agent("bob");
    let restored = store
        .archive_restore(&bob, &id)
        .await
        .expect("archive_restore bob");
    assert!(
        !restored,
        "a non-owner must not restore another tenant's archived row"
    );

    // The refusal did not restore it — the owner still can.
    let restored = store
        .archive_restore(&alice, &id)
        .await
        .expect("archive_restore alice");
    assert!(restored, "the owner must still be able to restore");
}

/// v1.0.0 #3275 — the SAL `delete_link` funnel is owner-gated (pre-fix it
/// discarded `_ctx` and let any caller sever any edge). A non-owner of
/// EITHER endpoint gets `Ok(false)` (no edge removed, no oracle); the owner
/// severs it for real.
#[tokio::test]
async fn delete_link_refuses_non_owner_3275() {
    let store = fresh_store();
    let alice = CallerContext::for_agent("alice");
    let mut a = test_memory("link-src-3275", "source");
    a.metadata = serde_json::json!({ "agent_id": "alice" });
    let mut b = test_memory("link-dst-3275", "target");
    b.metadata = serde_json::json!({ "agent_id": "alice" });
    let src = store.store(&alice, &a).await.expect("store a");
    let dst = store.store(&alice, &b).await.expect("store b");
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
    store.link_signed(&alice, &link, None).await.expect("link");

    // A non-owner of both endpoints cannot sever the edge.
    let bob = CallerContext::for_agent("bob");
    let removed = store
        .delete_link(&bob, &src, &dst)
        .await
        .expect("delete_link bob");
    assert!(!removed, "a non-owner must not sever another tenant's edge");
    assert_eq!(
        store.get_links_for_anchor(&src).await.expect("links").len(),
        1,
        "the edge must survive a non-owner delete attempt"
    );

    // The owner severs it for real.
    let removed = store
        .delete_link(&alice, &src, &dst)
        .await
        .expect("delete_link alice");
    assert!(removed, "the owner must sever the edge");
}

// #2196 (data-integrity archive-parity) — a memory archived in a
// non-`open` lifecycle_state must restore in THAT state, not silently
// COALESCE to `open`. sqlite has always threaded lifecycle_state; this
// test is the sqlite half of the cross-backend parity pair (the pg twin
// `archive_lifecycle_state_survives_restore_parity_2196` FAILS on the
// pre-fix postgres archive INSERT that omitted lifecycle_state).
#[tokio::test]
async fn archive_lifecycle_state_survives_restore_parity_2196() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mut mem = test_memory("lifecycle-roundtrip-2196", "content");
    mem.lifecycle_state = crate::models::LifecycleState::Blocked;
    let id = store.store(&ctx, &mem).await.expect("store");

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
        crate::models::LifecycleState::Blocked,
        "lifecycle_state must survive the archive->restore round-trip",
    );

    // #2195 (F1 audit pin) - restore is DELETE-on-restore: the archive copy
    // must be GONE after a successful restore, so a second restore of the
    // same id is a no-op (Ok(false)). If restore RETAINED the copy, the copy
    // would still be present and this second call would surface it (returning
    // true / erroring on the now-active row) - this pins the delete-on-restore
    // disposition that no prior test covered.
    let second = store
        .archive_restore(&ctx, &id)
        .await
        .expect("second restore");
    assert!(
        !second,
        "archive copy must be deleted on restore (second restore is a no-op)",
    );
}

// #2195 (data-integrity archive-parity) — re-archiving the SAME id whose
// payload changed between archivings must be LAST-WINS (sqlite `INSERT OR
// REPLACE`). The pg twin `archive_rearchive_is_last_wins_parity_2195`
// FAILS on the pre-fix postgres `ON CONFLICT (id) DO UPDATE` that
// refreshed only archived_at/archive_reason (first-payload-wins).
#[tokio::test]
async fn archive_rearchive_is_last_wins_parity_2195() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let m1 = test_memory("rearchive-lastwins-2195", "content-v1");
    let id = store.store(&ctx, &m1).await.expect("store v1");

    // First archive: cold-storage copy carries content-v1, row deleted.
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
    m2.id = id.clone();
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
        "re-archive must be last-wins (the newest payload), not first-wins",
    );

    // #2195 (F1 audit pin) - delete-on-restore: the archive copy must be gone
    // after the restore, so a second restore of the same id is a no-op
    // (Ok(false)). Retention would leave the copy present and this would not
    // return false - pins the disposition no prior test covered.
    let second = store
        .archive_restore(&ctx, &id)
        .await
        .expect("second restore");
    assert!(
        !second,
        "archive copy must be deleted on restore (second restore is a no-op)",
    );
}

#[tokio::test]
async fn export_memories_and_links_round_trip() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let mem = test_memory("export-me", "content for export round trip");
    store.store(&ctx, &mem).await.expect("store");
    let memories = store.export_memories().await.expect("export_memories");
    assert!(memories.iter().any(|m| m.title == "export-me"));
    let links = store.export_links().await.expect("export_links");
    // Empty DB has no links yet — confirm the call succeeds.
    assert!(links.is_empty() || links.iter().all(|l| !l.source_id.is_empty()));
}

#[tokio::test]
async fn build_namespace_chain_includes_self() {
    let store = fresh_store();
    let chain = store
        .build_namespace_chain("project/foo")
        .await
        .expect("build_namespace_chain");
    // The chain always includes the leaf namespace itself.
    assert!(
        chain.iter().any(|s| s == "project/foo"),
        "chain must include leaf, got {chain:?}"
    );
}

#[tokio::test]
async fn resolve_governance_policy_none_on_fresh_db() {
    let store = fresh_store();
    let policy = store
        .resolve_governance_policy("any/ns")
        .await
        .expect("resolve_governance_policy");
    assert!(policy.is_none(), "fresh DB must have no policy");
}

#[tokio::test]
async fn enforce_governance_action_allow_on_fresh_db() {
    // Pin the mode explicitly. The ungoverned-namespace fail-closed fix
    // makes "no policy in the chain" mode-DEPENDENT (Advisory allows,
    // Enforce refuses), so a sibling test flipping the process-wide mode
    // would otherwise make this assertion racy.
    let _mode = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Advisory,
    );
    let store = fresh_store();
    let decision = store
        .enforce_governance_action(
            crate::store::GovernedAction::Store,
            "free-ns",
            "alice",
            None,
            None,
            &serde_json::json!({}),
            None,
        )
        .await
        .expect("enforce_governance_action");
    assert!(matches!(decision, crate::models::GovernanceDecision::Allow));
    crate::config::clear_permissions_mode_override_for_test();
}

#[tokio::test]
async fn get_namespace_standard_none_initially() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    let std_row = store
        .get_namespace_standard(&ctx, "no-such-ns")
        .await
        .expect("get_namespace_standard");
    assert!(std_row.is_none());
}

#[tokio::test]
async fn set_then_get_then_clear_namespace_standard() {
    let store = fresh_store();
    let ctx = CallerContext::for_agent("alice");
    // Standard memory has to exist first.
    let std_mem = test_memory("std-doc", "documentation for ns standard");
    let std_id = store.store(&ctx, &std_mem).await.expect("store std");
    store
        .set_namespace_standard(&ctx, "ns/with/standard", &std_id, None)
        .await
        .expect("set_namespace_standard");
    let got = store
        .get_namespace_standard(&ctx, "ns/with/standard")
        .await
        .expect("get_namespace_standard");
    assert_eq!(got.as_ref().map(|(s, _)| s.as_str()), Some(std_id.as_str()));
    let removed = store
        .clear_namespace_standard(&ctx, "ns/with/standard")
        .await
        .expect("clear_namespace_standard");
    assert!(removed);
    let after = store
        .get_namespace_standard(&ctx, "ns/with/standard")
        .await
        .expect("get after clear");
    assert!(after.is_none());
}

#[tokio::test]
async fn quota_status_auto_inserts_default_row() {
    let store = fresh_store();
    let q = store
        .quota_status("ai:quota-test")
        .await
        .expect("quota_status");
    assert_eq!(q.agent_id, "ai:quota-test");
}

#[tokio::test]
async fn quota_status_list_returns_inserted_row() {
    let store = fresh_store();
    // Force a row via quota_status, then list.
    let _ = store.quota_status("ai:listed").await.expect("seed");
    let rows = store.quota_status_list().await.expect("quota_status_list");
    assert!(rows.iter().any(|r| r.agent_id == "ai:listed"));
}

#[tokio::test]
async fn verify_link_rejects_missing_filter() {
    let store = fresh_store();
    let filter = VerifyFilter::default();
    let err = store
        .verify_link(filter)
        .await
        .expect_err("verify_link without source/link_id");
    assert!(matches!(err, StoreError::InvalidInput { .. }));
}

#[tokio::test]
async fn verify_link_rejects_malformed_link_id() {
    let store = fresh_store();
    let filter = VerifyFilter {
        link_id: Some("notatriple".to_string()),
        ..Default::default()
    };
    let err = store
        .verify_link(filter)
        .await
        .expect_err("verify_link malformed link_id");
    assert!(matches!(err, StoreError::InvalidInput { .. }));
}
