// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Live-PG coverage tests for `store::postgres::crud_mutations`:
//! - `reclassify_memory_kind` (missing, same-kind no-op, valid transition,
//!   non-owner visibility refusal, refuse reflection/persona source)
//! - `undo_in_place_edit` (missing row -> NotFound, no snapshot -> applied=false,
//!   dry_run leaves row unchanged, apply restores prior content + increments version,
//!   non-owner refusal)
//! - `next_versioned_title` (free base title, colliding `(2)` / `(3)` suffixes)
//! - `check_duplicate_with_text` (exact SHA-256 match, namespace isolation, distinct text)

use ai_memory::models::{Memory, MemoryKind, Tier};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, StoreError};
use ai_memory::store::{MemoryStoreBatchEmbed, MemoryStoreCore, MemoryStoreIntrospectionKg};

use crate::pg_test_pool::live_pg;

fn make_mem(
    id: &str,
    ns: &str,
    agent: &str,
    title: &str,
    content: &str,
    scope: Option<&str>,
) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = serde_json::json!({ "agent_id": agent });
    if let Some(s) = scope {
        metadata["scope"] = serde_json::json!(s);
    }
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["crud-cov".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "nhi".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
        ..Memory::default()
    }
}

#[tokio::test]
async fn pg_reclassify_memory_kind_covers_branches() {
    let Some(slot) = live_pg().await else {
        eprintln!("skip pg_reclassify_memory_kind_covers_branches: PG unset");
        return;
    };
    let store = PostgresStore::connect(slot.url())
        .await
        .expect("connect pg");
    let owner = CallerContext::for_agent("crud-owner".to_string());
    let other = CallerContext::for_agent("crud-other".to_string());

    // Missing row returns Ok(false).
    assert!(
        !store
            .reclassify_memory_kind(&owner, "missing-reclass-id", MemoryKind::Decision)
            .await
            .expect("missing ok(false)")
    );

    let mut mem = make_mem(
        "reclass-1",
        "ns-crud-cov",
        "crud-owner",
        "reclass title",
        "initial fact body",
        None,
    );
    mem.memory_kind = MemoryKind::Observation;
    store.store(&owner, &mem).await.expect("store mem");

    // Non-owner cannot see or reclassify a private row.
    let err = store
        .reclassify_memory_kind(&other, "reclass-1", MemoryKind::Decision)
        .await;
    assert!(
        err.is_err() || matches!(err, Ok(false)),
        "unexpected: {err:?}"
    );

    // Same-kind reclassify is a no-op returning Ok(false).
    assert!(
        !store
            .reclassify_memory_kind(&owner, "reclass-1", MemoryKind::Observation)
            .await
            .expect("same-kind noop")
    );

    // Valid transition returns Ok(true) and updates persisted kind.
    assert!(
        store
            .reclassify_memory_kind(&owner, "reclass-1", MemoryKind::Decision)
            .await
            .expect("valid reclassify")
    );
    let loaded = store.get(&owner, "reclass-1").await.expect("get after");
    assert_eq!(loaded.memory_kind, MemoryKind::Decision);

    // Refused source kinds (`reflection` / `persona`) return Ok(false) and stay unchanged.
    for (id, kind) in [
        ("reclass-refl", MemoryKind::Reflection),
        ("reclass-pers", MemoryKind::Persona),
    ] {
        let mut protected = make_mem(id, "ns-crud-cov", "crud-owner", id, "protected", None);
        protected.memory_kind = kind;
        store
            .store(&owner, &protected)
            .await
            .expect("store protected");
        assert!(
            !store
                .reclassify_memory_kind(&owner, id, MemoryKind::Decision)
                .await
                .expect("protected noop")
        );
        assert_eq!(
            store
                .get(&owner, id)
                .await
                .expect("get protected")
                .memory_kind,
            kind
        );
    }
}

#[tokio::test]
async fn pg_undo_in_place_edit_covers_missing_noop_dry_run_and_apply() {
    let Some(slot) = live_pg().await else {
        eprintln!("skip pg_undo_in_place_edit_covers_missing_noop_dry_run_and_apply: PG unset");
        return;
    };
    let store = PostgresStore::connect(slot.url())
        .await
        .expect("connect pg");
    let owner = CallerContext::for_agent("undo-owner".to_string());
    let other = CallerContext::for_agent("undo-other".to_string());

    // Missing row -> NotFound.
    let err = store
        .undo_in_place_edit(&owner, "missing-undo-id", false)
        .await
        .expect_err("missing undo must error");
    assert!(matches!(err, StoreError::NotFound { .. }), "got: {err:?}");

    // Exercise Tier::Long (no auto TTL / expires_at = None).
    let mut mem = make_mem(
        "undo-1",
        "ns-undo-cov",
        "undo-owner",
        "undo title v1",
        "original content before edit",
        Some("collective"),
    );
    mem.tier = Tier::Long;
    store.store(&owner, &mem).await.expect("store mem");

    // No snapshot yet -> applied = false.
    let noop = store
        .undo_in_place_edit(&owner, "undo-1", false)
        .await
        .expect("undo without snapshot");
    assert!(!noop.applied);

    // Perform an in-place update so a snapshot is created.
    let edited = store.get(&owner, "undo-1").await.expect("get v1");
    let expected_ver = edited.version;
    let patch = ai_memory::store::UpdatePatch {
        title: Some("undo title v2".to_string()),
        content: Some("updated content v2".to_string()),
        ..Default::default()
    };
    store
        .update_with_expected_version(&owner, "undo-1", patch, Some(expected_ver))
        .await
        .expect("update v2");

    // Non-owner attempting undo is denied.
    let denied = store.undo_in_place_edit(&other, "undo-1", false).await;
    assert!(denied.is_err(), "non-owner undo must fail");

    // Dry run reports would-apply without mutating live row.
    let dry = store
        .undo_in_place_edit(&owner, "undo-1", true)
        .await
        .expect("dry run undo");
    assert_eq!(dry.before_content, "updated content v2");
    assert_eq!(dry.after_content, "original content before edit");
    let still_v2 = store.get(&owner, "undo-1").await.expect("still v2");
    assert_eq!(still_v2.content, "updated content v2");

    // Real undo restores prior content.
    let applied = store
        .undo_in_place_edit(&owner, "undo-1", false)
        .await
        .expect("apply undo");
    assert!(applied.applied);
    assert_eq!(applied.after_content, "original content before edit");
    let restored = store.get(&owner, "undo-1").await.expect("restored");
    assert_eq!(restored.content, "original content before edit");
}

#[tokio::test]
async fn pg_undo_in_place_edit_preserves_mid_tier_expires_at() {
    let Some(slot) = live_pg().await else {
        eprintln!("skip pg_undo_in_place_edit_preserves_mid_tier_expires_at: PG unset");
        return;
    };
    let store = PostgresStore::connect(slot.url())
        .await
        .expect("connect pg");
    let owner = CallerContext::for_agent("undo-owner".to_string());

    // Regression test for #10772: Tier::Mid gets a non-NULL TIMESTAMPTZ TTL.
    // Previously `undo_in_place_edit_inner` selected `expires_at::text` (non-RFC3339),
    // causing `update_with_expected_version` to fail with `IntegrityFailed`.
    let mem = make_mem(
        "undo-mid-1",
        "ns-undo-cov",
        "undo-owner",
        "mid title v1",
        "mid original content v1",
        Some("collective"),
    );
    assert_eq!(mem.tier, Tier::Mid);
    store.store(&owner, &mem).await.expect("store mid mem");

    let v1 = store.get(&owner, "undo-mid-1").await.expect("get mid v1");
    let v1_exp_raw = v1
        .expires_at
        .as_deref()
        .expect("Tier::Mid has non-NULL TTL");
    let v1_exp = chrono::DateTime::parse_from_rfc3339(v1_exp_raw)
        .expect("v1 expires_at RFC3339")
        .with_timezone(&chrono::Utc);

    // Edit content and bump expires_at so undo must genuinely restore v1's TTL.
    let v2_exp = v1_exp + chrono::Duration::days(1);
    let patch = ai_memory::store::UpdatePatch {
        title: Some("mid title v2".to_string()),
        content: Some("mid updated content v2".to_string()),
        expires_at: Some(v2_exp.to_rfc3339()),
        ..Default::default()
    };
    store
        .update_with_expected_version(&owner, "undo-mid-1", patch, Some(v1.version))
        .await
        .expect("update mid v2");

    let dry = store
        .undo_in_place_edit(&owner, "undo-mid-1", true)
        .await
        .expect("dry run mid undo");
    assert!(!dry.applied);
    assert_eq!(dry.after_content, "mid original content v1");

    let applied = store
        .undo_in_place_edit(&owner, "undo-mid-1", false)
        .await
        .expect("apply mid undo (#10772)");
    assert!(applied.applied);
    assert_eq!(applied.after_content, "mid original content v1");

    let restored = store
        .get(&owner, "undo-mid-1")
        .await
        .expect("get restored mid");
    assert_eq!(restored.title, "mid title v1");
    assert_eq!(restored.content, "mid original content v1");
    let restored_exp_raw = restored
        .expires_at
        .as_deref()
        .expect("restored Tier::Mid keeps non-NULL TTL");
    let restored_exp = chrono::DateTime::parse_from_rfc3339(restored_exp_raw)
        .expect("restored expires_at RFC3339")
        .with_timezone(&chrono::Utc);
    assert_eq!(restored_exp, v1_exp);
    assert_ne!(restored_exp, v2_exp);
}

#[tokio::test]
async fn pg_next_versioned_title_and_check_duplicate_cover_branches() {
    let Some(slot) = live_pg().await else {
        eprintln!("skip pg_next_versioned_title_and_check_duplicate_cover_branches: PG unset");
        return;
    };
    let store = PostgresStore::connect(slot.url())
        .await
        .expect("connect pg");
    let ctx = CallerContext::for_agent("dup-agent".to_string());

    // Free base title returns unchanged.
    let free = store
        .next_versioned_title("release note", "ns-ver-cov")
        .await
        .expect("free title");
    assert_eq!(free, "release note");

    let m1 = make_mem(
        "ver-1",
        "ns-ver-cov",
        "dup-agent",
        "release note",
        "exact duplicate payload text",
        None,
    );
    store.store(&ctx, &m1).await.expect("store m1");
    assert_eq!(
        store
            .next_versioned_title("release note", "ns-ver-cov")
            .await
            .expect("v2"),
        "release note (2)"
    );

    let m2 = make_mem(
        "ver-2",
        "ns-ver-cov",
        "dup-agent",
        "release note (2)",
        "distinct content body",
        None,
    );
    store.store(&ctx, &m2).await.expect("store m2");
    assert_eq!(
        store
            .next_versioned_title("release note", "ns-ver-cov")
            .await
            .expect("v3"),
        "release note (3)"
    );

    // Exact SHA-256 duplicate hit (scoped & unscoped).
    let hit = store
        .check_duplicate_with_text(
            &[],
            "release note exact duplicate payload text",
            Some("ns-ver-cov"),
            0.9,
        )
        .await
        .expect("dup hit scoped");
    assert!(hit.is_duplicate);

    let miss_ns = store
        .check_duplicate_with_text(
            &[],
            "release note exact duplicate payload text",
            Some("other-ns"),
            0.9,
        )
        .await
        .expect("dup miss wrong ns");
    assert!(!miss_ns.is_duplicate);

    let hit_all = store
        .check_duplicate_with_text(&[], "release note exact duplicate payload text", None, 0.9)
        .await
        .expect("dup hit unscoped");
    assert!(hit_all.is_duplicate);
}
