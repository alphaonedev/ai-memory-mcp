// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated from `ai_memory::handlers::create::create_tests` (#10749 Phase 3C A13).

use ai_memory::db;
use ai_memory::handlers::create::resolve_create_conflict_title_for_test;
use ai_memory::mcp::tools::OnConflictMode;
use ai_memory::models::{CreateMemory, Memory, Tier};
use axum::http::StatusCode;
use chrono::Utc;
use serde_json::json;

fn make_body(title: &str) -> CreateMemory {
    CreateMemory {
        tier: Tier::Long,
        namespace: "test-ns".to_string(),
        title: title.to_string(),
        content: "content body — long enough to satisfy validators".to_string(),
        tags: Vec::new(),
        priority: 5,
        confidence: Some(0.8),
        source: "test".to_string(),
        expires_at: None,
        ttl_secs: None,
        metadata: json!({}),
        agent_id: None,
        scope: None,
        on_conflict: None,
        detect_conflicts: None,
        force: false,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        kind: None,
        signature: None,
        created_at: None,
        valid_from: None,
        valid_until: None,
        authority_origin: None,
        falsifiers: Vec::new(),
        review_due_at: None,
    }
}

#[test]
fn stage2_conflict_error_mode_returns_409_when_title_exists() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mut seed = Memory::default();
    seed.title = "dup-title".to_string();
    seed.namespace = "ns-x".to_string();
    seed.tier = Tier::Long;
    seed.content = "seed content".to_string();
    seed.source = "test".to_string();
    seed.created_at = Utc::now().to_rfc3339();
    seed.updated_at = seed.created_at.clone();
    db::insert(&conn, &seed).expect("seed insert ok");
    let mut body = make_body("dup-title");
    body.namespace = "ns-x".to_string();
    let err = resolve_create_conflict_title_for_test(&conn, &body, OnConflictMode::Error, None)
        .expect_err("must return CONFLICT");
    assert_eq!(err, StatusCode::CONFLICT);
}

#[test]
fn stage2_conflict_version_mode_picks_a_free_suffix() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mut seed = Memory::default();
    seed.title = "vers-title".to_string();
    seed.namespace = "ns-v".to_string();
    seed.tier = Tier::Long;
    seed.content = "seed".to_string();
    seed.source = "test".to_string();
    seed.created_at = Utc::now().to_rfc3339();
    seed.updated_at = seed.created_at.clone();
    db::insert(&conn, &seed).expect("seed insert ok");
    let mut body = make_body("vers-title");
    body.namespace = "ns-v".to_string();
    let resolved =
        resolve_create_conflict_title_for_test(&conn, &body, OnConflictMode::Version, None)
            .expect("version path returns Ok");
    assert_ne!(resolved, "vers-title");
    assert!(
        resolved.starts_with("vers-title"),
        "versioned title must preserve the original base; got {resolved}"
    );
}

#[test]
fn stage2_conflict_merge_mode_passes_title_through_unchanged() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let body = make_body("merge-title");
    let resolved =
        resolve_create_conflict_title_for_test(&conn, &body, OnConflictMode::Merge, None)
            .expect("merge path returns Ok");
    assert_eq!(resolved, "merge-title");
}
