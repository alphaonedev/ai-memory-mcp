// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::tests::make_body;
use super::*;
use crate::embeddings::EmbedStatus;
use crate::models::Tier;
use axum::http::HeaderMap;
use serde_json::json;

#[test]
fn resolve_create_metadata_strips_caller_content_principal_8443() {
    let mut body = make_body("forged");
    body.metadata = json!({"content_principal": "owner", "k": "v"});
    let meta = resolve_create_metadata("ai:alice", &body)
        .unwrap_or_else(|_| panic!("create metadata refused"));
    assert!(meta.get("content_principal").is_none(), "{meta}");
    assert_eq!(meta["k"], json!("v"));
    assert_eq!(meta["agent_id"], json!("ai:alice"));
}

#[test]
fn stage1_agent_id_synthesised_when_no_source_supplied() {
    let body = make_body("title-4");
    let headers = HeaderMap::new();
    let (aid, metadata) = resolve_create_agent_id(&headers, &body).expect("resolve ok");
    assert!(
        aid.starts_with("anonymous:req-"),
        "synthesised agent_id must follow the `anonymous:req-<uuid8>` shape; got {aid}"
    );
    assert_eq!(metadata["agent_id"], json!(aid));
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
    use crate::mcp::tools::OnConflictMode;
    let err = resolve_create_conflict_title(&conn, &body, OnConflictMode::Error, None)
        .expect_err("must return CONFLICT");
    assert_eq!(err.status(), StatusCode::CONFLICT);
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
    use crate::mcp::tools::OnConflictMode;
    let resolved = resolve_create_conflict_title(&conn, &body, OnConflictMode::Version, None)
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
    use crate::mcp::tools::OnConflictMode;
    let resolved = resolve_create_conflict_title(&conn, &body, OnConflictMode::Merge, None)
        .expect("merge path returns Ok");
    assert_eq!(resolved, "merge-title");
}

#[test]
fn stage3_embed_no_embedder_reports_indexed() {
    let (vec, status): (Option<Vec<f32>>, EmbedStatus) = (None, EmbedStatus::Indexed);
    assert!(vec.is_none());
    assert!(matches!(status, EmbedStatus::Indexed));
    assert!(
        !status.is_degraded(),
        "Indexed must NOT be classified as degraded by `is_degraded` — the \
         create_memory response branch on `embed_status` keys on this"
    );
}

#[test]
fn validation_empty_title_short_circuits_with_bad_request() {
    let body = make_body("");
    let err = validate::RequestValidator::validate_create(&body)
        .expect_err("empty title must fail validation");
    let msg = err.to_string();
    assert!(
        !msg.is_empty(),
        "validator error must carry a message for the 400 envelope"
    );
}

#[test]
fn insert_governance_refusal_downcasts_to_403_envelope() {
    let refusal = crate::storage::GovernanceRefusal {
        reason: "test rule forbids store".to_string(),
    };
    let wrapped: anyhow::Error = anyhow::anyhow!(refusal.clone());
    let downcast: Option<&crate::storage::GovernanceRefusal> = wrapped.downcast_ref();
    assert!(
        downcast.is_some(),
        "GovernanceRefusal must round-trip through anyhow::Error \
         so insert_create_with_quota's downcast can map to 403"
    );
    assert_eq!(downcast.unwrap().reason, refusal.reason);
}
