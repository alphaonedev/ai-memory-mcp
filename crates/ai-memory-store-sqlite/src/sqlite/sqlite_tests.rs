// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for [`SqliteStore`].

use super::*;
use crate::models::Tier;
use crate::store::CallerContext;

mod core_crud_tests;
mod federation_and_archive_tests;
mod governance_and_kg_tests;
mod pool_and_batch5_tests;
mod quarantine_recall_cov_tests;

pub(super) fn test_memory(title: &str, content: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "sal-test".to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["test".to_string()],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({"agent_id": "alice"}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

pub(super) fn fresh_store() -> SqliteStore {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let path = tmp.path().to_path_buf();
    // Drop the SidecarTempFile guard so close() doesn't race the DB
    // open; the path leaks but it's under the OS tmp dir which
    // colima/macOS reaps. Tests run hermetically inside a worktree
    // tempdir; no /tmp violation per project rule.
    crate::test_tmp_retain::retain(tmp);
    SqliteStore::open(&path).expect("open SqliteStore")
}
