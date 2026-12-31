// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared test fixtures for `mcp::tools::reflect` unit tests.

use crate::models::{
    ApproverType, CorePolicy, ExportPolicy, GovernanceLevel, GovernancePolicy, Memory, MemoryKind,
    Tier,
};
use crate::storage as db;
use serde_json::json;

pub(super) fn fresh_db() -> (
    rusqlite::Connection,
    crate::test_tmp_retain::SidecarTempFile,
) {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    let conn = db::open(tmp.path()).expect("db::open");
    (conn, tmp)
}

pub(super) fn seed_observation(conn: &rusqlite::Connection, ns: &str, title: &str) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!("body for {title}"),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        // #3176 / Fable #3237 item 4 — MCP reflect now scopes source
        // reads. `collective` is world-readable so fixtures do not
        // depend on the MCP caller resolving to `ai:test`.
        metadata: json!({"agent_id": "ai:test", "scope": "collective"}),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    db::insert(conn, &mem).expect("insert")
}

/// Seed a namespace governance standard whose policy opts into
/// `auto_export_reflections_to_filesystem`. Mirrors the helper
/// used inside `hooks/post_reflect/auto_export.rs::tests` so the
/// shape of the standard row stays consistent across crates.
pub(super) fn enable_auto_export_on_namespace(conn: &rusqlite::Connection, ns: &str) {
    let policy = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Any,
            promote: GovernanceLevel::Any,
            delete: GovernanceLevel::Owner,
            approver: ApproverType::Human,
            inherit: true,
            max_reflection_depth: None,
            required_scope: None,
        },
        export: ExportPolicy {
            auto_export_reflections_to_filesystem: Some(true),
        },
        ..Default::default()
    };
    let gov_metadata = json!({
        "agent_id": "ai:test",
        "governance": serde_json::to_value(&policy).unwrap(),
    });
    let std_mem_id = seed_observation(conn, ns, "__standard__");
    conn.execute(
        "UPDATE memories SET metadata = json(?1) WHERE id = ?2",
        rusqlite::params![gov_metadata.to_string(), &std_mem_id],
    )
    .unwrap();
    db::set_namespace_standard(conn, ns, &std_mem_id, None).unwrap();
}
