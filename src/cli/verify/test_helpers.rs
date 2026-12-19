// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared SQLite fixture helpers for `cli::verify` unit tests.

use chrono::Utc;
use rusqlite::params;
use tempfile::TempDir;

use crate::db;
use crate::models::{Memory, Tier};

pub(super) fn open_test_db(tmp: &TempDir) -> (rusqlite::Connection, std::path::PathBuf) {
    let db_path = tmp.path().join("ai-memory.db");
    let conn = db::open(&db_path).expect("db::open");
    (conn, db_path)
}

pub(super) fn insert_mem(conn: &rusqlite::Connection, ns: &str, depth: i32) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let mem = Memory {
        id: id.clone(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: format!("t-{depth}"),
        content: format!("c-{depth}"),
        reflection_depth: depth,
        created_at: now.clone(),
        updated_at: now,
        ..Default::default()
    };
    db::insert(conn, &mem).expect("insert");
    id
}

pub(super) fn link_unsigned(conn: &rusqlite::Connection, src: &str, tgt: &str) {
    conn.execute(
        "INSERT OR IGNORE INTO memory_links \
         (source_id, target_id, relation, created_at, attest_level) \
         VALUES (?1, ?2, 'reflects_on', ?3, 'unsigned')",
        params![src, tgt, Utc::now().to_rfc3339()],
    )
    .expect("link_unsigned");
}

/// Attach a `max_reflection_depth` governance policy to `ns` by
/// inserting a namespace standard memory (the same mechanism the
/// production path uses — see `resolve_governance_policy`).
pub(super) fn set_cap(conn: &rusqlite::Connection, ns: &str, cap: u32) {
    use crate::models::default_metadata;
    let now = Utc::now().to_rfc3339();
    let policy = crate::models::GovernancePolicy {
        core: crate::models::CorePolicy {
            max_reflection_depth: Some(cap),
            ..crate::models::CorePolicy::default()
        },
        ..crate::models::GovernancePolicy::default()
    };
    let mut metadata = default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert("agent_id".into(), serde_json::Value::String("test".into()));
        obj.insert("governance".into(), serde_json::to_value(&policy).unwrap());
    }
    let standard = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: format!("_standards-{ns}"),
        title: format!("standard for {ns}"),
        content: "policy".into(),
        created_at: now.clone(),
        updated_at: now,
        metadata,
        ..Default::default()
    };
    let sid = db::insert(conn, &standard).expect("insert standard");
    db::set_namespace_standard(conn, ns, &sid, None).expect("set_namespace_standard");
}
