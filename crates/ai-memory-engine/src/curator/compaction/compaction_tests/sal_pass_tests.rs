// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]
#![cfg(feature = "sal")]

use super::*;
use crate::autonomy::AutonomyLlm;

use anyhow::Result;
use std::sync::Mutex;

/// Build a [`ConsolidationPass`] with an explicit allow-all gate for unit
/// tests that exercise merge/clustering behavior rather than gate refusal
/// (`ConsolidationPass::new` itself fails closed per #2637).
pub(super) fn new_pass<'a>(
    store: &'a dyn MemoryStore,
    llm: &'a dyn AutonomyLlm,
    dry_run: bool,
) -> ConsolidationPass<'a> {
    ConsolidationPass::new(store, llm, dry_run).with_pre_compaction_gate(std::sync::Arc::new(
        |_: &[String], _: &serde_json::Value| Ok(()),
    ))
}

/// Deterministic LLM stub mirroring `ReflectionPass::tests::StubLlm`.
struct StubLlm {
    summary: String,
    calls: Mutex<Vec<String>>,
}

impl StubLlm {
    fn new(summary: &str) -> Self {
        Self {
            summary: summary.to_string(),
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl AutonomyLlm for StubLlm {
    fn auto_tag(&self, _title: &str, _content: &str) -> Result<Vec<String>> {
        Ok(vec![])
    }
    fn detect_contradiction(&self, _a: &str, _b: &str) -> Result<bool> {
        Ok(false)
    }
    fn summarize_memories(&self, memories: &[(String, String)]) -> Result<String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("summarize:{}", memories.len()));
        Ok(self.summary.clone())
    }
}

/// Open a fresh `SqliteStore` at a path beneath a TempDir; the
/// TempDir is returned so the caller keeps it alive for the test.
///
/// Issue #1548 — `ConsolidationPass` now operates over the SAL
/// `MemoryStore` trait, so tests pass `&store`. Seeding + assertions
/// still go through the `crate::db::*` free functions over a raw
/// connection at the same backing file (`conn_of`).
use crate::store::sqlite::SqliteStore;

fn open_db() -> (SqliteStore, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("test.db");
    let store = SqliteStore::open(&path).expect("SqliteStore::open");
    (store, dir)
}

/// Open a raw `rusqlite::Connection` at the store's backing file for
/// seeding + assertions via the legacy `crate::db::*` free functions.
fn conn_of(store: &SqliteStore) -> rusqlite::Connection {
    crate::db::open(store.path()).expect("db::open at store path")
}

fn make_memory_full(
    id: &str,
    ns: &str,
    title: &str,
    content: &str,
    tier: Tier,
    priority: i32,
) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: id.to_string(),
        tier,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec![],
        priority,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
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

/// First memory id in `ns` (helper for the get_embedding round-trip).
fn candidates_first_id(conn: &rusqlite::Connection) -> String {
    crate::db::list(
        conn,
        Some("ns"),
        None,
        1,
        0,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap()
    .first()
    .map(|m| m.id.clone())
    .expect("at least one row")
}

/// Seed two near-duplicate memories (high Jaccard overlap, same ns,
/// no embedder → Jaccard clustering) and return their live ids +
/// in-memory `Memory` rows for use as `run` candidates.
fn seed_two_dupes(conn: &rusqlite::Connection) -> Vec<Memory> {
    let m1 = make_memory_full(
        &uuid::Uuid::new_v4().to_string(),
        "ns",
        "t1",
        "kubernetes rolling canary deploy strategy notes",
        Tier::Mid,
        5,
    );
    let m2 = make_memory_full(
        &uuid::Uuid::new_v4().to_string(),
        "ns",
        "t2",
        "kubernetes rolling canary deploy strategy notes",
        Tier::Mid,
        5,
    );
    crate::db::insert(conn, &m1).unwrap();
    crate::db::insert(conn, &m2).unwrap();
    // #1774 — both sides need a stored embedding to clear the cosine
    // gate; attach aligned vectors (cosine = 1.0) so the dup pair
    // clusters (the un-embedded path no longer merges).
    crate::db::set_embedding(
        conn,
        &m1.id,
        &[1.0, 0.0],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    crate::db::set_embedding(
        conn,
        &m2.id,
        &[1.0, 0.0],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    vec![m1, m2]
}

mod part_01_tests;
mod part_02_tests;
mod part_03_tests;
