// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::models::ConfidenceSource;
use std::sync::Mutex;

mod consolidation_tests;
mod cov_topup_h_tests;
mod passes_and_budget_tests;
mod rollback_and_cycle_tests;

/// In-test LLM stub. Deterministic: returns fixed tags + treats
/// "contradict" as a sentinel in content to flag contradictions.
pub(super) struct StubLlm {
    // Read by the trait impls below; the test paths in this module exercise
    // `summarize_memories` only, so rustc 1.93+ flags these reads as dead.
    // Curator and MCP integration tests (in `mcp.rs`/`curator.rs`) cover
    // `auto_tag` and `detect_contradiction`; this stub keeps the protocol
    // complete so any future autonomy test can exercise either method.
    #[allow(dead_code)]
    auto_tag_result: Vec<String>,
    summary: String,
    #[allow(dead_code)]
    contradiction_sentinel: String,
    calls: Mutex<Vec<String>>,
}

impl StubLlm {
    pub(super) fn new(summary: &str) -> Self {
        Self {
            auto_tag_result: vec!["auto".to_string(), "stub".to_string()],
            summary: summary.to_string(),
            contradiction_sentinel: "CONTRADICTS".to_string(),
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl AutonomyLlm for StubLlm {
    fn auto_tag(&self, title: &str, _content: &str) -> Result<Vec<String>> {
        self.calls.lock().unwrap().push(format!("auto_tag:{title}"));
        Ok(self.auto_tag_result.clone())
    }
    fn detect_contradiction(&self, a: &str, b: &str) -> Result<bool> {
        self.calls
            .lock()
            .unwrap()
            .push("detect_contradiction".to_string());
        Ok(a.contains(&self.contradiction_sentinel) || b.contains(&self.contradiction_sentinel))
    }
    fn summarize_memories(&self, memories: &[(String, String)]) -> Result<String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("summarize:{}", memories.len()));
        Ok(self.summary.clone())
    }
}

pub(super) fn sample_mem(id: &str, ns: &str, title: &str, content: &str, tier: Tier) -> Memory {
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
        tags: vec!["t".to_string()],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({"agent_id":"ai:test"}),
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

/// Build a synthetic L2-normalized embedding from a small seed
/// vector. Used to drive the cosine cluster path without
/// requiring an actual embedder load.
pub(super) fn synth_emb(values: &[f32]) -> Vec<f32> {
    let norm: f32 = values.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm < 1e-12 {
        return values.to_vec();
    }
    values.iter().map(|v| v / norm).collect()
}

pub(super) fn setup_conn() -> (crate::test_tmp_retain::SidecarTempFile, Connection) {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    (tmp, conn)
}
