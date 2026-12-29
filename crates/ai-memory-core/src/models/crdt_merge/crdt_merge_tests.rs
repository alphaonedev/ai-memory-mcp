// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::models::memory::{ConfidenceSource, LifecycleState, MemoryKind, SourceSpan, Tier};
use serde_json::json;

/// A baseline row. `updated_at` / `id` are set so callers can shape
/// the LWW order deterministically.
fn base(id: &str, updated_at: &str) -> Memory {
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        authority_origin: crate::models::AuthorityOrigin::AgentInference,
        falsifiers: vec![],
        id: id.to_string(),
        tier: Tier::Short,
        namespace: "ns".to_string(),
        title: "t".to_string(),
        content: "c".to_string(),
        tags: vec![],
        priority: 1,
        confidence: 0.1,
        source: "user".to_string(),
        access_count: 0,
        created_at: "2026-06-16T00:00:00+00:00".to_string(),
        updated_at: updated_at.to_string(),
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: vec![],
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: LifecycleState::Open,
    }
}

/// Serialise to a JSON value for equality comparison (Memory has no
/// PartialEq derive).
fn as_json(m: &Memory) -> Value {
    serde_json::to_value(m).expect("Memory serialises")
}

/// Set `metadata.attest_level` on a row (test helper).
fn with_attest(mut m: Memory, level: &str) -> Memory {
    m.metadata = json!({ "attest_level": level });
    m
}

mod part_01_tests;
mod part_02_tests;
mod w2c_p1_tests;
