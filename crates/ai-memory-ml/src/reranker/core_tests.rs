// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::models::{Memory, Tier};

fn make_memory(title: &str, content: &str) -> Memory {
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: "test-id".to_string(),
        tier: Tier::Mid,
        namespace: "test".to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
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
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

/// The hf-hub repo dir of the cross-encoder under the job-private
/// `home/hf-home/hub` that `test_support::with_offline_home` points
/// `HF_HOME` at (#9509).
fn staged_repo_dir(home: &std::path::Path) -> std::path::PathBuf {
    crate::embeddings::Embedder::hf_repo_dir(
        &home.join("hf-home").join("hub"),
        CROSS_ENCODER_MODEL_ID,
    )
}

/// Write the three placeholder artifacts into `leaf`.
fn write_placeholder_artifacts(leaf: &std::path::Path) {
    std::fs::create_dir_all(leaf).expect("mk snapshot leaf");
    for name in [
        crate::embeddings::HF_CONFIG_FILE,
        crate::embeddings::HF_TOKENIZER_FILE,
        crate::embeddings::HF_WEIGHTS_FILE,
    ] {
        std::fs::write(leaf.join(name), b"{}").expect("write placeholder");
    }
}

// -----------------------------------------------------------------
// #2086 — offline/bundled cross-encoder pre-stage (mirrors the
// embedder's FALLBACK_MODEL_SUBDIR pattern in src/embeddings.rs).
// -----------------------------------------------------------------

/// Start of the error [`CrossEncoder::load_cross_encoder_from_fallback`]
/// returns on a cache miss (#9509: exact reason assertions).
const CROSS_ENCODER_CACHE_MISS_PREFIX: &str = "offline (AI_MEMORY_EMBED_OFFLINE/HF_HUB_OFFLINE): \
     cross-encoder model files not found in pre-stage dir: ";

mod part_01_tests;
mod part_02_tests;
