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

#[test]
fn canonical_json_hash_and_confidence_tiebreak_cover_all_variants() {
    use crate::models::memory::ConfidenceSignals;

    let mut h1 = blake3::Hasher::new();
    let v1 = json!({
        "z": [null, true, false, 42, -3.5, "hello", {"b": 2, "a": 1}],
        "a": "first"
    });
    hash_canonical_json_value(&mut h1, &v1);

    let mut h2 = blake3::Hasher::new();
    let v2 = json!({
        "a": "first",
        "z": [null, true, false, 42, -3.5, "hello", {"a": 1, "b": 2}]
    });
    hash_canonical_json_value(&mut h2, &v2);
    assert_eq!(h1.finalize(), h2.finalize());

    let sig_a = ConfidenceSignals {
        source_age_days: 1.0,
        atom_derivation: true,
        prior_corroboration_count: 2,
        freshness_factor: 0.9,
        baseline_per_source: 0.6,
    };
    let sig_b = ConfidenceSignals {
        prior_corroboration_count: 5,
        ..sig_a.clone()
    };

    let local_bare = base("m-1", "2026-06-16T01:00:00+00:00");
    let mut remote_rich = base("m-1", "2026-06-16T01:00:00+00:00");
    remote_rich.confidence_decayed_at = Some("2026-06-16T00:30:00+00:00".to_string());
    remote_rich.confidence_signals = Some(sig_a.clone());
    assert!(remote_wins_confidence_tuple(&local_bare, &remote_rich));

    let mut local_rich = remote_rich.clone();
    local_rich.confidence_signals = Some(sig_b);
    let tb_local = confidence_tuple_tiebreak(&local_rich);
    let tb_remote = confidence_tuple_tiebreak(&remote_rich);
    assert_ne!(tb_local, tb_remote);
    assert_eq!(
        remote_wins_confidence_tuple(&local_rich, &remote_rich),
        tb_remote > tb_local
    );
}

#[test]
fn non_object_metadata_lww_and_replicated_caps_and_anonymous_corroboration_reset() {
    // Non-object metadata exercises `lww_whole_value` in both directions.
    let mut local = base("m-corrupt", "2026-06-16T01:00:00+00:00");
    local.metadata = json!("local-non-object");
    let mut remote = base("m-corrupt", "2026-06-16T02:00:00+00:00");
    remote.metadata = json!([1, 2, 3]);
    let merged_remote_wins = merge_memory(&local, &remote);
    assert_eq!(merged_remote_wins.metadata, json!([1, 2, 3]));

    let merged_local_wins = merge_memory(&remote, &local);
    assert_eq!(merged_local_wins.metadata, json!([1, 2, 3]));

    // Tag union cap triggers bounded-join warning branch.
    let half_tags = crate::validate::MAX_REPLICATED_TAGS / 2 + 10;
    let mut local_tags = base("m-tags", "2026-06-16T01:00:00+00:00");
    local_tags.tags = (0..half_tags).map(|i| format!("ltag-{i:04}")).collect();
    let mut remote_tags = base("m-tags", "2026-06-16T02:00:00+00:00");
    remote_tags.tags = (0..half_tags).map(|i| format!("rtag-{i:04}")).collect();
    let merged_tags = merge_memory(&local_tags, &remote_tags);
    assert_eq!(merged_tags.tags.len(), crate::validate::MAX_REPLICATED_TAGS);

    // Oversized joined metadata triggers metadata cap fallback to LWW winner.
    let half = crate::validate::MAX_REPLICATED_METADATA_SIZE / 2 + 1024;
    let mut local_meta = base("m-meta", "2026-06-16T01:00:00+00:00");
    local_meta.metadata = json!({ "local_blob": "a".repeat(half) });
    let mut remote_meta = base("m-meta", "2026-06-16T02:00:00+00:00");
    remote_meta.metadata = json!({ "remote_blob": "b".repeat(half) });
    let merged_meta = merge_memory(&local_meta, &remote_meta);
    assert!(merged_meta.metadata.get("remote_blob").is_some());
    assert!(merged_meta.metadata.get("local_blob").is_none());

    // Corroboration content reset without an `agent_id` yields empty writers and 0.0 weight.
    let mut local_corrob = base("m-corrob", "2026-06-16T01:00:00+00:00");
    local_corrob.content = "old content".to_string();
    local_corrob.metadata = json!({
        "corroboration": {
            "status": "corroborated",
            "required_corroboration": 2,
            "same_model_family_discount": 0.5,
            "content_sha256": "stale-sha"
        }
    });
    let mut remote_corrob = base("m-corrob", "2026-06-16T02:00:00+00:00");
    remote_corrob.content = "new content".to_string();
    remote_corrob.metadata = json!({});
    let merged_corrob = merge_memory(&local_corrob, &remote_corrob);
    let corrob = merged_corrob
        .metadata
        .get("corroboration")
        .expect("corroboration reset present");
    assert_eq!(corrob.get("status"), Some(&json!("asserted")));
    assert_eq!(corrob.get("distinct_writers"), Some(&json!([])));
    assert_eq!(corrob.get("effective_weight"), Some(&json!(0.0)));
}

mod part_01_tests;
mod part_02_tests;
mod w2c_p1_tests;
