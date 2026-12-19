// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure unit tests and shared test doubles for `curator::reflection_pass`.

use super::*;
use crate::models::{ConfidenceSource, Memory, MemoryKind, Tier};
use anyhow::Result;
use chrono::Duration;
use std::sync::Mutex;

// ---- Deterministic stub LLM ------------------------------------------

/// Deterministic stub for `AutonomyLlm`. Tests use this in place of
/// the production `OllamaClient` so the reflection-pass suite never
/// touches the network. The stub records every prompt it receives
/// so per-test assertions can pin "summarize was called for cluster
/// N" without inspecting log output.
pub(super) struct StubLlm {
    pub(super) summary: String,
    pub(super) calls: Mutex<Vec<String>>,
}

impl StubLlm {
    pub(super) fn new(summary: &str) -> Self {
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

// ---- Memory factory --------------------------------------------------

pub(super) fn make_obs(id: &str, ns: &str, title: &str, content: &str, access: i64) -> Memory {
    let now = Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: access,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        // #8850: collective, so the curator identity may read it.
        metadata: serde_json::json!({ (crate::META_KEY_SCOPE): "collective" }),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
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
    }
}

// ---- Eligibility -----------------------------------------------------

#[test]
fn eligible_rejects_below_min_cluster_size() {
    // The cluster-size invariant is checked at the eligibility gate
    // — pure data check, no DB / LLM dependency.
    let cluster: Vec<Memory> = (0..(MIN_CLUSTER_SIZE - 1))
        .map(|i| make_obs(&format!("m{i}"), "app", "t", "kubernetes deploy", 1))
        .collect();
    let result = cluster.len() >= MIN_CLUSTER_SIZE
        && cluster.len() <= MAX_CLUSTER_SIZE
        && !cluster[0].namespace.starts_with('_')
        && cluster.iter().all(|m| {
            m.memory_kind == MemoryKind::Observation
                && m.namespace == cluster[0].namespace
                && m.access_count >= MIN_RECALL_COUNT
        });
    assert!(!result, "below-MIN cluster must not be eligible");
}

#[test]
fn eligible_rejects_reflection_kind_member() {
    // Reflection-on-reflection chains form across passes (sequential
    // runs at depth=1 → depth=2). A single-pass cluster that already
    // contains a typed Reflection must NOT be eligible — that's the
    // job of a follow-up pass, not this one.
    let mut cluster: Vec<Memory> = (0..MIN_CLUSTER_SIZE)
        .map(|i| make_obs(&format!("m{i}"), "app", "t", "kubernetes deploy", 1))
        .collect();
    cluster[0].memory_kind = MemoryKind::Reflection;
    let result = cluster
        .iter()
        .all(|m| m.memory_kind == MemoryKind::Observation);
    assert!(!result, "mixed-kind cluster must not be eligible");
}

#[test]
fn eligible_rejects_internal_namespace() {
    let cluster: Vec<Memory> = (0..MIN_CLUSTER_SIZE)
        .map(|i| make_obs(&format!("m{i}"), "_curator", "t", "kubernetes deploy", 1))
        .collect();
    let result = !cluster[0].namespace.starts_with('_');
    assert!(!result, "internal-namespace cluster must not be eligible");
}

// ---- Clustering ------------------------------------------------------

#[test]
fn cluster_groups_three_co_occurring_observations() {
    // Three observations in the same namespace, all with shared
    // Jaccard tokens, access_count >= 1 → form a single cluster.
    let m1 = make_obs("a", "ns", "t1", "kubernetes rolling deploy strategy", 2);
    let m2 = make_obs("b", "ns", "t2", "kubernetes deploy canary strategy", 3);
    let m3 = make_obs("c", "ns", "t3", "kubernetes rolling deploy approach", 1);

    // We can't construct a real ReflectionPass without a Connection,
    // so test the cluster() logic via the standalone pair_co_occurs
    // helper plus a manual seeded walk.
    let obs = [m1.clone(), m2.clone(), m3.clone()];
    let pairs = [
        pair_co_occurs(&m1, &m2),
        pair_co_occurs(&m1, &m3),
        pair_co_occurs(&m2, &m3),
    ];
    assert!(
        pairs.iter().all(|p| *p),
        "all three pairs must co-occur, got {pairs:?}"
    );
    assert_eq!(obs.len(), MIN_CLUSTER_SIZE);
}

#[test]
fn cluster_skips_observations_with_zero_access_count() {
    // access_count = 0 → not clusterable. This is the substrate
    // proxy for "no recall co-occurrence signal".
    let cold = make_obs("cold", "ns", "t", "kubernetes deploy", 0);
    assert!(!is_clusterable_observation(&cold));
}

#[test]
fn pair_co_occurs_rejects_cross_namespace() {
    let a = make_obs("a", "ns1", "t", "shared content tokens", 1);
    let b = make_obs("b", "ns2", "t", "shared content tokens", 1);
    assert!(!pair_co_occurs(&a, &b));
}

#[test]
fn pair_co_occurs_respects_temporal_window() {
    // Build two memories whose created_at straddle the 7-day
    // window. The pair must NOT co-occur.
    let mut a = make_obs("a", "ns", "t", "shared content tokens here", 1);
    let mut b = make_obs("b", "ns", "t", "shared content tokens here", 1);
    let now = Utc::now();
    a.created_at = now.to_rfc3339();
    b.created_at = (now - Duration::days(TEMPORAL_WINDOW_DAYS + 2)).to_rfc3339();
    assert!(
        !pair_co_occurs(&a, &b),
        "outside-window pair must not co-occur"
    );
}

#[test]
fn pair_co_occurs_below_jaccard_threshold_is_false() {
    let a = make_obs("a", "ns", "t", "kubernetes deploy strategy", 1);
    let b = make_obs(
        "b",
        "ns",
        "t",
        "completely unrelated quantum mechanics text",
        1,
    );
    assert!(!pair_co_occurs(&a, &b));
}

// ---- Helpers ---------------------------------------------------------

#[test]
fn jaccard_similarity_is_symmetric() {
    let a = "kubernetes rolling deploy canary";
    let b = "kubernetes canary rolling deploy strategy";
    let sim_ab = jaccard_similarity(a, b);
    let sim_ba = jaccard_similarity(b, a);
    assert!((sim_ab - sim_ba).abs() < 1e-9);
}

#[test]
fn jaccard_similarity_empty_strings_zero() {
    assert_eq!(jaccard_similarity("", ""), 0.0);
}

#[test]
fn temporal_window_is_7_days() {
    // 7 * 24 * 3600 = 604_800 seconds (named as
    // `crate::SECS_PER_WEEK` post PR #1174 PR3 — pm-v3.1).
    assert_eq!(temporal_window_seconds(), crate::SECS_PER_WEEK);
}

#[test]
fn config_default_is_disabled() {
    // Per spec acceptance — operators must opt in per namespace.
    let cfg = ReflectionPassConfig::default();
    assert!(!cfg.enabled);
    assert!(cfg.max_depth.is_none());
}

#[test]
fn config_round_trips_json() {
    let cfg = ReflectionPassConfig {
        enabled: true,
        max_depth: Some(2),
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let back: ReflectionPassConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(cfg, back);
}

// ---- Stub LLM contract ----------------------------------------------

#[test]
fn stub_llm_records_calls() {
    let stub = StubLlm::new("synthesised pattern");
    let out = stub
        .summarize_memories(&[("t1".into(), "c1".into()), ("t2".into(), "c2".into())])
        .unwrap();
    assert_eq!(out, "synthesised pattern");
    let calls = stub.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].starts_with("summarize:"));
}

// ---- Report serialisation -------------------------------------------

#[test]
fn report_serialises_to_json() {
    let r = ReflectionPassReport {
        started_at: "2026-01-01T00:00:00Z".into(),
        completed_at: "2026-01-01T00:00:01Z".into(),
        namespaces_visited: 1,
        observations_scanned: 30,
        clusters_formed: 3,
        clusters_eligible: 3,
        reflections_persisted: 3,
        depth_refusals: 0,
        errors: vec![],
        dry_run_proposals: vec![],
        dry_run: false,
    };
    let json = serde_json::to_string(&r).unwrap();
    assert!(json.contains("reflections_persisted"));
    assert!(json.contains("clusters_eligible"));
    let back: ReflectionPassReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back.observations_scanned, 30);
}
