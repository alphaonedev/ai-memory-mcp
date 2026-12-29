// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! LLM synthesis helper that constructs a proposed `Reflection` memory from a
//! cluster of co-occurring Observations.

use anyhow::{Context, Result};
use chrono::Utc;

use crate::autonomy::AutonomyLlm;
use crate::models::{ConfidenceSource, Memory, MemoryKind, Tier};

use super::clustering::tier_rank;
use super::config::MIN_CLUSTER_SIZE;

/// Synthesise a proposed `Reflection` memory for `cluster` using `llm` with
/// the given `writer` id and optional namespace owner hint (`ns_owner`).
///
/// The proposal carries:
///
/// * Title prefixed with `[reflection]` so an operator inspecting
///   the namespace immediately sees the synthetic origin.
/// * `memory_kind = Reflection`. The substrate `reflect` path
///   will set this anyway; we set it here so the in-memory
///   proposal is internally consistent.
/// * `reflection_depth` left at 0 — the substrate computes the
///   real depth (`max(source.reflection_depth) + 1`) on insert.
/// * Tier = max of source tiers (never downgrade).
/// * Priority = max of source priorities (the reflection inherits
///   the salience of its highest-priority source).
/// * `metadata.scope` = the narrowest source scope (#8850).
pub(super) fn synthesize_proposal(
    llm: &dyn AutonomyLlm,
    writer: &str,
    cluster: &[Memory],
    ns_owner: Option<&str>,
) -> Result<Memory> {
    if cluster.len() < MIN_CLUSTER_SIZE {
        anyhow::bail!(
            "summarize: cluster has {} members (< MIN_CLUSTER_SIZE = {})",
            cluster.len(),
            MIN_CLUSTER_SIZE
        );
    }

    // #8443 — ground the roles: owner from the store, sources labelled.
    // The reflection is written under the curator id (the author of
    // record); the owner hint is the namespace owner, never that id.
    let (owner, input) =
        crate::role_grounding::summary_inputs_with(cluster, ns_owner, Some(writer));
    let summary_text = llm
        .summarize_memories_grounded(owner.as_deref(), &input)
        .context("ReflectionPass::summarize: LLM call failed")?;

    let base_title = cluster
        .iter()
        .map(|m| m.title.as_str())
        .next()
        .unwrap_or("(reflection)");
    let title = format!("[reflection] {base_title}");

    let tier = cluster
        .iter()
        .map(|m| m.tier.clone())
        .max_by_key(tier_rank)
        .unwrap_or(Tier::Mid);
    let priority = cluster.iter().map(|m| m.priority).max().unwrap_or(5);
    // #10830 (`NHI-P1-8`) — propagate `min(source.confidence)` (mapping any
    // non-finite score to 0.0 fail-closed) instead of laundering low-confidence
    // observations into 1.0.
    let confidence = cluster
        .iter()
        .map(|m| {
            if m.confidence.is_finite() {
                m.confidence
            } else {
                0.0
            }
        })
        .min_by(f64::total_cmp)
        .unwrap_or(0.0)
        .clamp(0.0, 1.0);

    let now = Utc::now().to_rfc3339();
    Ok(Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier,
        namespace: cluster[0].namespace.clone(),
        title,
        content: summary_text,
        tags: vec![],
        priority,
        confidence,
        // Substrate `validate_source` accepts a closed set; "system"
        // is the curator's canonical entry-point for autonomous
        // writes (see consolidation pass, autonomy passes).
        source: "system".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        // #8850 — the reflection carries the MOST RESTRICTIVE scope of
        // its sources, never a wider one. Before #8850 (and since #1720
        // D2) every reflection was stamped `collective`, which
        // republished `private` / `team` sources to every agent. An
        // explicit scope is still stamped (the #1720 accidental-default
        // concern), it is just the narrowest source scope. `persist`
        // recomputes it from a fresh read of the sources.
        metadata: {
            let mut metadata = serde_json::json!({
                (crate::META_KEY_SCOPE): crate::visibility::narrowest_scope(cluster).as_str(),
            });
            // #8443 — a reflection over foreign sources is not owner content.
            crate::role_grounding::stamp_folded_with(
                &mut metadata,
                cluster,
                ns_owner,
                Some(writer),
            );
            metadata
        },
        reflection_depth: 0,
        memory_kind: MemoryKind::Reflection,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CuratorDerived,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        cid: None,
        valid_from: None,
        valid_until: None,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    })
}
