// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Envelope construction and human-text rendering for CLI recall.

use crate::cli::CliOutput;
use crate::cli::helpers::{human_age, id_short};
use crate::models::{self, field_names};
use crate::{color, db};
use anyhow::Result;

/// Build the shared JSON/TOON envelope for CLI recall responses.
pub(super) fn build_recall_envelope(
    results: &[(models::Memory, f64)],
    mode: &str,
    outcome: &db::BudgetOutcome,
    budget_tokens: Option<usize>,
    telemetry: &models::RecallTelemetry,
) -> serde_json::Value {
    let scored: Vec<serde_json::Value> = results
        .iter()
        .map(|(m, s)| {
            let mut v = serde_json::to_value(m).unwrap_or_default();
            if let Some(obj) = v.as_object_mut() {
                obj.insert(
                    "score".to_string(),
                    serde_json::json!((s * 1000.0).round() / 1000.0),
                );
            }
            v
        })
        .collect();
    let mut body = serde_json::json!({
        "memories": scored,
        "count": results.len(),
        "mode": mode,
        (field_names::TOKENS_USED): outcome.tokens_used,
    });
    if let Some(b) = budget_tokens {
        body[field_names::BUDGET_TOKENS] = serde_json::json!(b);
        // Phase P6 (R1) meta block — same shape as MCP / HTTP paths.
        body["meta"] = serde_json::json!({
            "budget_tokens_used": outcome.tokens_used,
            "budget_tokens_remaining": outcome.tokens_remaining.unwrap_or(0),
            (field_names::MEMORIES_DROPPED): outcome.memories_dropped,
            "budget_overflow": outcome.budget_overflow,
        });
    }
    // F-L8a — fold the MEASURED semantic-withheld block into `meta`
    // (creating it if the budget sub-block above did not), so a
    // JSON-consuming CLI caller sees in-band when `mode:"hybrid"`
    // scored fewer rows than the corpus holds. CLI recall is a
    // MEASURED sqlite funnel.
    let sw = crate::models::SemanticWithheld::measured(telemetry);
    let sw_value = serde_json::to_value(&sw).unwrap_or(serde_json::Value::Null);
    let meta = body
        .as_object_mut()
        .expect("recall body is always a JSON object")
        .entry("meta".to_string())
        .or_insert_with(|| serde_json::json!({}));
    if let Some(obj) = meta.as_object_mut() {
        obj.insert("semantic_withheld".to_string(), sw_value);
    }
    body
}

/// Emit the concise stderr degrade note when rows were withheld from semantic scoring.
pub(super) fn write_semantic_withheld_note(
    telemetry: &models::RecallTelemetry,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    {
        let withheld = telemetry.embedding_space_mismatch
            + telemetry.embedding_unverified_space
            + telemetry.embedding_dim_mismatch;
        if withheld > 0 {
            writeln!(
                out.stderr,
                "ai-memory: {withheld} row(s) withheld from semantic scoring \
                 (space_mismatch={}, unverified_space={}, dim_mismatch={}); \
                 kept keyword-recallable. Run `ai-memory reembed` to heal.",
                telemetry.embedding_space_mismatch,
                telemetry.embedding_unverified_space,
                telemetry.embedding_dim_mismatch,
            )?;
        }
    }
    Ok(())
}

/// Render CLI recall results in the human-readable format.
pub(super) fn render_human_results(
    results: &[(models::Memory, f64)],
    context: &str,
    mode: &str,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if results.is_empty() {
        writeln!(out.stderr, "no memories found for: {context}")?;
        return Ok(());
    }
    for (mem, score) in results {
        let age = human_age(&mem.updated_at);
        let config = if mem.confidence < 1.0 {
            format!(" conf={:.0}%", mem.confidence * 100.0)
        } else {
            String::new()
        };
        writeln!(
            out.stdout,
            "[{}] {} {} score={:.2} (ns={}, {}x, {}{})",
            color::tier_color(
                mem.tier.as_str(),
                &format!("{}/{}", mem.tier, id_short(&mem.id))
            ),
            color::bold(&mem.title),
            color::priority_bar(mem.priority),
            score,
            color::cyan(&mem.namespace),
            mem.access_count,
            color::dim(&age),
            config
        )?;
        let preview: String = mem.content.chars().take(200).collect();
        writeln!(out.stdout, "  {}\n", color::dim(&preview))?;
    }
    writeln!(
        out.stdout,
        "{} memory(ies) recalled [{}]",
        results.len(),
        mode
    )?;
    Ok(())
}
