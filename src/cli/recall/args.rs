// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! CLI argument schema for `ai-memory recall`.

use clap::Args;

/// Clap-derived arg shape for the `recall` subcommand. Definition moved
/// from `main.rs` verbatim in W5b — fields and attrs unchanged.
#[derive(Args)]
pub struct RecallArgs {
    #[arg(allow_hyphen_values = true)]
    pub context: String,
    #[arg(long, short)]
    pub namespace: Option<String>,
    #[arg(long, default_value_t = 10)]
    pub limit: usize,
    #[arg(long)]
    pub tags: Option<String>,
    #[arg(long)]
    pub since: Option<String>,
    #[arg(long)]
    pub until: Option<String>,
    /// #1834 claim-bitemporal as-of: RFC3339 point in valid-time. Returns only
    /// claims asserted to hold at this instant (valid_from/valid_until window).
    #[arg(long)]
    pub valid_at: Option<String>,
    /// Feature tier for recall: keyword, semantic, smart, autonomous
    #[arg(long, short = 'T')]
    pub tier: Option<String>,
    /// Task 1.5: querying agent's namespace position. Enables scope-based
    /// visibility filtering (private/team/unit/org/collective).
    #[arg(long)]
    pub as_agent: Option<String>,
    /// Task 1.11: context-budget-aware recall. Return the top-ranked
    /// memories whose cumulative estimated tokens fit within N. Omit
    /// for unlimited (limit-based only).
    #[arg(long)]
    pub budget_tokens: Option<usize>,
    /// v0.6.0.0 contextual recall. Comma-separated list of recent
    /// conversation tokens used to bias the query embedding at 70/30
    /// (primary/context). Shifts the recall towards memories that
    /// match both the explicit query and the conversation's nearby
    /// topics.
    #[arg(long, value_delimiter = ',')]
    pub context_tokens: Option<Vec<String>>,
    /// v0.7.0 (issue #518) — when set, splice defaults from
    /// `[agents.defaults.recall_scope]` in `config.toml` for any
    /// filter field not explicitly passed on the command line.
    /// Resolution: explicit args > recall_scope defaults > compiled
    /// defaults. Default `false` preserves v0.6.x recall semantics.
    #[arg(long)]
    pub session_default: bool,
    /// v0.7.0 WT-1-E — when set, recall returns archived sources
    /// (those replaced by their atoms after WT-1-B atomisation)
    /// alongside the atoms. Default `false` surfaces atoms only,
    /// which is the canonical post-atomisation recall unit.
    #[arg(long)]
    pub include_archived: bool,
    /// v0.7.0 Form 4 (issue #757) — restrict results to memories
    /// whose `citations` array is non-empty. Composes with the
    /// other filters; default `false` (no provenance filter).
    #[arg(long)]
    pub has_citations: bool,
    /// v0.7.0 Form 4 (issue #757) — restrict results to memories
    /// whose `source_uri` starts with this prefix. Matches the
    /// substring exactly (no glob/regex). Typical use:
    /// `--source-uri-prefix doc:` to surface every atom or memory
    /// pointing at a substrate doc; `--source-uri-prefix uri:https://`
    /// to surface every memory citing an HTTP source.
    #[arg(long)]
    pub source_uri_prefix: Option<String>,
    /// v0.7.x Form 6 (issue #759) — Batman-taxonomy memory-kind
    /// filter. Comma-separated. Examples:
    ///   --kind concept
    ///   --kind concept,entity,claim
    ///   --kinds concept,entity,claim    (plural alias for MCP parity)
    /// Recognised values: observation, reflection, persona, concept,
    /// entity, claim, relation, event, conversation, decision.
    /// OR-of-kinds within the flag; AND with the other filters.
    /// Pass 'all' or omit for no filter.
    ///
    /// Cluster E audit API-3 (issue #767): the MCP tool param is
    /// `kinds` (plural), so the CLI accepts both spellings via an
    /// alias for cross-interface ergonomics.
    #[arg(long = "kind", alias = "kinds", value_name = "KIND[,KIND...]")]
    pub kind: Option<String>,
    /// v0.7.0 #1098 — restrict to memories whose confidence tier
    /// matches one of {high, medium, low}. Wired through to
    /// [`crate::models::RecallRequest::confidence_tier`] via
    /// `RecallRequest::from_cli_args`; the MCP / HTTP surfaces have
    /// accepted this filter since RC, the CLI surface closes the
    /// three-surface parity gap.
    #[arg(long = "confidence-tier", value_name = "TIER", value_parser = ["high", "medium", "low"])]
    pub confidence_tier: Option<String>,
    /// v0.7.0 #1098 — when set, emit per-row provenance decoration
    /// (Gap-7 #890): `citations`, `source_uri`, `source_span`,
    /// `confidence_source`, `confidence_signals`. The flag flows
    /// through the DTO so MCP / HTTP / CLI agree on the verbose
    /// envelope shape; the JSON renderer downstream owns the actual
    /// expansion (today's CLI emits the full `Memory` row already,
    /// so the flag is preserved for cross-surface parity).
    #[arg(long = "verbose-provenance")]
    pub verbose_provenance: bool,
    /// v0.7.0 #1098 — response format selector: `human` (default
    /// pretty text), `json` (the same envelope `--json` produces),
    /// or `toon` (TOON, ~79% smaller than JSON; see [`crate::toon`]).
    /// The MCP / HTTP surfaces accept the same vocabulary via
    /// `RecallRequest::format`. Default `human` preserves v0.6.x CLI
    /// semantics.
    ///
    /// v1.0.0 #3005 — this selector is now actually READ by the render
    /// path. Pre-fix it was declared, `value_parser`-validated and
    /// marshalled into the DTO, but the only renderer branch was the
    /// global `--json`, so all three values produced byte-identical
    /// HUMAN output: `--format json` silently lied and TOON was
    /// unreachable from the CLI. The global `--json` still takes
    /// precedence (existing scripts keep their exact envelope).
    #[arg(long = "format", value_name = "FORMAT", value_parser = ["human", "json", "toon"], default_value = "human")]
    pub format: String,
    /// v0.7.0 #1257 — session-id parity flag (DTO C2 #967, +0.05
    /// rerank boost under #518). Pre-#1257 this was hard-coded to
    /// `None` in `RecallRequest::from_cli_args`, so a CLI caller
    /// could not reach the in-session ring boost even though MCP
    /// (`{"session_id": "…"}` param) and HTTP (`?session_id=…` or
    /// JSON body) callers could. Optional; omit to preserve v0.6.x
    /// recall semantics.
    #[arg(long = "session-id", value_name = "SESSION_ID")]
    pub session_id: Option<String>,
    /// v1.0.1 #10741 — drop recall candidates whose final score is below
    /// this finite >= 0.0 relevance floor. Omit to keep all ranked hits
    /// up to `--limit` (100% backwards-compatible default).
    #[arg(long = "min-score", value_name = "SCORE", allow_hyphen_values = true)]
    pub min_score: Option<f64>,
    /// v1.1.0 (#10839) — return only retracted or superseded memories matching
    /// the query context (CLI parity with MCP/HTTP `retracted_only`).
    #[arg(long = "retracted-only", default_value_t = false)]
    pub retracted_only: bool,
}

/// CLI surface: marshal a [`RecallArgs`] (clap-derived) into the
/// canonical DTO.
#[must_use]
pub fn recall_request_from_cli_args(
    args: &RecallArgs,
) -> crate::models::recall_request::RecallRequest {
    crate::models::recall_request::RecallRequest {
        context: args.context.clone(),
        namespace: args.namespace.clone(),
        limit: i64::try_from(args.limit).ok(),
        tags: args.tags.clone(),
        since: args.since.clone(),
        until: args.until.clone(),
        valid_at: args.valid_at.clone(),
        as_agent: args.as_agent.clone(),
        budget_tokens: args.budget_tokens.and_then(|v| i64::try_from(v).ok()),
        context_tokens: args.context_tokens.clone(),
        session_default: Some(args.session_default),
        // v0.7.0 #1257 — CLI parity for the session_id boost
        // (#518). Pre-#1257 this was hard-coded to `None`, so
        // a CLI caller could not reach the in-session ring
        // rerank boost even though MCP / HTTP callers could.
        session_id: args.session_id.clone(),
        include_archived: Some(args.include_archived),
        has_citations: Some(args.has_citations),
        source_uri_prefix: args.source_uri_prefix.clone(),
        kinds: args
            .kind
            .as_deref()
            .map(|s| crate::models::recall_request::KindsFilter::Csv(s.to_string())),
        // v0.7.0 #1098 — CLI parity for the 3 recall flags that
        // landed on MCP / HTTP at RC. Pre-#1098 these were hard-
        // coded to `None`, so a CLI caller could not reach the
        // confidence-tier filter, the verbose-provenance
        // decoration, or the `toon` response format selector
        // even though MCP / HTTP callers could.
        confidence_tier: args.confidence_tier.clone(),
        verbose_provenance: Some(args.verbose_provenance),
        // The CLI clap parser supplies a default of `"human"` so
        // the field is never literally absent at this point;
        // marshal it through unchanged so the downstream DTO
        // honours an explicit `--format json` / `--format toon`.
        format: Some(args.format.clone()),
        // #3171 — MCP-only read-governance actor; the CLI resolves its
        // caller from the environment, never from an argument.
        agent_id: None,
        min_score: args.min_score,
        retracted_only: Some(args.retracted_only),
    }
}
