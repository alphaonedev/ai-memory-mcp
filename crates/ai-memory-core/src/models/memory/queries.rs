// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use serde::Deserialize;

use super::kinds::MemoryKind;
use super::tier::Tier;

#[derive(Debug, Deserialize)]
pub struct SearchQuery {
    /// FTS query string. v0.7.0 Provenance Gap 6 (#889/#891): may be
    /// empty when `source_uri` is supplied (reciprocal source-only
    /// query). Handler rejects only when BOTH are empty.
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub tier: Option<Tier>,
    #[serde(default = "default_limit")]
    pub limit: Option<usize>,
    #[serde(default)]
    pub min_priority: Option<i32>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    #[serde(default)]
    pub tags: Option<String>, // comma-separated
    /// Filter by `metadata.agent_id` (exact match).
    #[serde(default)]
    pub agent_id: Option<String>,
    /// Task 1.5 visibility: the querying agent's namespace position.
    /// When set, results are filtered per `metadata.scope` rules.
    #[serde(default)]
    pub as_agent: Option<String>,
    /// v0.7.0 Provenance Gap 6 (#889) — reciprocal source filter.
    /// When `source_uri=X` is supplied, the result set is narrowed
    /// to memories whose `source_uri` column equals X verbatim. The
    /// partial `idx_memories_source_uri` index (v38) covers the
    /// lookup so the query is O(log N).
    #[serde(default)]
    pub source_uri: Option<String>,
    /// #1579 B4 — response format negotiation: `json` (default) |
    /// `toon` | `toon_compact`. Reuses the MCP TOON encoder
    /// (`crate::toon`); invalid values are rejected with `400`
    /// carrying the SSOT message from
    /// `crate::toon::invalid_format_msg`.
    #[serde(default)]
    pub format: Option<String>,
}

#[allow(clippy::unnecessary_wraps)]
fn default_limit() -> Option<usize> {
    Some(20)
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub tier: Option<Tier>,
    #[serde(default = "default_limit")]
    pub limit: Option<usize>,
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default)]
    pub min_priority: Option<i32>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    /// v1.0.0 #1834 — claim-bitemporal AS-OF: RFC3339 point in VALID-time.
    /// Returns only claims asserted to hold at this instant (their half-open
    /// `[valid_from, valid_until)` window contains it). Omit for no filter.
    #[serde(default)]
    pub valid_at: Option<String>,
    #[serde(default)]
    pub tags: Option<String>,
    /// Filter by `metadata.agent_id` (exact match).
    #[serde(default)]
    pub agent_id: Option<String>,
    /// v1.1.0 (#10817) — filter live memories with `review_due_at <= review_due_before` (RFC 3339).
    #[serde(default)]
    pub review_due_before: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RecallQuery {
    pub context: Option<String>,
    /// `query` alias for `context` — the cert harness (S79) uses
    /// `?query=…`. Both forms route to the same code path; `context`
    /// wins when both are supplied.
    #[serde(default)]
    pub query: Option<String>,
    /// `q` alias for `context`/`query` — matches the search-style API
    /// surface (`/api/v1/memories?q=…`) so callers can use the same
    /// query token field across both endpoints.
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default = "default_recall_limit")]
    pub limit: Option<usize>,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    /// #1834 claim-bitemporal as-of: RFC3339 point in valid-time.
    #[serde(default)]
    pub valid_at: Option<String>,
    /// Task 1.5 visibility filtering.
    #[serde(default)]
    pub as_agent: Option<String>,
    /// Task 1.11 — context-budget-aware recall. When set, return the
    /// top-scored memories whose cumulative estimated tokens fit within
    /// this budget.
    #[serde(default)]
    pub budget_tokens: Option<usize>,
    /// #1622 — salience tokens biasing the recall query embedding,
    /// comma-separated (`context_tokens=alpha,beta`), mirroring the
    /// `kinds` CSV convention for GET query params.
    #[serde(default)]
    pub context_tokens: Option<String>,
    /// v0.7.0 (issue #518) — when `true`, splice defaults from
    /// `[agents.defaults.recall_scope]` in `config.toml` for any
    /// filter field not explicitly set on this request. Resolution:
    /// explicit args > recall_scope defaults > compiled defaults.
    /// Default `false` preserves v0.6.x recall semantics exactly.
    #[serde(default)]
    pub session_default: Option<bool>,
    /// v0.7.0 Form 4 (issue #757) — restrict to memories whose
    /// `citations` array is non-empty. Composes with the other
    /// filters; default `None` preserves v0.7.0 recall semantics.
    #[serde(default)]
    pub has_citations: Option<bool>,
    /// v0.7.0 Form 4 (issue #757) — restrict to memories whose
    /// `source_uri` column begins with this exact prefix.
    #[serde(default)]
    pub source_uri_prefix: Option<String>,
    /// v0.7.x Form 6 (issue #759) — Batman-taxonomy memory-kind
    /// filter. Comma-separated string (`kinds=concept,claim`).
    /// OR-of-kinds within the param; AND with namespace / tags /
    /// time-window / visibility. `None` (default) preserves the
    /// pre-Form-6 "no kind filter" semantics. Unknown tokens are
    /// silently dropped (forward-compat with future variants).
    #[serde(default)]
    pub kinds: Option<String>,
    /// v0.7.0 (issue #518) — per-session "recently accessed" boost.
    /// When set and non-empty, the rerank post-step adds +0.05 to any
    /// recall candidate already in this session's ring buffer (cap
    /// 50 ids, FIFO eviction); the recall hit set is appended to the
    /// ring so subsequent recalls in the same session reuse the new
    /// context. `None`/empty preserves pre-#518 recall semantics
    /// exactly.
    #[serde(default)]
    pub session_id: Option<String>,
    /// v0.7.0 #1098 — WT-1-E include atomised sources alongside atoms.
    /// HTTP parity with the MCP `RecallRequest`. Pre-#1098 this field
    /// was hard-coded to `None` in `RecallRequest::from_http_query`.
    #[serde(default)]
    pub include_archived: Option<bool>,
    /// v0.7.0 #1098 — Gap 4 (#887) confidence-tier filter. HTTP
    /// parity with the MCP `RecallRequest`.
    #[serde(default)]
    pub confidence_tier: Option<String>,
    /// v0.7.0 #1098 — Gap 7 (#890) per-row provenance decoration.
    /// HTTP parity with the MCP `RecallRequest`.
    #[serde(default)]
    pub verbose_provenance: Option<bool>,
    /// v0.7.0 #1098 — response format selector (e.g. `toon_compact`).
    /// HTTP parity with the MCP `RecallRequest`.
    #[serde(default)]
    pub format: Option<String>,
    /// v1.0.1 #10741 — optional minimum relevance score floor (finite >= 0.0).
    #[serde(default)]
    pub min_score: Option<f64>,
    /// v1.1.0 #10839 — return only retracted/superseded claims matching query.
    #[serde(default)]
    pub retracted_only: Option<bool>,
}

#[allow(clippy::unnecessary_wraps)]
fn default_recall_limit() -> Option<usize> {
    Some(10)
}

#[derive(Debug, Deserialize)]
pub struct RecallBody {
    /// Recall context. Accepts either `context` (canonical), `query`
    /// (cert harness alias used by S79), or `q` (matches the
    /// search-style API surface). At least one must be present and
    /// non-empty.
    #[serde(default)]
    pub context: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default = "default_recall_limit")]
    pub limit: Option<usize>,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    /// #1834 claim-bitemporal as-of: RFC3339 point in valid-time.
    #[serde(default)]
    pub valid_at: Option<String>,
    /// Task 1.5 visibility filtering.
    #[serde(default)]
    pub as_agent: Option<String>,
    /// Task 1.11 — context-budget-aware recall.
    #[serde(default)]
    pub budget_tokens: Option<usize>,
    /// #1622 — salience tokens biasing the recall query embedding
    /// (70/30 blend). Pre-#1622 this field was unreachable from HTTP
    /// (hard-coded `None` in `from_http_body`) while MCP + CLI honored
    /// it — the same class #1098 fixed for four other fields.
    #[serde(default)]
    pub context_tokens: Option<Vec<String>>,
    /// v0.7.0 (issue #518) — when `true`, splice defaults from
    /// `[agents.defaults.recall_scope]` in `config.toml` for any
    /// filter field not explicitly set on this request body.
    /// Resolution: explicit args > recall_scope defaults > compiled
    /// defaults. Default `false` preserves v0.6.x recall semantics.
    #[serde(default)]
    pub session_default: Option<bool>,
    /// v0.7.0 Form 4 (issue #757) — restrict to memories whose
    /// `citations` array is non-empty. Composes with the other
    /// filters.
    #[serde(default)]
    pub has_citations: Option<bool>,
    /// v0.7.0 Form 4 (issue #757) — restrict to memories whose
    /// `source_uri` column begins with this exact prefix.
    #[serde(default)]
    pub source_uri_prefix: Option<String>,
    /// v0.7.x Form 6 (issue #759) — Batman-taxonomy memory-kind
    /// filter. Accepts either a JSON array of strings
    /// (`{"kinds": ["concept", "claim"]}`) or a comma-separated
    /// string (`{"kinds": "concept,claim"}`). OR-of-kinds within
    /// the param; AND with the other filters.
    #[serde(default)]
    pub kinds: Option<serde_json::Value>,
    /// v0.7.0 (issue #518) — per-session recency boost. See the
    /// matching field on [`RecallQuery`].
    #[serde(default)]
    pub session_id: Option<String>,
    /// v0.7.0 #1098 — WT-1-E include atomised sources alongside
    /// atoms. HTTP parity with the MCP `RecallRequest`.
    #[serde(default)]
    pub include_archived: Option<bool>,
    /// v0.7.0 #1098 — Gap 4 (#887) confidence-tier filter. HTTP
    /// parity with the MCP `RecallRequest`.
    #[serde(default)]
    pub confidence_tier: Option<String>,
    /// v0.7.0 #1098 — Gap 7 (#890) per-row provenance decoration.
    /// HTTP parity with the MCP `RecallRequest`.
    #[serde(default)]
    pub verbose_provenance: Option<bool>,
    /// v0.7.0 #1098 — response format selector (e.g. `toon_compact`).
    /// HTTP parity with the MCP `RecallRequest`.
    #[serde(default)]
    pub format: Option<String>,
    /// v1.0.1 #10741 — optional minimum relevance score floor (finite >= 0.0).
    #[serde(default)]
    pub min_score: Option<f64>,
    /// v1.1.0 #10839 — return only retracted/superseded claims matching query.
    #[serde(default)]
    pub retracted_only: Option<bool>,
}

impl RecallBody {
    /// Resolve the recall query string from `context`, `query`, or `q`.
    /// Returns the trimmed value, or an empty string when all three are
    /// absent — the caller is expected to reject empty.
    #[must_use]
    pub fn resolved_query(&self) -> String {
        self.context
            .as_deref()
            .or(self.query.as_deref())
            .or(self.q.as_deref())
            .unwrap_or("")
            .trim()
            .to_string()
    }

    /// v0.7.x Form 6 — parse the optional `kinds` JSON field.
    /// Accepts a JSON array of strings or a single comma-separated
    /// string. Treats `"all"` as "no filter" (returns `None`).
    /// Drops unknown tokens silently.
    ///
    /// Cluster E audit COR-4 (issue #767): mirrors
    /// [`MemoryKind::parse_csv`] semantics — an explicit array of
    /// only-unknown tokens (e.g. `["reflektion"]`) returns
    /// `Some(vec![])` (intentional zero-match filter), distinct from
    /// the absent / empty / `"all"` cases which return `None`
    /// (no filter declared).
    #[must_use]
    pub fn resolved_kinds(&self) -> Option<Vec<MemoryKind>> {
        let raw = self.kinds.as_ref()?;
        if let Some(s) = raw.as_str() {
            if s.trim().eq_ignore_ascii_case("all") {
                return None;
            }
            return MemoryKind::parse_csv(s);
        }
        if let Some(arr) = raw.as_array() {
            // Empty JSON array → no filter declared (matches the
            // CSV "" case in parse_csv).
            if arr.is_empty() {
                return None;
            }
            let mut out: Vec<MemoryKind> = Vec::new();
            for v in arr {
                if let Some(name) = v.as_str()
                    && let Some(k) = MemoryKind::from_str(name.trim())
                    && !out.contains(&k)
                {
                    out.push(k);
                }
            }
            // Non-empty array (even if every entry was unknown)
            // returns Some(out); collapsing to None would silently
            // invert a typo'd filter into "match all" (COR-4 bug).
            Some(out)
        } else {
            None
        }
    }
}

impl RecallQuery {
    /// v0.7.x Form 6 — parse the optional `kinds` query string.
    /// Comma-separated. `"all"` (case-insensitive) is treated as "no
    /// filter" (returns `None`). Drops unknown tokens silently.
    #[must_use]
    pub fn resolved_kinds(&self) -> Option<Vec<MemoryKind>> {
        let s = self.kinds.as_deref()?;
        if s.trim().eq_ignore_ascii_case("all") {
            return None;
        }
        MemoryKind::parse_csv(s)
    }
}

#[derive(Debug, Deserialize)]
pub struct ForgetQuery {
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub pattern: Option<String>, // FTS pattern
    #[serde(default)]
    pub tier: Option<Tier>,
}
