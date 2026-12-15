// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `RecallRequest` — canonical Data Transfer Object for the recall pipeline.
//!
//! Wave-2 Tier-C2 (issue #967): the three recall surfaces (HTTP, MCP, CLI)
//! historically extracted ~17 scalars from their wire shapes and threaded
//! them as positional arguments through `recall_response` (HTTP) /
//! `handle_recall` (MCP) / `run_with_embedder` (CLI). Adding a new field
//! (Form 6 `kinds`, Form 4 `has_citations`, `session_id`, etc.) meant
//! editing four signatures.
//!
//! This module promotes the schemars-derived [`RecallRequest`] (originally
//! defined under `mcp::tools::recall` for D1.3 #984 schema generation)
//! into a canonical DTO every surface marshals into ONCE. Constructors
//! land per surface:
//!
//! * [`RecallRequest::from_mcp_params`] — accepts a `&serde_json::Value`
//!   params bag (the MCP `arguments` shape).
//! * [`RecallRequest::from_http_query`] — accepts a `&RecallQuery`
//!   (HTTP GET).
//! * [`RecallRequest::from_http_body`] — accepts a `&RecallBody`
//!   (HTTP POST).
//! * [`RecallRequest::from_cli_args`] — accepts a `&crate::cli::recall::RecallArgs`.
//!
//! The schemars derivation is preserved verbatim so D1.4 (#985) parity
//! tests in `mcp::tools::recall::d1_3_984_tests` keep matching the
//! legacy hand-coded schema byte-for-byte. The schema struct AND the
//! runtime DTO are now the same type — option (a) in the issue rubric.

use crate::models::MemoryKind;
use crate::models::field_names;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// #1558 batch 5 wave 3 — canonical recall-mode label stamped on the
/// `mode` response field and the `recall_observations` ledger when the
/// hybrid (FTS+semantic) pipeline ran AND the cross-encoder reranker
/// re-ordered the results.
pub const RECALL_MODE_HYBRID_RERANK: &str = "hybrid+rerank";

/// #1839 (TRACT-gap G31) — canonical `mode` field label when the hybrid
/// (FTS + semantic) pipeline ran WITHOUT a reranker re-order. Const-ified
/// from the bare `"hybrid"` literals at the recall-`mode`-field emit sites so
/// the mode vocabulary has one typed source of truth (pm-v3.1 no-hardcoded-
/// literals). Capability-cut (embedder present), NOT a latency tier — see the
/// contract §11 (G31 degradation ledger).
pub const RECALL_MODE_HYBRID: &str = "hybrid";

/// #1839 (TRACT-gap G31) — canonical `mode` field label when only the FTS
/// keyword half ran (no semantic component — embedder absent or degraded).
/// Const-ified from the bare `"keyword"` literals at the recall-`mode`-field
/// emit sites. Capability-cut, NOT a latency tier. NB: distinct from the
/// `meta.recall_mode = "keyword_only"` telemetry label, which is deliberately
/// a different string and is left untouched.
pub const RECALL_MODE_KEYWORD: &str = "keyword";

/// v0.7.0 #972 D1.3 (#984) — `kinds` filter shape for `memory_recall`.
///
/// The legacy hand-coded schema declares this field as a `oneOf` union
/// (array-of-strings OR a single CSV string); modelling it as an
/// `#[serde(untagged)]` enum replicates the wire shape exactly without
/// forcing callers to wrap their CSV in an array.
///
/// Originally lived under `mcp::tools::recall::KindsFilter`; promoted
/// here for the #967 canonical-DTO refactor. Re-exported from the
/// original location for backward compatibility.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[allow(dead_code)]
#[serde(untagged)]
pub enum KindsFilter {
    /// Array of kind tokens, e.g. `["concept", "claim"]`.
    Array(Vec<String>),
    /// Comma-separated kinds string, e.g. `"concept,claim"`.
    Csv(String),
}

impl KindsFilter {
    /// Parse the filter into a vector of [`MemoryKind`] tokens. Returns
    /// `None` when the filter resolves to "no filter declared" — empty
    /// string, empty array, or the literal `"all"`.
    ///
    /// Returns `Some(vec![])` when the caller declared a filter
    /// (non-empty string or non-empty array) but every token was
    /// unknown (Cluster E audit COR-4 #767: an explicit zero-match
    /// filter must NOT silently collapse into "match all").
    #[must_use]
    pub fn parse(&self) -> Option<Vec<MemoryKind>> {
        match self {
            Self::Csv(s) => {
                if s.trim().eq_ignore_ascii_case("all") {
                    return None;
                }
                MemoryKind::parse_csv(s)
            }
            Self::Array(arr) => {
                if arr.is_empty() {
                    return None;
                }
                let mut out: Vec<MemoryKind> = Vec::new();
                for raw in arr {
                    if let Some(k) = MemoryKind::from_str(raw.trim())
                        && !out.contains(&k)
                    {
                        out.push(k);
                    }
                }
                Some(out)
            }
        }
    }
}

/// v0.7.0 #972 D1.3 (#984) / #967 — canonical recall-request DTO.
///
/// Marshalled once per surface (HTTP / MCP / CLI), then handed to the
/// downstream recall pipeline. Adding a new field (Form 6 `kinds`,
/// Form 4 `has_citations`, `confidence_tier`, etc.) lands in one place
/// instead of four positional-arg lists.
///
/// **Schemars contract.** Every doc-comment description and field
/// attribute is byte-equal to the legacy hand-coded entry in
/// [`crate::mcp::registry::tool_definitions`] — see the
/// `d1_3_984_tests::recall_parity_984` parity test which asserts the
/// derived schema matches byte-for-byte.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct RecallRequest {
    /// What to recall
    pub context: String,

    /// Namespace filter
    #[serde(default)]
    pub namespace: Option<String>,

    /// Max results. #3171 — the recall engine CLAMPS this to 50
    /// (`limit.min(50)` on both the hybrid and keyword-only paths); a
    /// larger value returns 50, it is not an error.
    #[serde(default)]
    pub limit: Option<i64>,

    /// Tag filter
    #[serde(default)]
    pub tags: Option<String>,

    /// RFC3339 lower bound on created_at
    #[serde(default)]
    pub since: Option<String>,

    /// RFC3339 upper bound on created_at
    #[serde(default)]
    pub until: Option<String>,

    /// #1834 claim-bitemporal AS-OF: RFC3339 point in VALID-time. Returns only
    /// claims asserted to hold at this instant — `valid_from <= valid_at` AND
    /// (`valid_until` is unset OR `valid_until > valid_at`), half-open
    /// end-exclusive. DISTINCT from `since`/`until` (which bound `created_at`,
    /// transaction-time). `None` = no valid-time filter. Rows with NULL bounds
    /// are unbounded and always match.
    #[serde(default)]
    #[schemars(description = "#1834 claim-bitemporal as-of: RFC3339 point in valid-time.")]
    pub valid_at: Option<String>,

    #[serde(default)]
    #[schemars(description = "#151 scope-visibility agent.")]
    pub as_agent: Option<String>,

    /// P6/R1 cl100k content cap. 0=empty; top kept (meta.budget_overflow=true).
    #[serde(default)]
    pub budget_tokens: Option<i64>,

    /// Recent conversation tokens; biases query embedding 70/30 (v0.6.0.0).
    #[serde(default)]
    pub context_tokens: Option<Vec<String>>,

    /// Splice [agents.defaults.recall_scope]. explicit > scope > defaults.
    #[serde(default)]
    pub session_default: Option<bool>,

    #[serde(default)]
    #[schemars(description = "#518 session id; +0.05 rerank boost for in-session ring (cap 50).")]
    pub session_id: Option<String>,

    /// WT-1-E: include atomised sources alongside atoms.
    #[serde(default)]
    pub include_archived: Option<bool>,

    /// Form 4 (#757): require non-empty citations array.
    #[serde(default)]
    pub has_citations: Option<bool>,

    /// Form 4 (#757): restrict by source_uri prefix (e.g. 'doc:', 'uri:https://').
    #[serde(default)]
    pub source_uri_prefix: Option<String>,

    /// Form 6 (#759) kind filter. Array/CSV. OR within; AND across.
    #[serde(default)]
    pub kinds: Option<KindsFilter>,

    /// Gap 4 (#887) tier filter.
    #[serde(default)]
    pub confidence_tier: Option<String>,

    /// Gap 7 (#890): per-row provenance decoration.
    #[serde(default)]
    pub verbose_provenance: Option<bool>,

    /// Response format. toon_compact saves 79% vs json.
    #[serde(default)]
    pub format: Option<String>,
    /// #3171 — read-governance actor (single-tenant fallback; the resolved
    /// caller wins when present). Honoured by the `memory_recall` read gate
    /// but undeclared until the tool-contract audit.
    #[serde(default)]
    pub agent_id: Option<String>,
    /// #10741: drop rows with score below this finite >= 0.0 floor.
    #[serde(default)]
    pub min_score: Option<f64>,
}

impl RecallRequest {
    /// MCP surface: marshal a `params` JSON bag (the `arguments` field
    /// of a `tools/call` request) into a typed [`RecallRequest`].
    ///
    /// Returns `Err` when `context` is missing — every other field is
    /// optional and defaults via `#[serde(default)]`. The legacy
    /// `handle_recall` body used `params["context"].as_str().ok_or(...)`
    /// to enforce the same invariant; this constructor preserves the
    /// exact error string for callers that match on it.
    ///
    /// On a deserialise failure (e.g. caller passes `limit: "ten"`),
    /// returns the serde error rendered as a string so the MCP
    /// dispatcher can return the corresponding `-32602 Invalid params`.
    ///
    /// # Errors
    /// Returns `Err` when:
    /// * `context` is missing or not a string ("context is required")
    /// * a typed field receives the wrong JSON shape
    ///
    /// **Saturation semantics.** Pre-#967 the legacy code used
    /// `params["limit"].as_u64()` + `usize::try_from(v).unwrap_or(usize::MAX)`,
    /// which silently saturated `u64::MAX` rather than erroring. The
    /// DTO's `limit: Option<i64>` would refuse to deserialize a value
    /// beyond `i64::MAX`, so the constructor clamps `limit` (and
    /// `budget_tokens`) values that exceed the signed range to
    /// `i64::MAX` BEFORE handing the bag to serde. This preserves the
    /// `limit_overflow_saturates` regression test contract.
    pub fn from_mcp_params(params: &Value) -> Result<Self, String> {
        // Pre-flight: legacy callers (and #984 parity tests) expect the
        // exact "context is required" error when the field is missing.
        // serde would surface "missing field `context`" instead; pin the
        // legacy wording here so the wire-level error envelope is stable.
        if params.get("context").and_then(Value::as_str).is_none() {
            return Err(crate::errors::msg::CONTEXT_REQUIRED.to_string());
        }
        // Clamp `limit` / `budget_tokens` so an unsigned overflow value
        // (e.g. `u64::MAX` per `limit_overflow_saturates`) doesn't
        // collapse the constructor into a deserialise error. The recall
        // pipeline caps `limit` at `min(50)` downstream anyway, so the
        // precise value above `i64::MAX` is irrelevant to observable
        // behaviour — only that it doesn't crash.
        let mut owned = params.clone();
        if let Some(obj) = owned.as_object_mut() {
            for key in ["limit", field_names::BUDGET_TOKENS] {
                if let Some(v) = obj.get(key)
                    && let Some(n) = v.as_u64()
                    && n > i64::MAX as u64
                {
                    obj.insert(key.to_string(), Value::from(i64::MAX));
                }
            }
        }
        serde_json::from_value::<Self>(owned).map_err(|e| e.to_string())
    }

    /// HTTP GET surface: marshal a [`crate::models::RecallQuery`] into
    /// the canonical DTO. `context` resolution honours the
    /// `context > query > q` precedence the HTTP handler enforces;
    /// callers must reject the empty result before recall.
    #[must_use]
    pub fn from_http_query(q: &crate::models::RecallQuery) -> Self {
        let context = q
            .context
            .as_deref()
            .or(q.query.as_deref())
            .or(q.q.as_deref())
            .unwrap_or("")
            .to_string();
        Self {
            context,
            namespace: q.namespace.clone(),
            limit: q.limit.and_then(|v| i64::try_from(v).ok()),
            tags: q.tags.clone(),
            since: q.since.clone(),
            until: q.until.clone(),
            valid_at: q.valid_at.clone(),
            as_agent: q.as_agent.clone(),
            budget_tokens: q.budget_tokens.and_then(|v| i64::try_from(v).ok()),
            // #1622 — CSV on the GET surface (`context_tokens=a,b`),
            // mirroring the `kinds` convention; pre-#1622 hard-coded
            // None so HTTP GET callers could not reach the bias.
            context_tokens: q.context_tokens.as_deref().map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(String::from)
                    .collect()
            }),
            session_default: q.session_default,
            session_id: q.session_id.clone(),
            // v0.7.0 #1098 — wired through from RecallQuery; pre-
            // #1098 these were hard-coded to `None` so HTTP callers
            // could not reach the toon_compact format selection,
            // verbose-provenance decoration, confidence-tier filter,
            // or include-archived widening even though MCP callers
            // could.
            include_archived: q.include_archived,
            has_citations: q.has_citations,
            source_uri_prefix: q.source_uri_prefix.clone(),
            kinds: q.kinds.as_deref().map(|s| KindsFilter::Csv(s.to_string())),
            confidence_tier: q.confidence_tier.clone(),
            verbose_provenance: q.verbose_provenance,
            format: q.format.clone(),
            // #3171 — MCP-only read-governance actor; the HTTP surface
            // resolves its caller from `X-Agent-Id`, never from the query.
            agent_id: None,
            min_score: q.min_score,
        }
    }

    /// HTTP POST surface: marshal a [`crate::models::RecallBody`] into
    /// the canonical DTO. `context` resolution honours the
    /// `context > query > q` precedence the HTTP handler enforces.
    #[must_use]
    pub fn from_http_body(body: &crate::models::RecallBody) -> Self {
        let kinds = body.kinds.as_ref().and_then(|raw| {
            if let Some(s) = raw.as_str() {
                Some(KindsFilter::Csv(s.to_string()))
            } else if let Some(arr) = raw.as_array() {
                let strs: Vec<String> = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                Some(KindsFilter::Array(strs))
            } else {
                None
            }
        });
        Self {
            context: body.resolved_query(),
            namespace: body.namespace.clone(),
            limit: body.limit.and_then(|v| i64::try_from(v).ok()),
            tags: body.tags.clone(),
            since: body.since.clone(),
            until: body.until.clone(),
            valid_at: body.valid_at.clone(),
            as_agent: body.as_agent.clone(),
            budget_tokens: body.budget_tokens.and_then(|v| i64::try_from(v).ok()),
            // #1622 — wired through from RecallBody; pre-#1622 this was
            // hard-coded None so HTTP POST callers could not reach the
            // 70/30 context-token embedding bias MCP/CLI callers could.
            context_tokens: body.context_tokens.clone(),
            session_default: body.session_default,
            session_id: body.session_id.clone(),
            // v0.7.0 #1098 — wired through from RecallBody; pre-#1098
            // these were hard-coded to `None`.
            include_archived: body.include_archived,
            has_citations: body.has_citations,
            source_uri_prefix: body.source_uri_prefix.clone(),
            kinds,
            confidence_tier: body.confidence_tier.clone(),
            verbose_provenance: body.verbose_provenance,
            format: body.format.clone(),
            // #3171 — MCP-only read-governance actor; the HTTP surface
            // resolves its caller from `X-Agent-Id`, never from the body.
            agent_id: None,
            min_score: body.min_score,
        }
    }

    /// CLI surface: marshal a [`crate::cli::recall::RecallArgs`] (clap-
    /// derived) into the canonical DTO.
    #[must_use]
    pub fn from_cli_args(args: &crate::cli::recall::RecallArgs) -> Self {
        Self {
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
                .map(|s| KindsFilter::Csv(s.to_string())),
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
        }
    }

    /// Resolved limit clamped to `usize`. The recall pipeline caps the
    /// returned set at `min(50)` downstream; this constructor just
    /// converts the wire `Option<i64>` into a usable size with a
    /// default of 10 when the caller omitted the field.
    #[must_use]
    pub fn resolved_limit(&self) -> usize {
        match self.limit {
            Some(v) if v > 0 => usize::try_from(v).unwrap_or(usize::MAX),
            _ => 10,
        }
    }

    /// Resolved budget-tokens limit clamped to `usize`. `None` when the
    /// caller did not request a budget cap; `Some(0)` is preserved per
    /// the P6/R1 semantics (zero is a legitimate "return nothing"
    /// request distinct from "no budget set").
    #[must_use]
    pub fn resolved_budget_tokens(&self) -> Option<usize> {
        self.budget_tokens.and_then(|v| {
            if v < 0 {
                None
            } else {
                Some(usize::try_from(v).unwrap_or(usize::MAX))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// #1839 (G31) — the recall-`mode` vocabulary SSOT. These exact strings are
    /// the frozen wire contract every recall surface (HTTP/MCP) emits; a change
    /// here is a wire regression. Capability-cut labels, NOT latency tiers.
    #[test]
    fn recall_mode_vocabulary_is_frozen() {
        assert_eq!(RECALL_MODE_HYBRID_RERANK, "hybrid+rerank");
        assert_eq!(RECALL_MODE_HYBRID, "hybrid");
        assert_eq!(RECALL_MODE_KEYWORD, "keyword");
    }

    #[test]
    fn from_mcp_params_requires_context() {
        let err = RecallRequest::from_mcp_params(&json!({})).unwrap_err();
        assert!(
            err.contains("context"),
            "missing context must surface 'context' in the error: {err}"
        );
    }

    #[test]
    fn from_mcp_params_happy_path_minimal() {
        let req = RecallRequest::from_mcp_params(&json!({"context": "hello"})).unwrap();
        assert_eq!(req.context, "hello");
        assert!(req.namespace.is_none());
        assert!(req.limit.is_none());
    }

    #[test]
    fn from_mcp_params_full_field_set() {
        let req = RecallRequest::from_mcp_params(&json!({
            "context": "q",
            "namespace": "ns",
            "limit": 25,
            "tags": "a,b",
            "since": "2026-01-01T00:00:00Z",
            "until": "2026-12-31T00:00:00Z",
            "as_agent": "ai:viewer",
            "budget_tokens": 100,
            "context_tokens": ["alpha", "beta"],
            "session_default": true,
            "session_id": "sess-1",
            "include_archived": true,
            "has_citations": true,
            "source_uri_prefix": "doc:",
            "kinds": "concept,claim",
            "confidence_tier": "confirmed",
            "verbose_provenance": false,
            "format": "toon_compact"
        }))
        .unwrap();
        assert_eq!(req.context, "q");
        assert_eq!(req.namespace.as_deref(), Some("ns"));
        assert_eq!(req.limit, Some(25));
        assert_eq!(req.tags.as_deref(), Some("a,b"));
        assert_eq!(req.budget_tokens, Some(100));
        assert_eq!(
            req.context_tokens.as_deref(),
            Some(&["alpha".to_string(), "beta".to_string()][..])
        );
        assert_eq!(req.session_id.as_deref(), Some("sess-1"));
        assert!(matches!(req.kinds, Some(KindsFilter::Csv(ref s)) if s == "concept,claim"));
        assert_eq!(req.confidence_tier.as_deref(), Some("confirmed"));
        assert_eq!(req.verbose_provenance, Some(false));
    }

    #[test]
    fn from_mcp_params_limit_u64_max_saturates() {
        // Pre-#967 the legacy code used `params["limit"].as_u64()` +
        // `usize::try_from(v).unwrap_or(usize::MAX)`, which silently
        // saturated `u64::MAX`. The DTO field is `Option<i64>`, so
        // the constructor must clamp `u64::MAX` to `i64::MAX` before
        // serde-deserialising; otherwise the existing
        // `mcp::recall::tests::limit_overflow_saturates` regression
        // test would surface a `Result::Err` instead of a successful
        // recall response.
        let req = RecallRequest::from_mcp_params(&json!({
            "context": "q",
            "limit": u64::MAX,
        }))
        .expect("u64::MAX limit must saturate, not error");
        assert_eq!(req.limit, Some(i64::MAX));
    }

    #[test]
    fn from_mcp_params_budget_tokens_u64_max_saturates() {
        // Same saturation contract for budget_tokens.
        let req = RecallRequest::from_mcp_params(&json!({
            "context": "q",
            "budget_tokens": u64::MAX,
        }))
        .expect("u64::MAX budget_tokens must saturate, not error");
        assert_eq!(req.budget_tokens, Some(i64::MAX));
    }

    #[test]
    fn from_mcp_params_unknown_field_tolerated_at_runtime() {
        // v0.7.0 #1052 (Agent-4 F2) — pre-#1052 the struct carried
        // `#[schemars(deny_unknown_fields)]` so the WIRE schema
        // advertised `additionalProperties: false`, but
        // `#[serde(deny_unknown_fields)]` was intentionally omitted so
        // the RUNTIME silently tolerated unknowns. That asymmetry was
        // the bug: clients OBEYING the wire schema rejected inputs the
        // server happily accepted, and clients sending typos (e.g.
        // `"namespce"` for `"namespace"`) had them silently dropped
        // (no -32602) and observed surprising "no filter applied"
        // behaviour.
        //
        // The #1052 fix removes `schemars(deny_unknown_fields)` from
        // every tool-request struct so the wire schema becomes
        // truthful (no `additionalProperties: false` claim). The
        // runtime continues to tolerate unknowns — wider compat for
        // v0.6.x clients with newer field sets — but the schema no
        // longer lies about it. The corollary contract is pinned by
        // `tests/mcp_input_schema_no_false_strict_1052.rs`: the
        // canonical `tool_definitions()` payload must NOT advertise
        // `additionalProperties: false` on any tool's inputSchema.
        //
        // Pinned here so a future re-introduction of the attribute is
        // a visible, intentional change.
        let req = RecallRequest::from_mcp_params(&json!({
            "context": "q",
            "completely_unknown_field": true
        }))
        .expect("unknown fields are tolerated at runtime (post-#1052 contract is wire-truthful)");
        assert_eq!(req.context, "q");
    }

    #[test]
    fn from_mcp_params_kinds_array_shape() {
        let req = RecallRequest::from_mcp_params(&json!({
            "context": "q",
            "kinds": ["concept", "claim"]
        }))
        .unwrap();
        let kinds = req.kinds.expect("kinds present");
        match &kinds {
            KindsFilter::Array(v) => {
                assert_eq!(v, &vec!["concept".to_string(), "claim".to_string()]);
            }
            _ => panic!("expected Array variant: {kinds:?}"),
        }
        let parsed = kinds.parse().expect("parses to Some");
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn kinds_filter_all_treated_as_no_filter() {
        let csv = KindsFilter::Csv("all".to_string());
        assert!(csv.parse().is_none());
        let csv_upper = KindsFilter::Csv("ALL".to_string());
        assert!(csv_upper.parse().is_none());
    }

    #[test]
    fn kinds_filter_empty_array_is_no_filter() {
        let arr = KindsFilter::Array(vec![]);
        assert!(arr.parse().is_none());
    }

    #[test]
    fn kinds_filter_typo_array_returns_empty_some_cor4() {
        // Cluster E audit COR-4 #767: declared filter with only-unknown
        // tokens must NOT collapse into None ("match all"). It returns
        // Some(vec![]) so the downstream filter applies and matches
        // zero rows.
        let arr = KindsFilter::Array(vec!["reflektion".to_string()]);
        let parsed = arr.parse().expect("declared filter returns Some");
        assert!(parsed.is_empty(), "typo'd kinds must return empty Some");
    }

    #[test]
    fn resolved_limit_default_is_ten() {
        let req = RecallRequest {
            context: "q".to_string(),
            ..Default::default()
        };
        assert_eq!(req.resolved_limit(), 10);
    }

    #[test]
    fn resolved_limit_uses_explicit_value() {
        let req = RecallRequest {
            context: "q".to_string(),
            limit: Some(25),
            ..Default::default()
        };
        assert_eq!(req.resolved_limit(), 25);
    }

    #[test]
    fn resolved_budget_tokens_zero_preserved() {
        // P6/R1 — `budget_tokens: 0` is a legitimate request meaning
        // "return zero memories", distinct from `None` ("no cap").
        let req = RecallRequest {
            context: "q".to_string(),
            budget_tokens: Some(0),
            ..Default::default()
        };
        assert_eq!(req.resolved_budget_tokens(), Some(0));
    }

    #[test]
    fn resolved_budget_tokens_none_when_negative() {
        let req = RecallRequest {
            context: "q".to_string(),
            budget_tokens: Some(-1),
            ..Default::default()
        };
        assert!(req.resolved_budget_tokens().is_none());
    }

    #[test]
    fn from_cli_args_round_trips_all_fields() {
        // Pin the CLI surface: clap-derived `RecallArgs` collapses
        // into the canonical DTO via `from_cli_args`. Adding a new
        // CLI flag means extending this round-trip.
        let cli_args = crate::cli::recall::RecallArgs {
            context: "hello".to_string(),
            namespace: Some("ns".to_string()),
            limit: 7,
            tags: Some("rust".to_string()),
            since: Some("2026-01-01T00:00:00Z".to_string()),
            until: Some("2026-12-31T00:00:00Z".to_string()),
            valid_at: None,
            tier: Some("keyword".to_string()),
            as_agent: Some("ai:viewer".to_string()),
            budget_tokens: Some(50),
            context_tokens: Some(vec!["alpha".to_string()]),
            session_default: true,
            include_archived: true,
            has_citations: true,
            source_uri_prefix: Some("doc:".to_string()),
            kind: Some("concept,claim".to_string()),
            // v0.7.0 #1098 — three new CLI parity flags.
            confidence_tier: Some("high".to_string()),
            verbose_provenance: true,
            format: "toon".to_string(),
            // v0.7.0 #1257 — CLI parity for session_id (DTO C2 #967).
            session_id: Some("sess-1".to_string()),
            min_score: Some(0.35),
        };
        let req = RecallRequest::from_cli_args(&cli_args);
        assert_eq!(req.context, "hello");
        assert_eq!(req.namespace.as_deref(), Some("ns"));
        assert_eq!(req.limit, Some(7));
        assert_eq!(req.tags.as_deref(), Some("rust"));
        assert_eq!(req.budget_tokens, Some(50));
        assert_eq!(req.session_default, Some(true));
        assert_eq!(req.include_archived, Some(true));
        assert_eq!(req.has_citations, Some(true));
        assert_eq!(req.source_uri_prefix.as_deref(), Some("doc:"));
        assert!(matches!(req.kinds, Some(KindsFilter::Csv(ref s)) if s == "concept,claim"));
        // v0.7.0 #1098 — pin the three flags wired through.
        assert_eq!(
            req.confidence_tier.as_deref(),
            Some("high"),
            "#1098: --confidence-tier marshals into DTO.confidence_tier"
        );
        assert_eq!(
            req.verbose_provenance,
            Some(true),
            "#1098: --verbose-provenance marshals into DTO.verbose_provenance"
        );
        assert_eq!(
            req.format.as_deref(),
            Some("toon"),
            "#1098: --format marshals into DTO.format"
        );
        // #1257: pin --session-id round-trip into DTO.session_id.
        assert_eq!(
            req.session_id.as_deref(),
            Some("sess-1"),
            "#1257: --session-id marshals into DTO.session_id"
        );
        assert_eq!(
            req.min_score,
            Some(0.35),
            "#10741: --min-score marshals into DTO.min_score"
        );
        // CLI `tier` has no DTO field — it's a CLI-only knob that
        // drives embedder construction, not a wire-level filter.
    }

    #[test]
    fn from_http_query_minimal() {
        let q = crate::models::RecallQuery {
            context: Some("hello".to_string()),
            query: None,
            q: None,
            namespace: None,
            limit: Some(15),
            tags: None,
            since: None,
            until: None,
            valid_at: None,
            as_agent: None,
            budget_tokens: None,
            context_tokens: None,
            session_default: None,
            has_citations: None,
            source_uri_prefix: None,
            kinds: None,
            session_id: None,
            // v0.7.0 #1098 — fields wired through from HTTP wire shape.
            include_archived: None,
            confidence_tier: None,
            verbose_provenance: None,
            format: None,
            min_score: None,
        };
        let req = RecallRequest::from_http_query(&q);
        assert_eq!(req.context, "hello");
        assert_eq!(req.limit, Some(15));
    }

    #[test]
    fn from_http_query_aliases() {
        // `q` → `context` fallback honoured.
        let q = crate::models::RecallQuery {
            context: None,
            query: None,
            q: Some("via-q".to_string()),
            namespace: None,
            limit: None,
            tags: None,
            since: None,
            until: None,
            valid_at: None,
            as_agent: None,
            budget_tokens: None,
            context_tokens: None,
            session_default: None,
            has_citations: None,
            source_uri_prefix: None,
            kinds: None,
            session_id: None,
            // v0.7.0 #1098 — fields wired through from HTTP wire shape.
            include_archived: None,
            confidence_tier: None,
            verbose_provenance: None,
            format: None,
            min_score: None,
        };
        let req = RecallRequest::from_http_query(&q);
        assert_eq!(req.context, "via-q");
    }

    #[test]
    fn round_trip_serialize_deserialize() {
        let req = RecallRequest {
            context: "q".to_string(),
            namespace: Some("ns".to_string()),
            limit: Some(5),
            kinds: Some(KindsFilter::Csv("concept".to_string())),
            ..Default::default()
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: RecallRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.context, req.context);
        assert_eq!(back.namespace, req.namespace);
        assert_eq!(back.limit, req.limit);
    }

    #[test]
    fn from_http_body_wires_context_tokens_1622() {
        // #1622 — pre-fix this field was hard-coded None on the HTTP
        // POST surface while MCP/CLI honored it (the #1098 class).
        let body: crate::models::RecallBody =
            serde_json::from_str(r#"{"context":"x","context_tokens":["alpha","beta"]}"#).unwrap();
        let req = RecallRequest::from_http_body(&body);
        assert_eq!(
            req.context_tokens.as_deref(),
            Some(&["alpha".to_string(), "beta".to_string()][..]),
            "#1622: POST body context_tokens must reach the DTO"
        );
    }

    #[test]
    fn from_http_query_parses_csv_context_tokens_1622() {
        // #1622 — GET surface uses the `kinds`-style CSV convention.
        let mut q = crate::models::RecallQuery {
            context: Some("x".to_string()),
            query: None,
            q: None,
            namespace: None,
            limit: None,
            tags: None,
            since: None,
            until: None,
            valid_at: None,
            as_agent: None,
            budget_tokens: None,
            context_tokens: Some(" alpha, beta ,,".to_string()),
            session_default: None,
            has_citations: None,
            source_uri_prefix: None,
            kinds: None,
            session_id: None,
            include_archived: None,
            confidence_tier: None,
            verbose_provenance: None,
            format: None,
            min_score: None,
        };
        let req = RecallRequest::from_http_query(&q);
        assert_eq!(
            req.context_tokens.as_deref(),
            Some(&["alpha".to_string(), "beta".to_string()][..]),
            "#1622: CSV parses with trim + empty-segment drop"
        );
        q.context_tokens = None;
        let req2 = RecallRequest::from_http_query(&q);
        assert!(req2.context_tokens.is_none());
    }
}
