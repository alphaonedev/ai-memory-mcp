// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3323 — per-lineage + per-namespace token/cost accounting.
//!
//! This module gives a runaway atomisation/reflection cascade a DOLLAR
//! FIGURE instead of a discovery — the "$50k on the screen". It is
//! deliberately SELF-CONTAINED and ADVISORY: it never sits on the
//! integrity-critical path, holds no durable memory truth, and every
//! increment is best-effort so a metering failure can never fail or roll
//! back a memory write or recall (North Star: degrade, never corrupt).
//!
//! ## Model
//!
//! One counter relation, [`TABLE`], keyed by `(scope_kind, scope_key)`:
//!
//! * [`SCOPE_NAMESPACE`] — `scope_key` is the namespace. The direct
//!   "how much has this namespace cost" figure.
//! * [`SCOPE_LINEAGE`] — `scope_key` is a MEMORY ID, i.e. one node in the
//!   `derives_from` lineage DAG. Each node accrues its OWN tokens at O(1)
//!   on the write path (deliberately NO DAG walk on the hot write path —
//!   the #3196 "writes must not stall" property). The per-lineage-ROOT
//!   figure is a REPORT-time rollup: [`lineage_rollup`] sums a root plus
//!   the descendants reachable through the provenance subset
//!   (`storage::lineage_descendants`).
//!
//! The tokens->cost conversion ([`micro_usd_for_tokens`]) is applied ONLY
//! at rollup time, so the durable rows hold exact integer token counts
//! (never a float — a float aggregate/key would corrupt ordering,
//! PERF-25) and re-pricing the fleet needs no row rewrite.
//!
//! ## Coverage boundary (honest)
//!
//! WRITE metering is universal for the SQLite/default path: it rides
//! `storage::insert_inner`, the single LOCAL-authorship write chokepoint
//! (federation/import admission is excluded — those tokens were spent on
//! the authoring node), plus `PostgresStore::store`. The write counters in
//! [`TABLE`] are cumulative and exact.
//!
//! RECALL metering is DIFFERENT: a recall is PURE (#1953) — it may append
//! only to the `recall_observations` ledger, never mutate a durable table
//! such as [`TABLE`]. So recall token/cost is NOT written on the recall
//! path; it is DERIVED from that ledger at rollup time — one ledger row is
//! one served result, and the served memory's content is tokenized (cl100k)
//! on demand in the rollup functions below (a token count is not expressible
//! in SQL). This keeps this advisory module entirely OFF every
//! integrity-critical path (both recall AND the fold). One consequence: the
//! ledger is pruned to `AI_MEMORY_OBSERVATIONS_TTL_DAYS`, so the derived
//! recalled figure reflects the ledger-retention WINDOW, not all-time — an
//! intentional trade for recall purity, consistent with this module being
//! advisory and disposable (a report of fewer numbers, never wrong ones).
//! The [`record_recall_sqlite`] / `postgres::record_recall_pg` UPSERT
//! funnels remain as a direct-accrual API (exercised by the cost tests) and
//! their stored deltas, when present, are ADDED to the derived figure.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, params, params_from_iter};
use serde::{Deserialize, Serialize};

use crate::models::Memory;

/// The counter relation name (SSOT for the table, shared by the DDL doc
/// twins and every statement in this module).
pub const TABLE: &str = "token_cost_counters";

/// `scope_kind` value: `scope_key` is a namespace.
pub const SCOPE_NAMESPACE: &str = "namespace";
/// `scope_kind` value: `scope_key` is a memory id — a node in the
/// `derives_from` lineage DAG.
pub const SCOPE_LINEAGE: &str = "lineage";

/// Metadata object key holding optional caller-reported LLM spend attribution:
/// `metadata["cost_attribution"] = { "model": "...", "estimated_usd_micros": 12345 }`.
pub const METADATA_COST_ATTRIBUTION_KEY: &str = "cost_attribution";
/// Field key for the optional caller-reported LLM model identifier.
pub const METADATA_MODEL_KEY: &str = "model";
/// Field key for the optional caller-reported spend in micro-USD (`$1e-6`).
pub const METADATA_ESTIMATED_USD_MICROS_KEY: &str = "estimated_usd_micros";
/// Maximum accepted length in bytes for a caller-reported `model` identifier
/// (bounds storage/wire cost; oversized values are ignored fail-closed).
pub const MAX_MODEL_NAME_LEN: usize = 128;
/// Rollup `model` label emitted when multiple distinct caller-reported models
/// contributed to the same namespace or lineage scope.
pub const MIXED_MODELS_LABEL: &str = "mixed";
/// Query mode tag for single-namespace cost rollups.
pub const MODE_NAMESPACE: &str = "namespace";
/// Query mode tag for lineage-root cost rollups.
pub const MODE_LINEAGE: &str = "lineage";
/// Query mode tag for fleet-wide per-namespace cost rollups.
pub const MODE_ALL_NAMESPACES: &str = "all_namespaces";
/// Honest disclosure included on every live cost report distinguishing
/// deterministic content-token metering from optional caller-reported LLM
/// spend attribution.
pub const METERING_DISCLOSURE_NOTE: &str = "tokens_written/tokens_recalled and micro_usd/usd are derived from deterministic \
     cl100k_base content-token metering priced at rate_micro_usd_per_1k_tokens (recall \
     figures reflect the recall_observations retention window); model and \
     estimated_usd_micros/estimated_usd are populated only when callers attach optional \
     LLM spend attribution in memory metadata (metadata.cost_attribution).";

/// Embedded SQLite DDL doc twin, applied by the additive v93 migration arm.
pub const MIGRATION_V93_SQLITE: &str =
    include_str!("../../migrations/sqlite/0077_v93_token_cost_counters.sql");

/// Default blended advisory price: micro-USD ($1e-6) per 1,000 tokens.
/// `10_000` micro-USD / 1K tokens = $0.01 / 1K tokens = $10 / 1M tokens —
/// a deliberately round, blended input+output figure. This is an ESTIMATE
/// for fleet cost-attribution, not a billing oracle; override per
/// deployment with [`RATE_ENV`].
pub const DEFAULT_MICRO_USD_PER_1K_TOKENS: u64 = 10_000;

/// Environment override for [`DEFAULT_MICRO_USD_PER_1K_TOKENS`]. Parsed as
/// a `u64`; an absent or unparseable value falls back to the default
/// (fail-safe — an advisory price must never hard-error).
pub const RATE_ENV: &str = "AI_MEMORY_COST_MICRO_USD_PER_1K_TOKENS";

/// The active micro-USD-per-1K-tokens rate: [`RATE_ENV`] if it parses,
/// else [`DEFAULT_MICRO_USD_PER_1K_TOKENS`]. Read at rollup time only
/// (never on the write/recall hot path), so this is not a hot-path cost.
#[must_use]
pub fn micro_usd_per_1k_tokens() -> u64 {
    std::env::var(RATE_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_MICRO_USD_PER_1K_TOKENS)
}

/// Convert a token count to micro-USD using the active rate. Saturating
/// throughout (a trillion-agent fleet must never wrap a cost into a small
/// number — PERF-01/03): a negative input clamps to 0, the multiply
/// saturates at `u64::MAX`.
#[must_use]
pub fn micro_usd_for_tokens(tokens: i64) -> u64 {
    let t = u64::try_from(tokens.max(0)).unwrap_or(0);
    t.saturating_mul(micro_usd_per_1k_tokens()) / 1_000
}

/// Render micro-USD as a plain `"$D.CC"` string (integer math only — no
/// float ever touches a currency value). `50_000_000_000` micro-USD →
/// `"$50000.00"`.
#[must_use]
pub fn format_usd(micro_usd: u64) -> String {
    let dollars = micro_usd / 1_000_000;
    let cents = (micro_usd % 1_000_000) / 10_000;
    format!("${dollars}.{cents:02}")
}

/// Default lineage-DAG walk depth for [`lineage_rollup`]. Matches the
/// server-side lineage traversal ceiling (`storage::lineage_*`).
pub const DEFAULT_ROLLUP_DEPTH: usize = 5;

/// The SQLite integer ceiling, used to CLAMP an increment so a counter can
/// only ever SATURATE, never wrap (SQLite silently promotes an overflowing
/// `INTEGER + INTEGER` to a float — a corruption this table must not risk).
const I64_CEILING: i64 = i64::MAX;

/// Distinguishes whether a cost rollup carries only deterministic content-token
/// metering or also includes optional caller-reported LLM spend attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostAttributionSource {
    /// Only deterministic `cl100k_base` content-token metering is populated.
    ContentTokensOnly,
    /// Deterministic content-token metering plus optional caller-reported LLM
    /// spend attribution (`model` and/or `estimated_usd_micros`) from memory
    /// metadata.
    ContentTokensAndCallerReported,
}

/// Optional caller-reported LLM spend attribution persisted in
/// `memory.metadata["cost_attribution"]` (backward-compatible with existing
/// rows; no destructive schema changes).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LlmSpendAttribution {
    /// Optional LLM model identifier reported by the caller
    /// (e.g. `"claude-sonnet-4-6"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Optional caller-reported estimated LLM spend in micro-USD (`$1e-6`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_usd_micros: Option<u64>,
}

/// Validate and normalize an optional caller-reported LLM model identifier.
/// Rejects empty strings, control characters, and values exceeding
/// [`MAX_MODEL_NAME_LEN`] bytes.
#[must_use]
pub fn parse_model_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_MODEL_NAME_LEN
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Extract optional caller-reported [`LlmSpendAttribution`] from a memory's
/// `metadata` JSON object.
///
/// Prefers the structured `metadata["cost_attribution"]` object containing
/// `model` and/or `estimated_usd_micros`. For backward-compatible convenience,
/// also recognizes top-level `metadata["estimated_usd_micros"]` (with optional
/// top-level `metadata["model"]`) when `cost_attribution` is absent. Non-integer
/// or negative `estimated_usd_micros` values are ignored fail-closed.
#[must_use]
pub fn extract_llm_spend_attribution(metadata: &serde_json::Value) -> Option<LlmSpendAttribution> {
    let obj = metadata.as_object()?;
    let (model, estimated_usd_micros) = if let Some(attr) = obj
        .get(METADATA_COST_ATTRIBUTION_KEY)
        .and_then(serde_json::Value::as_object)
    {
        let model = attr
            .get(METADATA_MODEL_KEY)
            .and_then(serde_json::Value::as_str)
            .and_then(parse_model_name);
        let estimated = attr
            .get(METADATA_ESTIMATED_USD_MICROS_KEY)
            .and_then(serde_json::Value::as_u64);
        (model, estimated)
    } else if let Some(estimated) = obj
        .get(METADATA_ESTIMATED_USD_MICROS_KEY)
        .and_then(serde_json::Value::as_u64)
    {
        let model = obj
            .get(METADATA_MODEL_KEY)
            .and_then(serde_json::Value::as_str)
            .and_then(parse_model_name);
        (model, Some(estimated))
    } else {
        return None;
    };

    if model.is_none() && estimated_usd_micros.is_none() {
        return None;
    }
    Some(LlmSpendAttribution {
        model,
        estimated_usd_micros,
    })
}

/// Attach validated [`LlmSpendAttribution`] into `metadata["cost_attribution"]`.
/// Returns `true` when at least one valid attribution field was written, and
/// `false` if `metadata` is not a JSON object or no valid field was present.
pub fn attach_llm_spend_attribution(
    metadata: &mut serde_json::Value,
    attribution: &LlmSpendAttribution,
) -> bool {
    let Some(root) = metadata.as_object_mut() else {
        return false;
    };
    let mut inner = serde_json::Map::new();
    if let Some(model) = attribution.model.as_deref().and_then(parse_model_name) {
        inner.insert(
            METADATA_MODEL_KEY.to_string(),
            serde_json::Value::String(model),
        );
    }
    if let Some(micros) = attribution.estimated_usd_micros {
        inner.insert(
            METADATA_ESTIMATED_USD_MICROS_KEY.to_string(),
            serde_json::Value::Number(serde_json::Number::from(micros)),
        );
    }
    if inner.is_empty() {
        return false;
    }
    root.insert(
        METADATA_COST_ATTRIBUTION_KEY.to_string(),
        serde_json::Value::Object(inner),
    );
    true
}

/// Fold helper for optional caller-reported LLM spend attribution across rows.
#[derive(Debug, Default, Clone)]
pub(crate) struct AttributionAccumulator {
    models: BTreeSet<String>,
    estimated_usd_micros: Option<u64>,
}

impl AttributionAccumulator {
    pub(crate) fn fold_metadata(&mut self, metadata: &serde_json::Value) {
        let Some(attr) = extract_llm_spend_attribution(metadata) else {
            return;
        };
        if let Some(model) = attr.model {
            self.models.insert(model);
        }
        if let Some(micros) = attr.estimated_usd_micros {
            self.estimated_usd_micros = Some(
                self.estimated_usd_micros
                    .unwrap_or(0)
                    .saturating_add(micros),
            );
        }
    }

    pub(crate) fn finish(self) -> (Option<String>, Option<u64>) {
        let model = match self.models.len() {
            0 => None,
            1 => self.models.into_iter().next(),
            _ => Some(MIXED_MODELS_LABEL.to_string()),
        };
        (model, self.estimated_usd_micros)
    }

    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.models.is_empty() && self.estimated_usd_micros.is_none()
    }
}

/// A rolled-up counter row plus its derived cost and optional caller-reported
/// LLM spend attribution. Exact integer token counts; content-token cost is
/// computed on demand from [`micro_usd_for_tokens`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CostRollup {
    /// [`SCOPE_NAMESPACE`] or [`SCOPE_LINEAGE`].
    pub scope_kind: String,
    /// The namespace, or the lineage root memory id.
    pub scope_key: String,
    /// Cumulative cl100k_base tokens authored under this scope.
    pub tokens_written: i64,
    /// Cumulative cl100k_base tokens served (recalled) under this scope.
    pub tokens_recalled: i64,
    /// Number of write events attributed to this scope.
    pub write_events: i64,
    /// Number of recall hits attributed to this scope.
    pub recall_events: i64,
    /// Optional LLM model identifier when caller-reported spend attribution
    /// is present in memory metadata (`"mixed"` when multiple distinct models
    /// contributed to the scope).
    pub model: Option<String>,
    /// Optional saturating sum of caller-reported LLM spend in micro-USD
    /// (`$1e-6`). `None` when only content-token metering is present.
    pub estimated_usd_micros: Option<u64>,
}

impl CostRollup {
    /// Written + recalled tokens, saturating.
    #[must_use]
    pub fn tokens_total(&self) -> i64 {
        self.tokens_written.saturating_add(self.tokens_recalled)
    }

    /// Total advisory cost in micro-USD (written + recalled content tokens).
    #[must_use]
    pub fn micro_usd(&self) -> u64 {
        micro_usd_for_tokens(self.tokens_total())
    }

    /// Total advisory cost rendered as `"$D.CC"`.
    #[must_use]
    pub fn usd_string(&self) -> String {
        format_usd(self.micro_usd())
    }

    /// Whether only content-token metering is populated or optional
    /// caller-reported LLM spend attribution is also present.
    #[must_use]
    pub fn attribution_source(&self) -> CostAttributionSource {
        if self.model.is_some() || self.estimated_usd_micros.is_some() {
            CostAttributionSource::ContentTokensAndCallerReported
        } else {
            CostAttributionSource::ContentTokensOnly
        }
    }

    /// Render this rollup into the canonical wire DTO shared by CLI, HTTP, and MCP.
    #[must_use]
    pub fn to_view(&self) -> CostRollupView {
        let rate = micro_usd_per_1k_tokens();
        let tokens_total = self.tokens_total();
        let micro_usd = micro_usd_for_tokens_at_rate(tokens_total, rate);
        CostRollupView {
            scope_kind: self.scope_kind.clone(),
            scope_key: self.scope_key.clone(),
            tokens_written: self.tokens_written,
            tokens_recalled: self.tokens_recalled,
            tokens_total,
            write_events: self.write_events,
            recall_events: self.recall_events,
            rate_micro_usd_per_1k_tokens: rate,
            micro_usd,
            usd: format_usd(micro_usd),
            attribution_source: self.attribution_source(),
            model: self.model.clone(),
            estimated_usd_micros: self.estimated_usd_micros,
            estimated_usd: self.estimated_usd_micros.map(format_usd),
        }
    }
}

/// Convert a token count to micro-USD using an explicit rate (saturating).
#[must_use]
pub fn micro_usd_for_tokens_at_rate(tokens: i64, rate_micro_usd_per_1k: u64) -> u64 {
    let t = u64::try_from(tokens.max(0)).unwrap_or(0);
    t.saturating_mul(rate_micro_usd_per_1k) / 1_000
}

/// Canonical serializable rollup DTO emitted by CLI (`--json`), HTTP
/// (`GET /api/v1/cost`), and MCP (`memory_cost`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostRollupView {
    pub scope_kind: String,
    pub scope_key: String,
    pub tokens_written: i64,
    pub tokens_recalled: i64,
    pub tokens_total: i64,
    pub write_events: i64,
    pub recall_events: i64,
    pub rate_micro_usd_per_1k_tokens: u64,
    pub micro_usd: u64,
    pub usd: String,
    pub attribution_source: CostAttributionSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_usd_micros: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_usd: Option<String>,
}

/// Validated query selector shared by CLI, HTTP, and MCP (CBC-02 / CBC-03 / CBC-06).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CostQuery {
    /// Single-namespace rollup.
    Namespace { namespace: String },
    /// Per-lineage-root rollup (root + `derives_from` provenance descendants).
    Lineage { root_id: String, max_depth: usize },
    /// Fleet-wide per-namespace rollups ordered most-expensive first.
    AllNamespaces,
}

/// Typed validation refusals for [`CostQuery::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CostQueryError {
    ConflictingSelectors { detail: String },
    InvalidNamespace { detail: String },
    InvalidLineageId { detail: String },
    InvalidMaxDepth,
}

impl std::fmt::Display for CostQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConflictingSelectors { detail } => {
                write!(f, "conflicting cost selectors: {detail}")
            }
            Self::InvalidNamespace { detail } => write!(f, "invalid namespace: {detail}"),
            Self::InvalidLineageId { detail } => write!(f, "invalid lineage_id: {detail}"),
            Self::InvalidMaxDepth => f.write_str("max_depth must be >= 1 (got 0)"),
        }
    }
}

impl std::error::Error for CostQueryError {}

impl CostQuery {
    /// Parse and validate raw query parameters from CLI, HTTP, or MCP once at
    /// the boundary.
    ///
    /// # Errors
    ///
    /// Returns a typed [`CostQueryError`] on mutually exclusive selectors,
    /// malformed namespace/id, or `max_depth == 0`.
    pub fn parse(
        namespace: Option<&str>,
        lineage_id: Option<&str>,
        max_depth: Option<usize>,
        all_namespaces: bool,
    ) -> Result<Self, CostQueryError> {
        if namespace.is_some() && lineage_id.is_some() {
            return Err(CostQueryError::ConflictingSelectors {
                detail: "cannot specify both namespace and lineage_id".to_string(),
            });
        }
        if all_namespaces && namespace.is_some() {
            return Err(CostQueryError::ConflictingSelectors {
                detail: "cannot specify both all_namespaces and namespace".to_string(),
            });
        }
        if all_namespaces && lineage_id.is_some() {
            return Err(CostQueryError::ConflictingSelectors {
                detail: "cannot specify both all_namespaces and lineage_id".to_string(),
            });
        }
        if max_depth == Some(0) {
            return Err(CostQueryError::InvalidMaxDepth);
        }
        if let Some(ns) = namespace {
            let trimmed = ns.trim();
            crate::validate::validate_namespace(trimmed).map_err(|e| {
                CostQueryError::InvalidNamespace {
                    detail: e.to_string(),
                }
            })?;
            return Ok(Self::Namespace {
                namespace: trimmed.to_string(),
            });
        }
        if let Some(id) = lineage_id {
            let trimmed = id.trim();
            crate::validate::RequestValidator::validate_id(trimmed).map_err(|e| {
                CostQueryError::InvalidLineageId {
                    detail: e.to_string(),
                }
            })?;
            let clamped_depth = max_depth
                .unwrap_or(DEFAULT_ROLLUP_DEPTH)
                .min(crate::models::vocab::LINEAGE_MAX_DEPTH);
            return Ok(Self::Lineage {
                root_id: trimmed.to_string(),
                max_depth: clamped_depth,
            });
        }
        Ok(Self::AllNamespaces)
    }
}

/// Canonical JSON report envelope returned by CLI (`--json`), HTTP
/// (`GET /api/v1/cost`), and MCP (`memory_cost`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostReport {
    /// `"namespace"`, `"lineage"`, or `"all_namespaces"`.
    pub mode: String,
    /// Active advisory rate in micro-USD per 1,000 tokens.
    pub rate_micro_usd_per_1k_tokens: u64,
    /// Honest disclosure of deterministic content-token metering vs optional
    /// caller-reported LLM spend attribution.
    pub metering_note: String,
    /// Target namespace when `mode == "namespace"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Target lineage root memory id when `mode == "lineage"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_id: Option<String>,
    /// Applied lineage walk depth ceiling when `mode == "lineage"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<usize>,
    /// Whether a metered rollup existed (`mode == "namespace"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<bool>,
    /// Single rollup for `namespace` or `lineage` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollup: Option<CostRollupView>,
    /// Number of namespaces in `rollups` (`mode == "all_namespaces"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
    /// Per-namespace rollups ordered most-expensive first (`mode == "all_namespaces"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollups: Option<Vec<CostRollupView>>,
    /// Fleet-wide total written tokens (`mode == "all_namespaces"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_tokens_written: Option<i64>,
    /// Fleet-wide total recalled tokens (`mode == "all_namespaces"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_tokens_recalled: Option<i64>,
    /// Fleet-wide total tokens (`mode == "all_namespaces"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<i64>,
    /// Fleet-wide advisory micro-USD (`mode == "all_namespaces"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_micro_usd: Option<u64>,
    /// Fleet-wide advisory `"$D.CC"` (`mode == "all_namespaces"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_usd: Option<String>,
    /// Fleet-wide summed caller-reported LLM spend in micro-USD when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_estimated_usd_micros: Option<u64>,
    /// Fleet-wide summed caller-reported LLM spend as `"$D.CC"` when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_estimated_usd: Option<String>,
}

impl CostReport {
    /// Build the canonical single-namespace report.
    #[must_use]
    pub fn from_namespace(namespace: &str, rollup: Option<&CostRollup>) -> Self {
        let rate = micro_usd_per_1k_tokens();
        Self {
            mode: MODE_NAMESPACE.to_string(),
            rate_micro_usd_per_1k_tokens: rate,
            metering_note: METERING_DISCLOSURE_NOTE.to_string(),
            namespace: Some(namespace.to_string()),
            lineage_id: None,
            max_depth: None,
            found: Some(rollup.is_some()),
            rollup: rollup.map(CostRollup::to_view),
            count: None,
            rollups: None,
            total_tokens_written: None,
            total_tokens_recalled: None,
            total_tokens: None,
            total_micro_usd: None,
            total_usd: None,
            total_estimated_usd_micros: None,
            total_estimated_usd: None,
        }
    }

    /// Build the canonical lineage-root report.
    #[must_use]
    pub fn from_lineage(root_id: &str, max_depth: usize, rollup: &CostRollup) -> Self {
        let rate = micro_usd_per_1k_tokens();
        Self {
            mode: MODE_LINEAGE.to_string(),
            rate_micro_usd_per_1k_tokens: rate,
            metering_note: METERING_DISCLOSURE_NOTE.to_string(),
            namespace: None,
            lineage_id: Some(root_id.to_string()),
            max_depth: Some(max_depth),
            found: None,
            rollup: Some(rollup.to_view()),
            count: None,
            rollups: None,
            total_tokens_written: None,
            total_tokens_recalled: None,
            total_tokens: None,
            total_micro_usd: None,
            total_usd: None,
            total_estimated_usd_micros: None,
            total_estimated_usd: None,
        }
    }

    /// Build the canonical fleet-wide all-namespaces report.
    #[must_use]
    pub fn from_all_namespaces(rollups: &[CostRollup]) -> Self {
        let rate = micro_usd_per_1k_tokens();
        let views: Vec<CostRollupView> = rollups.iter().map(CostRollup::to_view).collect();
        let mut total_written = 0_i64;
        let mut total_recalled = 0_i64;
        let mut total_estimated: Option<u64> = None;
        for r in rollups {
            total_written = total_written.saturating_add(r.tokens_written);
            total_recalled = total_recalled.saturating_add(r.tokens_recalled);
            if let Some(est) = r.estimated_usd_micros {
                total_estimated = Some(total_estimated.unwrap_or(0).saturating_add(est));
            }
        }
        let total_tokens = total_written.saturating_add(total_recalled);
        let total_micro_usd = micro_usd_for_tokens_at_rate(total_tokens, rate);
        Self {
            mode: MODE_ALL_NAMESPACES.to_string(),
            rate_micro_usd_per_1k_tokens: rate,
            metering_note: METERING_DISCLOSURE_NOTE.to_string(),
            namespace: None,
            lineage_id: None,
            max_depth: None,
            found: None,
            rollup: None,
            count: Some(views.len()),
            rollups: Some(views),
            total_tokens_written: Some(total_written),
            total_tokens_recalled: Some(total_recalled),
            total_tokens: Some(total_tokens),
            total_micro_usd: Some(total_micro_usd),
            total_usd: Some(format_usd(total_micro_usd)),
            total_estimated_usd_micros: total_estimated,
            total_estimated_usd: total_estimated.map(format_usd),
        }
    }
}

/// Scalar Prometheus gauge snapshot (zero high-cardinality labels).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CostMetricsSummary {
    /// Total tracked tokens (written + recalled) across all namespaces.
    pub tokens_total: i64,
    /// Total rows present in `token_cost_counters`.
    pub rows_total: i64,
    /// Number of namespaces with non-empty cost rollups.
    pub namespaces_total: i64,
    /// Total advisory micro-USD derived from tracked content tokens.
    pub advisory_micro_usd_total: i64,
    /// Total caller-reported LLM spend in micro-USD across all namespaces (`0`
    /// when no caller-reported attribution is present).
    pub estimated_usd_micros_total: i64,
}

impl CostMetricsSummary {
    /// Build a scalar summary from per-namespace rollups and counter row count.
    #[must_use]
    pub fn from_rollups(rollups: &[CostRollup], counter_rows_total: i64) -> Self {
        let mut tokens_total = 0_i64;
        let mut est_total = 0_u64;
        for r in rollups {
            tokens_total = tokens_total.saturating_add(r.tokens_total());
            if let Some(est) = r.estimated_usd_micros {
                est_total = est_total.saturating_add(est);
            }
        }
        let advisory_u64 = micro_usd_for_tokens(tokens_total);
        Self {
            tokens_total,
            rows_total: counter_rows_total.max(0),
            namespaces_total: i64::try_from(rollups.len()).unwrap_or(i64::MAX),
            advisory_micro_usd_total: i64::try_from(advisory_u64).unwrap_or(i64::MAX),
            estimated_usd_micros_total: i64::try_from(est_total).unwrap_or(i64::MAX),
        }
    }
}

/// Publish a [`CostMetricsSummary`] onto an EXPLICIT metrics registry handle.
pub fn publish_metrics_into(
    metrics: &crate::metrics::Metrics,
    summary: &CostMetricsSummary,
    now_unix: i64,
) {
    metrics.cost_tokens_total.set(summary.tokens_total);
    metrics.cost_rows_total.set(summary.rows_total);
    metrics.cost_namespaces_total.set(summary.namespaces_total);
    metrics
        .cost_advisory_micro_usd_total
        .set(summary.advisory_micro_usd_total);
    metrics
        .cost_estimated_usd_micros_total
        .set(summary.estimated_usd_micros_total);
    metrics.cost_gauge_refreshed_at.set(now_unix);
}

/// Publish a [`CostMetricsSummary`] onto the process-global metrics registry.
pub fn publish_metrics(summary: &CostMetricsSummary, now_unix: i64) {
    publish_metrics_into(crate::metrics::registry(), summary, now_unix);
}

// ---------------------------------------------------------------------------
// SQLite increment funnels (best-effort — never fail the caller's write).
// ---------------------------------------------------------------------------

/// Upsert one scope's WRITE delta. `MIN(... , I64_CEILING)` makes the
/// counter saturate rather than overflow into a float.
const WRITE_UPSERT_SQL: &str = "INSERT INTO token_cost_counters \
    (scope_kind, scope_key, tokens_written, write_events, tokens_recalled, recall_events, updated_at) \
    VALUES (?1, ?2, ?3, ?4, 0, 0, ?5) \
    ON CONFLICT(scope_kind, scope_key) DO UPDATE SET \
        tokens_written = MIN(tokens_written + excluded.tokens_written, 9223372036854775807), \
        write_events   = MIN(write_events + excluded.write_events, 9223372036854775807), \
        updated_at     = excluded.updated_at";

/// Upsert one scope's RECALL delta.
const RECALL_UPSERT_SQL: &str = "INSERT INTO token_cost_counters \
    (scope_kind, scope_key, tokens_written, write_events, tokens_recalled, recall_events, updated_at) \
    VALUES (?1, ?2, 0, 0, ?3, ?4, ?5) \
    ON CONFLICT(scope_kind, scope_key) DO UPDATE SET \
        tokens_recalled = MIN(tokens_recalled + excluded.tokens_recalled, 9223372036854775807), \
        recall_events   = MIN(recall_events + excluded.recall_events, 9223372036854775807), \
        updated_at      = excluded.updated_at";

/// Best-effort: attribute a single LOCAL-authorship write to its namespace
/// and its own lineage node. A failure (e.g. a partial-schema fixture with
/// no counter table) is logged at debug and swallowed — advisory metering
/// must never fail a durable write (North Star). Runs on the caller's
/// write connection, so it commits atomically with the insert's tx.
pub fn record_write_sqlite(conn: &Connection, mem: &Memory, memory_id: &str) {
    if let Err(e) = try_record_write(conn, mem, memory_id) {
        tracing::debug!(target: "cost", "token/cost write metering skipped (non-fatal): {e}");
    }
}

fn try_record_write(conn: &Connection, mem: &Memory, memory_id: &str) -> rusqlite::Result<()> {
    let tokens = clamp_tokens(crate::models::tokens::count_memory_tokens(mem));
    let now = now_rfc3339();
    // #10733 (PERF-4B): coalesce the two scope upserts into one WriteTxn when
    // called standalone in autocommit; when invoked inside `insert_inner`'s
    // WriteTxn (`!conn.is_autocommit()`), join the enclosing transaction directly.
    let txn = if conn.is_autocommit() {
        Some(crate::storage::connection::WriteTxn::begin(conn)?)
    } else {
        None
    };
    let mut stmt = conn.prepare_cached(WRITE_UPSERT_SQL)?;
    stmt.execute(params![SCOPE_NAMESPACE, mem.namespace, tokens, 1_i64, now])?;
    stmt.execute(params![SCOPE_LINEAGE, memory_id, tokens, 1_i64, now])?;
    drop(stmt);
    if let Some(txn) = txn {
        txn.commit()?;
    }
    Ok(())
}

/// Best-effort: attribute a served recall set to each result's namespace
/// and lineage node. Deltas are AGGREGATED per scope in-process so a
/// 50-result recall spanning one namespace pays one namespace upsert, not
/// fifty. A failure is logged at debug and swallowed.
pub fn record_recall_sqlite(conn: &Connection, results: &[(Memory, f64)]) {
    if results.is_empty() {
        return;
    }
    if let Err(e) = try_record_recall(conn, results) {
        tracing::debug!(target: "cost", "token/cost recall metering skipped (non-fatal): {e}");
    }
}

fn try_record_recall(conn: &Connection, results: &[(Memory, f64)]) -> rusqlite::Result<()> {
    // (scope_kind, scope_key) -> (tokens, events)
    let mut agg: std::collections::BTreeMap<(&str, &str), (i64, i64)> =
        std::collections::BTreeMap::new();
    for (mem, _score) in results {
        let tokens = clamp_tokens(crate::models::tokens::count_memory_tokens(mem));
        accumulate(&mut agg, SCOPE_NAMESPACE, &mem.namespace, tokens);
        accumulate(&mut agg, SCOPE_LINEAGE, &mem.id, tokens);
    }
    if agg.is_empty() {
        return Ok(());
    }
    let now = now_rfc3339();
    // #10733 (PERF-4B) sibling: coalesce aggregated recall upserts into one
    // WriteTxn when called in autocommit.
    let txn = if conn.is_autocommit() {
        Some(crate::storage::connection::WriteTxn::begin(conn)?)
    } else {
        None
    };
    let mut stmt = conn.prepare_cached(RECALL_UPSERT_SQL)?;
    for ((kind, key), (tokens, events)) in agg {
        stmt.execute(params![kind, key, tokens, events, now])?;
    }
    drop(stmt);
    if let Some(txn) = txn {
        txn.commit()?;
    }
    Ok(())
}

fn accumulate<'a>(
    agg: &mut std::collections::BTreeMap<(&'a str, &'a str), (i64, i64)>,
    kind: &'a str,
    key: &'a str,
    tokens: i64,
) {
    let entry = agg.entry((kind, key)).or_insert((0, 0));
    entry.0 = entry.0.saturating_add(tokens);
    entry.1 = entry.1.saturating_add(1);
}

// ---------------------------------------------------------------------------
// SQLite rollup queries (report path — cost model applied here).
// ---------------------------------------------------------------------------

// v1.0.0 #3323 hotfix (#1953 recall-purity) — RECALL cost is DERIVED from the
// append-only `recall_observations` ledger at rollup time, never written on
// the (pure) recall path. One ledger row is one served result; the served
// memory's content is tokenized (cl100k) here because a token count is not
// expressible in SQL. Every derive is BEST-EFFORT: an absent ledger/join
// (e.g. a counter-only fixture, or a memory since deleted) contributes zero
// rather than failing the rollup — advisory, disposable (degrade, never
// corrupt). The ledger is pruned to `AI_MEMORY_OBSERVATIONS_TTL_DAYS`, so the
// derived recall figure reflects the retention window, not all-time.

/// Ledger-derived recalled `(tokens, events)` for one namespace.
fn derive_namespace_recall(conn: &Connection, namespace: &str) -> (i64, i64) {
    (|| -> rusqlite::Result<(i64, i64)> {
        let mut stmt = conn.prepare_cached(
            "SELECT m.content FROM recall_observations ro \
             JOIN memories m ON m.id = ro.memory_id WHERE m.namespace = ?1",
        )?;
        let mut acc = (0_i64, 0_i64);
        let rows = stmt.query_map(params![namespace], |r| r.get::<_, String>(0))?;
        for content in rows {
            acc.0 = acc
                .0
                .saturating_add(clamp_tokens(crate::models::tokens::count_tokens_cl100k(&content?)));
            acc.1 = acc.1.saturating_add(1);
        }
        Ok(acc)
    })()
    .unwrap_or_else(|e| {
        tracing::debug!(target: "cost", "recall-ledger derive (namespace) skipped (non-fatal): {e}");
        (0, 0)
    })
}

/// Ledger-derived recalled `(tokens, events)` over an explicit memory-id set
/// (the lineage node set: a root plus its provenance descendants).
fn derive_ids_recall(conn: &Connection, ids: &std::collections::BTreeSet<String>) -> (i64, i64) {
    if ids.is_empty() {
        return (0, 0);
    }
    (|| -> rusqlite::Result<(i64, i64)> {
        let placeholders = std::iter::repeat_n("?", ids.len())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT m.content FROM recall_observations ro \
             JOIN memories m ON m.id = ro.memory_id WHERE m.id IN ({placeholders})"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut acc = (0_i64, 0_i64);
        let rows = stmt.query_map(params_from_iter(ids.iter()), |r| r.get::<_, String>(0))?;
        for content in rows {
            acc.0 = acc
                .0
                .saturating_add(clamp_tokens(crate::models::tokens::count_tokens_cl100k(
                    &content?,
                )));
            acc.1 = acc.1.saturating_add(1);
        }
        Ok(acc)
    })()
    .unwrap_or_else(|e| {
        tracing::debug!(target: "cost", "recall-ledger derive (lineage) skipped (non-fatal): {e}");
        (0, 0)
    })
}

/// Ledger-derived recalled `(tokens, events)` per namespace, for the
/// fleet-wide report. One pass over the ledger, aggregated in-process.
fn derive_all_namespace_recall(
    conn: &Connection,
) -> std::collections::BTreeMap<String, (i64, i64)> {
    (|| -> rusqlite::Result<std::collections::BTreeMap<String, (i64, i64)>> {
        let mut stmt = conn.prepare_cached(
            "SELECT m.namespace, m.content FROM recall_observations ro \
             JOIN memories m ON m.id = ro.memory_id",
        )?;
        let mut map: std::collections::BTreeMap<String, (i64, i64)> =
            std::collections::BTreeMap::new();
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (ns, content) = row?;
            let entry = map.entry(ns).or_insert((0_i64, 0_i64));
            entry.0 = entry
                .0
                .saturating_add(clamp_tokens(crate::models::tokens::count_tokens_cl100k(&content)));
            entry.1 = entry.1.saturating_add(1);
        }
        Ok(map)
    })()
    .unwrap_or_else(|e| {
        tracing::debug!(target: "cost", "recall-ledger derive (all-namespace) skipped (non-fatal): {e}");
        std::collections::BTreeMap::new()
    })
}

/// Best-effort: derive optional caller-reported LLM spend attribution for one
/// namespace from `memories.metadata`.
fn derive_namespace_attribution(
    conn: &Connection,
    namespace: &str,
) -> (Option<String>, Option<u64>) {
    (|| -> rusqlite::Result<(Option<String>, Option<u64>)> {
        let mut stmt = conn.prepare_cached(
            "SELECT metadata FROM memories \
             WHERE namespace = ?1 \
               AND (metadata LIKE '%cost_attribution%' OR metadata LIKE '%estimated_usd_micros%')",
        )?;
        let mut acc = AttributionAccumulator::default();
        let rows = stmt.query_map(params![namespace], |r| r.get::<_, String>(0))?;
        for raw in rows {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw?) {
                acc.fold_metadata(&val);
            }
        }
        Ok(acc.finish())
    })()
    .unwrap_or_else(|e| {
        tracing::debug!(
            target: "cost",
            "llm-spend-attribution derive (namespace) skipped (non-fatal): {e}"
        );
        (None, None)
    })
}

/// Best-effort: derive optional caller-reported LLM spend attribution per
/// namespace across all rows in `memories`.
fn derive_all_namespace_attribution(
    conn: &Connection,
) -> BTreeMap<String, (Option<String>, Option<u64>)> {
    (|| -> rusqlite::Result<BTreeMap<String, (Option<String>, Option<u64>)>> {
        let mut stmt = conn.prepare_cached(
            "SELECT namespace, metadata FROM memories \
             WHERE metadata LIKE '%cost_attribution%' OR metadata LIKE '%estimated_usd_micros%'",
        )?;
        let mut acc_by_ns: BTreeMap<String, AttributionAccumulator> = BTreeMap::new();
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (ns, raw) = row?;
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                let entry = acc_by_ns.entry(ns).or_default();
                entry.fold_metadata(&val);
            }
        }
        Ok(acc_by_ns
            .into_iter()
            .filter(|(_, acc)| !acc.is_empty())
            .map(|(ns, acc)| (ns, acc.finish()))
            .collect())
    })()
    .unwrap_or_else(|e| {
        tracing::debug!(
            target: "cost",
            "llm-spend-attribution derive (all-namespace) skipped (non-fatal): {e}"
        );
        BTreeMap::new()
    })
}

/// Best-effort: derive optional caller-reported LLM spend attribution across
/// an explicit memory-id closure.
fn derive_ids_attribution(
    conn: &Connection,
    ids: &BTreeSet<String>,
) -> (Option<String>, Option<u64>) {
    if ids.is_empty() {
        return (None, None);
    }
    (|| -> rusqlite::Result<(Option<String>, Option<u64>)> {
        let placeholders = std::iter::repeat_n("?", ids.len())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT metadata FROM memories \
             WHERE id IN ({placeholders}) \
               AND (metadata LIKE '%cost_attribution%' OR metadata LIKE '%estimated_usd_micros%')"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut acc = AttributionAccumulator::default();
        let rows = stmt.query_map(params_from_iter(ids.iter()), |r| r.get::<_, String>(0))?;
        for raw in rows {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw?) {
                acc.fold_metadata(&val);
            }
        }
        Ok(acc.finish())
    })()
    .unwrap_or_else(|e| {
        tracing::debug!(
            target: "cost",
            "llm-spend-attribution derive (lineage) skipped (non-fatal): {e}"
        );
        (None, None)
    })
}

/// The per-namespace rollup for one namespace, or `None` if the namespace
/// has never been metered.
///
/// # Errors
///
/// Propagates any `rusqlite` error (e.g. the counter table is absent).
pub fn namespace_rollup(
    conn: &Connection,
    namespace: &str,
) -> rusqlite::Result<Option<CostRollup>> {
    let stored: Option<CostRollup> = conn
        .query_row(
            "SELECT scope_key, tokens_written, tokens_recalled, write_events, recall_events \
             FROM token_cost_counters WHERE scope_kind = ?1 AND scope_key = ?2",
            params![SCOPE_NAMESPACE, namespace],
            |row| {
                Ok(CostRollup {
                    scope_kind: SCOPE_NAMESPACE.to_string(),
                    scope_key: row.get(0)?,
                    tokens_written: row.get(1)?,
                    tokens_recalled: row.get(2)?,
                    write_events: row.get(3)?,
                    recall_events: row.get(4)?,
                    model: None,
                    estimated_usd_micros: None,
                })
            },
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    // #1953 recall-purity — fold the ledger-derived recall figure onto the
    // stored write counters (recall no longer writes the counter table).
    let (dr_tokens, dr_events) = derive_namespace_recall(conn, namespace);
    let (model, estimated_usd_micros) = derive_namespace_attribution(conn, namespace);
    match stored {
        Some(mut r) => {
            r.tokens_recalled = r.tokens_recalled.saturating_add(dr_tokens);
            r.recall_events = r.recall_events.saturating_add(dr_events);
            r.model = model;
            r.estimated_usd_micros = estimated_usd_micros;
            Ok(Some(r))
        }
        None if dr_events == 0 && model.is_none() && estimated_usd_micros.is_none() => Ok(None),
        None => Ok(Some(CostRollup {
            scope_kind: SCOPE_NAMESPACE.to_string(),
            scope_key: namespace.to_string(),
            tokens_written: 0,
            tokens_recalled: dr_tokens,
            write_events: 0,
            recall_events: dr_events,
            model,
            estimated_usd_micros,
        })),
    }
}

/// Every per-namespace rollup, most-expensive first. The fleet-wide "where
/// is the money going" report.
///
/// # Errors
///
/// Propagates any `rusqlite` error.
pub fn all_namespace_rollups(conn: &Connection) -> rusqlite::Result<Vec<CostRollup>> {
    let mut stmt = conn.prepare(
        "SELECT scope_key, tokens_written, tokens_recalled, write_events, recall_events \
         FROM token_cost_counters WHERE scope_kind = ?1",
    )?;
    let stored: Vec<CostRollup> = stmt
        .query_map(params![SCOPE_NAMESPACE], |row| {
            Ok(CostRollup {
                scope_kind: SCOPE_NAMESPACE.to_string(),
                scope_key: row.get(0)?,
                tokens_written: row.get(1)?,
                tokens_recalled: row.get(2)?,
                write_events: row.get(3)?,
                recall_events: row.get(4)?,
                model: None,
                estimated_usd_micros: None,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    // #1953 recall-purity — recall no longer writes the counter table, so
    // merge the stored write counters with the ledger-derived recall figures
    // (including namespaces that have only been recalled, never written) and
    // rank by total spend in-process.
    let mut by_ns: BTreeMap<String, CostRollup> = stored
        .into_iter()
        .map(|r| (r.scope_key.clone(), r))
        .collect();
    for (ns, (dr_tokens, dr_events)) in derive_all_namespace_recall(conn) {
        let entry = by_ns.entry(ns.clone()).or_insert_with(|| CostRollup {
            scope_kind: SCOPE_NAMESPACE.to_string(),
            scope_key: ns,
            tokens_written: 0,
            tokens_recalled: 0,
            write_events: 0,
            recall_events: 0,
            model: None,
            estimated_usd_micros: None,
        });
        entry.tokens_recalled = entry.tokens_recalled.saturating_add(dr_tokens);
        entry.recall_events = entry.recall_events.saturating_add(dr_events);
    }
    for (ns, (model, estimated_usd_micros)) in derive_all_namespace_attribution(conn) {
        let entry = by_ns.entry(ns.clone()).or_insert_with(|| CostRollup {
            scope_kind: SCOPE_NAMESPACE.to_string(),
            scope_key: ns,
            tokens_written: 0,
            tokens_recalled: 0,
            write_events: 0,
            recall_events: 0,
            model: None,
            estimated_usd_micros: None,
        });
        entry.model = model;
        entry.estimated_usd_micros = estimated_usd_micros;
    }
    let mut out: Vec<CostRollup> = by_ns.into_values().collect();
    // Most-expensive first (total tokens), ties broken by scope_key — the
    // same order the previous SQL `ORDER BY` produced.
    out.sort_by(|a, b| {
        b.tokens_total()
            .cmp(&a.tokens_total())
            .then_with(|| a.scope_key.cmp(&b.scope_key))
    });
    Ok(out)
}

/// The per-lineage-ROOT rollup over an explicit deduplicated node closure.
///
/// Mirrors `postgres::lineage_nodes_rollup_pg` so caller-scoped visibility
/// filtering on non-admin lineage queries can pass the exact visible closure.
///
/// # Errors
///
/// Propagates any `rusqlite` error from the counter read.
pub fn lineage_nodes_rollup(
    conn: &Connection,
    root_id: &str,
    ids: &BTreeSet<String>,
) -> anyhow::Result<CostRollup> {
    let mut rollup = CostRollup {
        scope_kind: SCOPE_LINEAGE.to_string(),
        scope_key: root_id.to_string(),
        tokens_written: 0,
        tokens_recalled: 0,
        write_events: 0,
        recall_events: 0,
        model: None,
        estimated_usd_micros: None,
    };
    if ids.is_empty() {
        return Ok(rollup);
    }

    // One `IN (?, ?, ...)` aggregate over the node set. `SUM` is NULL over
    // an empty match, so `COALESCE` to 0.
    let placeholders = std::iter::repeat_n("?", ids.len())
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT COALESCE(SUM(tokens_written), 0), COALESCE(SUM(tokens_recalled), 0), \
                COALESCE(SUM(write_events), 0), COALESCE(SUM(recall_events), 0) \
         FROM token_cost_counters \
         WHERE scope_kind = '{SCOPE_LINEAGE}' AND scope_key IN ({placeholders})"
    );
    let mut stmt = conn.prepare(&sql)?;
    let (w, r, we, re): (i64, i64, i64, i64) = stmt
        .query_row(params_from_iter(ids.iter()), |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;
    rollup.tokens_written = w;
    rollup.tokens_recalled = r;
    rollup.write_events = we;
    rollup.recall_events = re;
    // #1953 recall-purity — add the ledger-derived recall for the node set
    // (recall no longer writes the counter table).
    let (dr_tokens, dr_events) = derive_ids_recall(conn, ids);
    rollup.tokens_recalled = rollup.tokens_recalled.saturating_add(dr_tokens);
    rollup.recall_events = rollup.recall_events.saturating_add(dr_events);
    let (model, estimated_usd_micros) = derive_ids_attribution(conn, ids);
    rollup.model = model;
    rollup.estimated_usd_micros = estimated_usd_micros;
    Ok(rollup)
}

/// The per-lineage-ROOT rollup: the summed token/cost of `root_id` plus
/// every memory reachable from it through the `derives_from` provenance
/// DAG (up to `max_depth` hops). This is where a runaway cascade shows its
/// dollar figure — the root and all its spawned atoms/reflections summed
/// into one number.
///
/// The returned [`CostRollup`] always carries `scope_kind =`
/// [`SCOPE_LINEAGE`] and `scope_key = root_id`, even when no node under the
/// root has been metered (all-zero rollup).
///
/// # Errors
///
/// Propagates lineage-traversal errors from `storage::lineage_descendants`
/// and any `rusqlite` error from the counter read.
pub fn lineage_rollup(
    conn: &Connection,
    root_id: &str,
    max_depth: usize,
) -> anyhow::Result<CostRollup> {
    // Distinct node set: the root plus its provenance descendants. A DAG
    // can reach a node by multiple paths, so dedupe to never double-count.
    let mut ids: BTreeSet<String> = BTreeSet::new();
    ids.insert(root_id.to_string());
    for node in crate::storage::lineage_descendants(conn, root_id, max_depth)? {
        ids.insert(node.id);
    }
    lineage_nodes_rollup(conn, root_id, &ids)
}

/// Execute a validated [`CostQuery`] against SQLite and return the canonical
/// [`CostReport`].
///
/// # Errors
///
/// Propagates SQLite query or lineage-traversal errors.
pub fn execute_query_sqlite(conn: &Connection, query: &CostQuery) -> anyhow::Result<CostReport> {
    match query {
        CostQuery::Namespace { namespace } => {
            let rollup = namespace_rollup(conn, namespace)?;
            Ok(CostReport::from_namespace(namespace, rollup.as_ref()))
        }
        CostQuery::Lineage { root_id, max_depth } => {
            let rollup = lineage_rollup(conn, root_id, *max_depth)?;
            Ok(CostReport::from_lineage(root_id, *max_depth, &rollup))
        }
        CostQuery::AllNamespaces => {
            let rollups = all_namespace_rollups(conn)?;
            Ok(CostReport::from_all_namespaces(&rollups))
        }
    }
}

/// Compute scalar Prometheus cost gauge totals from SQLite.
///
/// # Errors
///
/// Propagates any `rusqlite` error (e.g. counter table absent).
pub fn summarize_sqlite(conn: &Connection) -> rusqlite::Result<CostMetricsSummary> {
    let rollups = all_namespace_rollups(conn)?;
    let rows_total: i64 =
        conn.query_row("SELECT COUNT(*) FROM token_cost_counters", [], |r| r.get(0))?;
    Ok(CostMetricsSummary::from_rollups(&rollups, rows_total))
}

/// Best-effort refresh of the scalar Prometheus cost gauges from SQLite onto
/// an explicit metrics registry handle. Retains prior values on error.
pub fn refresh_metrics_into(
    metrics: &crate::metrics::Metrics,
    conn: &Connection,
    now_unix: i64,
) -> Option<CostMetricsSummary> {
    match summarize_sqlite(conn) {
        Ok(summary) => {
            publish_metrics_into(metrics, &summary, now_unix);
            Some(summary)
        }
        Err(e) => {
            tracing::debug!(
                target: "cost",
                "cost metrics gauge refresh (sqlite) skipped (non-fatal): {e}"
            );
            None
        }
    }
}

/// Best-effort refresh of the scalar Prometheus cost gauges from SQLite onto
/// the process-global metrics registry.
pub fn refresh_metrics_sqlite(conn: &Connection, now_unix: i64) -> Option<CostMetricsSummary> {
    refresh_metrics_into(crate::metrics::registry(), conn, now_unix)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// Clamp a `usize` token count into the non-negative `i64` domain the
/// counter columns hold (saturating — a value past `i64::MAX` is
/// astronomically impossible for one memory, but never wrap).
fn clamp_tokens(tokens: usize) -> i64 {
    i64::try_from(tokens).unwrap_or(I64_CEILING)
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}

#[cfg(feature = "sal-postgres")]
pub mod postgres;

#[cfg(test)]
mod tests {
    use super::*;

    // Unit tests exercise the counter table + cost model in isolation
    // (only `token_cost_counters` created). The lineage-DAG rollup, which
    // walks `memory_links`, is covered end-to-end in
    // tests/cost_accounting_3323.rs against a fully bootstrapped database.
    fn open() -> Connection {
        let conn = Connection::open_in_memory().expect("open in-memory db");
        conn.execute_batch(MIGRATION_V93_SQLITE)
            .expect("create counter table");
        conn
    }

    fn mem(id: &str, ns: &str, content: &str) -> Memory {
        Memory {
            id: id.to_string(),
            namespace: ns.to_string(),
            content: content.to_string(),
            ..Memory::default()
        }
    }

    // Direct read of a single lineage-NODE counter row (no DAG walk), so
    // the unit tests can assert the node accrual without `memory_links`.
    fn node_written(conn: &Connection, id: &str) -> i64 {
        conn.query_row(
            "SELECT tokens_written FROM token_cost_counters \
             WHERE scope_kind = ?1 AND scope_key = ?2",
            params![SCOPE_LINEAGE, id],
            |r| r.get(0),
        )
        .unwrap_or(0)
    }

    #[test]
    fn cost_model_is_integer_exact() {
        // Default rate: $10 / 1M tokens => 1M tokens == $10.00.
        assert_eq!(micro_usd_for_tokens(1_000_000), 10_000_000);
        assert_eq!(format_usd(10_000_000), "$10.00");
        // The headline "$50k" figure round-trips.
        assert_eq!(format_usd(50_000_000_000), "$50000.00");
        // Negative clamps to zero, never panics or wraps.
        assert_eq!(micro_usd_for_tokens(-5), 0);
    }

    #[test]
    fn cost_model_saturates_never_wraps() {
        // A pathological token count must saturate, not wrap to a small
        // (wrong) number.
        assert_eq!(micro_usd_for_tokens(i64::MAX), u64::MAX / 1_000);
    }

    #[test]
    fn write_increments_namespace_and_lineage_node() {
        let conn = open();
        let m = mem("id-1", "team-a", "hello world this is content");
        let tokens = clamp_tokens(crate::storage::count_memory_tokens(&m));
        assert!(tokens > 0);
        record_write_sqlite(&conn, &m, "id-1");

        let ns = namespace_rollup(&conn, "team-a").unwrap().unwrap();
        assert_eq!(ns.tokens_written, tokens);
        assert_eq!(ns.write_events, 1);
        assert_eq!(ns.tokens_recalled, 0);

        // The lineage node accrues its own tokens (self-rooted at write).
        assert_eq!(node_written(&conn, "id-1"), tokens);
    }

    #[test]
    fn repeated_writes_accumulate_exactly() {
        let conn = open();
        let m = mem("id-1", "team-a", "content body here");
        let tokens = clamp_tokens(crate::storage::count_memory_tokens(&m));
        for _ in 0..100 {
            record_write_sqlite(&conn, &m, "id-1");
        }
        let ns = namespace_rollup(&conn, "team-a").unwrap().unwrap();
        assert_eq!(ns.write_events, 100);
        assert_eq!(ns.tokens_written, tokens.saturating_mul(100));
    }

    #[test]
    fn recall_aggregates_per_scope() {
        let conn = open();
        let a = mem("a", "team-a", "alpha content");
        let b = mem("b", "team-a", "bravo content longer text");
        let ta = clamp_tokens(crate::storage::count_memory_tokens(&a));
        let tb = clamp_tokens(crate::storage::count_memory_tokens(&b));
        record_recall_sqlite(&conn, &[(a, 0.9), (b, 0.8)]);

        let ns = namespace_rollup(&conn, "team-a").unwrap().unwrap();
        // Two results, one namespace: one aggregated row, two events.
        assert_eq!(ns.recall_events, 2);
        assert_eq!(ns.tokens_recalled, ta.saturating_add(tb));
        assert_eq!(ns.tokens_written, 0);
    }

    #[test]
    fn all_namespace_rollups_orders_by_spend() {
        let conn = open();
        record_write_sqlite(&conn, &mem("s", "small", "hi"), "s");
        for _ in 0..50 {
            record_write_sqlite(&conn, &mem("b", "big", "a much longer content body"), "b");
        }
        let rollups = all_namespace_rollups(&conn).unwrap();
        assert_eq!(rollups.len(), 2);
        // Most-expensive namespace first.
        assert_eq!(rollups[0].scope_key, "big");
        assert!(rollups[0].tokens_written > rollups[1].tokens_written);
    }

    #[test]
    fn negative_counter_is_rejected_by_check() {
        // The CHECK constraints keep an out-of-band writer from planting a
        // negative counter (advisory data-integrity floor).
        let conn = open();
        let bad = conn.execute(
            "INSERT INTO token_cost_counters \
             (scope_kind, scope_key, tokens_written, updated_at) VALUES (?1, ?2, -1, 'now')",
            params![SCOPE_NAMESPACE, "x"],
        );
        assert!(
            bad.is_err(),
            "negative tokens_written must violate the CHECK"
        );
        // And an unknown scope kind is rejected too.
        let bad_kind = conn.execute(
            "INSERT INTO token_cost_counters \
             (scope_kind, scope_key, updated_at) VALUES ('bogus', 'x', 'now')",
            [],
        );
        assert!(
            bad_kind.is_err(),
            "unknown scope_kind must violate the CHECK"
        );
    }

    #[test]
    fn best_effort_never_panics_without_table() {
        // A connection with NO counter table must silently no-op, never
        // panic — advisory metering can never break a write.
        let conn = Connection::open_in_memory().unwrap();
        let m = mem("id-1", "team-a", "content");
        record_write_sqlite(&conn, &m, "id-1");
        record_recall_sqlite(&conn, &[(m, 0.5)]);
    }

    #[test]
    fn isolated_metrics_refresh_publish_and_error_retention() {
        let m = crate::metrics::Metrics::try_new().expect("isolated metrics");
        let conn = crate::storage::open(std::path::Path::new(":memory:")).expect("open");
        let mut metadata = serde_json::json!({"agent_id": "ai:alice", "scope": "collective"});
        assert!(attach_llm_spend_attribution(
            &mut metadata,
            &LlmSpendAttribution {
                model: Some("claude-sonnet-4-6".to_string()),
                estimated_usd_micros: Some(42_000),
            }
        ));
        let mut row = mem("pm-1", "team/prom", "prometheus scalar gauge test body");
        row.metadata = metadata;
        row.created_at = "2026-02-01T00:00:00+00:00".to_string();
        row.updated_at = "2026-02-01T00:00:00+00:00".to_string();
        crate::storage::insert(&conn, &row).expect("insert");

        let summary = refresh_metrics_into(&m, &conn, 1_700_000_000).expect("refresh ok");
        assert!(summary.tokens_total > 0);
        assert!(summary.rows_total >= 2);
        assert_eq!(summary.namespaces_total, 1);
        assert_eq!(summary.estimated_usd_micros_total, 42_000);
        assert_eq!(m.cost_tokens_total.get(), summary.tokens_total);
        assert_eq!(m.cost_rows_total.get(), summary.rows_total);
        assert_eq!(m.cost_namespaces_total.get(), 1);
        assert_eq!(m.cost_estimated_usd_micros_total.get(), 42_000);
        assert_eq!(m.cost_gauge_refreshed_at.get(), 1_700_000_000);

        // Failed refresh against table-less connection retains prior values
        let empty_conn = crate::storage::open(std::path::Path::new(":memory:")).expect("empty");
        empty_conn
            .execute_batch("DROP TABLE token_cost_counters;")
            .expect("drop counter table");
        assert_eq!(refresh_metrics_into(&m, &empty_conn, 1_700_000_999), None);
        assert_eq!(m.cost_estimated_usd_micros_total.get(), 42_000);
        assert_eq!(m.cost_gauge_refreshed_at.get(), 1_700_000_000);

        // Explicit publish_metrics_into sets all 6 gauges in lockstep
        let synthetic = CostMetricsSummary {
            tokens_total: 1000,
            rows_total: 4,
            namespaces_total: 2,
            advisory_micro_usd_total: 10_000,
            estimated_usd_micros_total: 99_000,
        };
        publish_metrics_into(&m, &synthetic, 1_700_001_000);
        assert_eq!(m.cost_tokens_total.get(), 1000);
        assert_eq!(m.cost_advisory_micro_usd_total.get(), 10_000);
        assert_eq!(m.cost_gauge_refreshed_at.get(), 1_700_001_000);
    }
}
