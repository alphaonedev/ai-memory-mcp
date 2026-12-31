// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_recall` handler and namespace-chain helpers.

#[path = "recall_continuity.rs"]
mod recall_continuity;

use crate::embeddings::Embed;
use crate::hnsw::VectorSearchIndex;
use crate::models::{
    CandidateCounts, ConfidenceTier, Memory, MemoryKind, RecallMeta, RecallTelemetry,
    SemanticWithheld, field_names,
};
use crate::reranker::BatchedReranker;
use crate::tool_schema::McpTool;
use crate::{db, validate};
use serde_json::{Value, json};

// --- D1.3 (#984): per-tool McpTool impl for `memory_recall` ---

// #967 — `RecallRequest` and `KindsFilter` were promoted to canonical
// DTOs under `crate::models::recall_request`. They're re-exported here
// so the d1_3_984 parity test (which references the local `RecallRequest`
// symbol via `schemars::schema_for!`) keeps compiling unchanged, and so
// `RecallTool::input_schema()` continues to derive the schema from the
// same struct every surface marshals into. `KindsFilter` is part of the
// public re-export so legacy `mcp::tools::recall::KindsFilter` callers
// keep resolving even though only `RecallRequest` is touched in this
// module.
#[allow(unused_imports)]
pub use crate::models::recall_request::{KindsFilter, RecallRequest};

/// v0.7.0 #972 D1.3 (#984) — `McpTool` impl for `memory_recall`.
#[allow(dead_code)]
pub struct RecallTool;

impl McpTool for RecallTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_RECALL
    }
    fn description() -> &'static str {
        "Recall memories relevant to a context (ranked)."
    }
    fn docs() -> &'static str {
        "Fuzzy OR recall ranked by relevance + priority + access + tier. Optional: budget_tokens (cl100k cap), min_score (drop rows below finite >= 0.0 score floor, #10741), context_tokens (query-embed bias), session_id (+0.05 recency boost per #518), session_default (splice [agents.defaults.recall_scope]), include_archived, kinds filter. Default format toon_compact (~79% smaller). #3171: `limit` is CAPPED AT 50 by the recall engine — a larger value is silently clamped, so reaching past 50 needs a narrower query, not a bigger limit. as_agent is a scope position that only narrows; it never selects ownership, governance, or ledger identity. With as_agent and no enforced caller, private/inbox rows are withheld."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<RecallRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Core.name()
    }
}

#[cfg(test)]
mod d1_3_984_tests {
    //! D1.3 (#984) — schema parity for the `memory_recall` tool.
    //! Reuses the allowed-diffs catalog documented in d1_2_983_tests.
    use super::*;

    fn legacy_props(tool_name: &str) -> serde_json::Map<String, Value> {
        let defs = crate::registry_wire::tool_definitions();
        let tools = defs
            .get("tools")
            .and_then(Value::as_array)
            .expect("tool_definitions emits `tools` array");
        let entry = tools
            .iter()
            .find(|t| t.get("name").and_then(Value::as_str) == Some(tool_name))
            .unwrap_or_else(|| panic!("{tool_name} must be in legacy catalog"));
        entry
            .pointer("/inputSchema/properties")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("{tool_name}.inputSchema.properties must be object"))
            .clone()
    }

    fn derived_props_for<T: schemars::JsonSchema>() -> serde_json::Map<String, Value> {
        let schema = schemars::schema_for!(T);
        let v = serde_json::to_value(schema).expect("schema → value");
        v.get("properties")
            .and_then(Value::as_object)
            .or_else(|| {
                v.pointer(&format!(
                    "/definitions/{}/properties",
                    std::any::type_name::<T>().rsplit("::").next().unwrap_or("")
                ))
                .and_then(Value::as_object)
            })
            .cloned()
            .expect("schemars schema must have properties at a known path")
    }

    fn assert_property_set_parity(tool_name: &str, derived: &serde_json::Map<String, Value>) {
        let legacy = legacy_props(tool_name);
        let legacy_keys: std::collections::BTreeSet<&str> =
            legacy.keys().map(String::as_str).collect();
        let derived_keys: std::collections::BTreeSet<&str> =
            derived.keys().map(String::as_str).collect();
        assert_eq!(
            legacy_keys,
            derived_keys,
            "{tool_name}: property set drift; diff = {:?}",
            legacy_keys
                .symmetric_difference(&derived_keys)
                .collect::<Vec<_>>()
        );
    }

    fn assert_descriptions_match(tool_name: &str, derived: &serde_json::Map<String, Value>) {
        let legacy = legacy_props(tool_name);
        for (name, legacy_prop) in &legacy {
            if let Some(want) = legacy_prop.get("description").and_then(Value::as_str) {
                let got = derived
                    .get(name)
                    .and_then(|p| p.get("description"))
                    .and_then(Value::as_str);
                assert_eq!(
                    got,
                    Some(want),
                    "{tool_name}.{name}: description must match legacy byte-for-byte"
                );
            }
        }
    }

    #[test]
    fn recall_parity_984() {
        let derived = derived_props_for::<RecallRequest>();
        assert_property_set_parity("memory_recall", &derived);
        assert_descriptions_match("memory_recall", &derived);
    }

    #[test]
    fn recall_tool_metadata_984() {
        assert_eq!(RecallTool::name(), "memory_recall");
        assert_eq!(RecallTool::family(), "core");
    }
}

// #967 — `parse_kinds_filter(params: &Value)` is removed. The DTO's
// `kinds: Option<KindsFilter>` field carries the typed wire shape, and
// `KindsFilter::parse()` does the OR-of-kinds + COR-4 (#767) honoured
// resolution. See `src/models/recall_request.rs` for the canonical
// implementation + tests (`kinds_filter_typo_array_returns_empty_some_cor4`).

/// v0.7.x Form 6 — apply the parsed kinds filter to a recall result
/// set in-place. No-op when `kinds == None`. OR-of-kinds semantics:
/// a memory passes when `kinds.contains(&memory.memory_kind)`.
///
/// Cluster E audit COR-4 (issue #767): `Some(vec![])` (empty allow-
/// list, intentionally declared filter that matched zero known kinds)
/// returns zero rows rather than collapsing into "no filter".
fn apply_kinds_filter(
    results: Vec<(Memory, f64)>,
    kinds: Option<&[MemoryKind]>,
) -> Vec<(Memory, f64)> {
    match kinds {
        None => results,
        Some(allowed) => results
            .into_iter()
            .filter(|(m, _)| allowed.contains(&m.memory_kind))
            .collect(),
    }
}

/// Build the standards-inheritance chain for a namespace, most-general
/// first. Task 1.6 extends this from the historical 3-level scheme
/// (global → parent → namespace) to N levels by walking the `/`-derived
/// ancestors from [`crate::models::namespace_ancestors`] plus any
/// `namespace_meta` explicit-parent chain rooted at the top of the
/// hierarchical path (which keeps legacy flat-namespace setups working).
///
/// Returned vector is top-down: `[*, org, unit, team, agent]` for a
/// 4-level hierarchical namespace. Cycle-safe and bounded.
/// Display-side wrapper around [`db::build_namespace_chain`].
///
/// v0.6.3.1 (P4, audit G1): the chain walker moved into `db.rs` so the
/// governance enforcement gate could share a single canonical
/// implementation with the recall/standard injection paths. This thin
/// shim keeps existing call sites compiling without re-routing every
/// invocation through `db::`.
#[allow(clippy::too_many_arguments)]
pub async fn handle_recall_with_pre_recall_hook(
    conn: &rusqlite::Connection,
    params: &Value,
    embedder: Option<&dyn Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
    reranker: Option<&BatchedReranker>,
    archive_on_gc: bool,
    resolved_ttl: &crate::config::ResolvedTtl,
    resolved_scoring: &crate::config::ResolvedScoring,
    chain: &crate::hooks::HookChain,
    registry: &mut crate::hooks::ExecutorRegistry,
    // v0.7.0 (issue #518) — recall scope defaults; forwarded
    // unchanged to `handle_recall_caller`.
    recall_scope: Option<&crate::config::RecallScope>,
    // v0.7.0 #1468 — caller-scoped `scope=private` post-filter caller.
    // Threaded through to `handle_recall_caller` so the pre-recall-hook
    // entry point applies the SAME ownership gate as the plain dispatch
    // path. `None` keeps the single-tenant trust-all read posture. This
    // is wired now (rather than left as `None`) so wiring this surface
    // into MCP dispatch later cannot silently bypass #1468.
    caller: Option<&str>,
) -> Result<Value, String> {
    // Resolve the (query, namespace, k) triple once so the hook
    // sees exactly what the recall would see.
    let context = params["context"]
        .as_str()
        .ok_or(crate::errors::msg::CONTEXT_REQUIRED)?;
    let namespace = params["namespace"].as_str().unwrap_or("");
    let k = u32::try_from(params["limit"].as_u64().unwrap_or(10)).unwrap_or(u32::MAX);

    // Fire the hot-path chain. The chain runner enforces the 50ms
    // class deadline (G6); a hook that exceeds it converts to
    // fail-open Allow per the configured `FailMode`.
    let outcome =
        crate::hooks::apply_pre_recall_expand(context, namespace, k, chain, registry).await;

    if let crate::hooks::PreRecallOutcome::Denied { reason, code } = &outcome {
        // The recall is suppressed. Return the same envelope shape
        // a normal empty recall would produce, decorated with a
        // `meta.diagnostic.pre_recall_denied` block so the caller
        // can distinguish "no matches" from "blocked by hook".
        let mut resp = json!({
            "memories": [],
            "count": 0,
            "mode": "denied_by_hook",
        });
        let meta = resp
            .as_object_mut()
            .expect("recall response is always a JSON object")
            .entry("meta".to_string())
            .or_insert_with(|| json!({}));
        meta["diagnostic"] = json!({
            "pre_recall_denied": {
                "reason": reason,
                "code": code,
            }
        });
        return Ok(resp);
    }

    // Apply any Modify-side rewrites onto the params bag before
    // calling the sync recall path. We clone the input so the
    // caller's Value is left untouched.
    let mut effective = params.clone();
    if let crate::hooks::PreRecallOutcome::Modified {
        query: q,
        namespace: ns,
        k: nk,
    } = outcome
        && let Some(obj) = effective.as_object_mut()
    {
        obj.insert("context".to_string(), json!(q));
        // Only inject `namespace` if the hook actually rewrote
        // it (vs leaving the original empty-string default).
        if !ns.is_empty() {
            obj.insert("namespace".to_string(), json!(ns));
        }
        obj.insert("limit".to_string(), json!(u64::from(nk)));
    }

    handle_recall_caller(
        conn,
        &effective,
        embedder,
        vector_index,
        reranker,
        archive_on_gc,
        resolved_ttl,
        resolved_scoring,
        recall_scope,
        caller,
    )
}

pub use super::recall_decorate::decorate_memory_many;
// Kept for rustdoc intra-doc links in `store/traits.rs` and `store/postgres/links_ops.rs` until 3A-1a / 3A-4b rewire them.
#[cfg(feature = "sal")]
#[allow(unused_imports)]
pub use super::recall_decorate::latest_link_attest_level_many;
#[cfg(test)]
use super::recall_decorate::{VALIDITY_AS_OF_BUCKET_SECS, provenance_tier, scheduled_validity};
#[cfg(test)]
use crate::models::AttestLevel;

use recall_continuity::{
    insert_confidence_filter_meta, maybe_fold_recall_accesses_opportunistic,
    record_recall_observations,
};

/// #967 — JSON-bag entry kept as a thin wrapper around
/// [`handle_recall_dto`]. The pre-#967 surface continues to accept the
/// `&Value` params bag so existing call sites (tests + the MCP
/// dispatcher) compile unchanged; field extraction is delegated to
/// [`RecallRequest::from_mcp_params`].
#[allow(clippy::too_many_arguments)]
pub fn handle_recall(
    conn: &rusqlite::Connection,
    params: &Value,
    embedder: Option<&dyn Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
    reranker: Option<&BatchedReranker>,
    archive_on_gc: bool,
    resolved_ttl: &crate::config::ResolvedTtl,
    resolved_scoring: &crate::config::ResolvedScoring,
    recall_scope: Option<&crate::config::RecallScope>,
) -> Result<Value, String> {
    handle_recall_caller(
        conn,
        params,
        embedder,
        vector_index,
        reranker,
        archive_on_gc,
        resolved_ttl,
        resolved_scoring,
        recall_scope,
        None,
    )
}

/// v0.7.0 #1468 — caller-scoped MCP recall entry. Identical to
/// [`handle_recall`] but threads a visibility `caller` (resolved by the
/// dispatch layer via
/// [`crate::identity::resolve_read_visibility_caller`]) into
/// [`handle_recall_dto`], which post-filters every retrieval branch by
/// the canonical `crate::visibility::is_visible_to_caller` predicate.
/// `None` preserves the single-tenant trust-all read posture.
#[allow(clippy::too_many_arguments)]
pub fn handle_recall_caller(
    conn: &rusqlite::Connection,
    params: &Value,
    embedder: Option<&dyn Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
    reranker: Option<&BatchedReranker>,
    archive_on_gc: bool,
    resolved_ttl: &crate::config::ResolvedTtl,
    resolved_scoring: &crate::config::ResolvedScoring,
    recall_scope: Option<&crate::config::RecallScope>,
    caller: Option<&str>,
) -> Result<Value, String> {
    // v0.8.0 PE-2 (#1730) — read-action governance gate. The zero-config
    // fast-path inside gate_read keeps the recall hot path free when no
    // read_action rules are configured; a matched refuse/escalate rule
    // denies the recall with the standard governance-refusal wire shape.
    let actor = caller
        .or_else(|| params[crate::param_names::AGENT_ID].as_str())
        .unwrap_or_default();
    // #3171 — the `.or_else(params["query"])` fallback was DEAD: `query` is
    // not a declared `memory_recall` input and `RecallRequest::from_mcp_params`
    // (below) refuses the call outright when `context` is absent, so the
    // fallback could only ever colour the gate for a request that then failed.
    // Dropped rather than declared — advertising `query` would promise an
    // alias the recall path does not actually accept.
    crate::governance::agent_action::gate_read_surface(
        conn,
        actor,
        "recall",
        params[crate::param_names::NAMESPACE].as_str(),
        params[crate::param_names::CONTEXT].as_str(),
    )
    .map_err(|r| {
        crate::governance::deny_message(
            "recall",
            crate::governance::DenyGate::Governance,
            &r.reason,
        )
    })?;
    let req = RecallRequest::from_mcp_params(params)?;
    handle_recall_dto(
        conn,
        &req,
        embedder,
        vector_index,
        reranker,
        archive_on_gc,
        resolved_ttl,
        resolved_scoring,
        recall_scope,
        caller,
    )
}

/// #967 canonical-DTO entry. The `&RecallRequest` carries every
/// caller-supplied scalar (18 fields pre-#967 extracted one-by-one
/// from the `params: &Value` bag). The remaining args are the
/// substrate-side context that doesn't belong on the wire DTO:
/// connection handle, embedder, vector index, reranker, gc-archive
/// flag, resolved TTL / scoring configs, and the operator's
/// `[agents.defaults.recall_scope]` defaults.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
pub fn handle_recall_dto(
    conn: &rusqlite::Connection,
    req: &RecallRequest,
    embedder: Option<&dyn Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
    reranker: Option<&BatchedReranker>,
    archive_on_gc: bool,
    resolved_ttl: &crate::config::ResolvedTtl,
    resolved_scoring: &crate::config::ResolvedScoring,
    // v0.7.0 (issue #518) — operator-configured recall defaults.
    // When `session_default=true` is set on the request AND a given
    // filter axis is absent, the corresponding `recall_scope` field
    // is spliced into the request before the storage call. `None`
    // keeps v0.6.x recall semantics exactly.
    recall_scope: Option<&crate::config::RecallScope>,
    // v0.7.0 #1468 — read-path visibility caller. The `db::recall*`
    // family applies the #151 namespace-scope (`as_agent`) gate but NOT
    // the per-row `scope=private` ownership predicate, so a cross-agent
    // private row could otherwise reach the MCP wire. When `Some`, every
    // retrieval branch drops rows the caller does not own via
    // `crate::visibility::is_visible_to_caller`. `None` (single-tenant /
    // no stable env identity) keeps the trust-all read posture.
    caller: Option<&str>,
) -> Result<Value, String> {
    // v0.7.0 Gap 7 (#890) — `verbose_provenance` defaults to true.
    // Pre-Gap-7 recall responses dropped per-row provenance scaffolding
    // (confidence_tier / source_uri / freshness_state / access_count /
    // latest_link_attest_level) to keep the wire small; v0.7.0
    // reverses the default so MCP callers see the full audit trail
    // by default. Clients that want the trimmed shape can pass
    // `verbose_provenance=false`.
    let verbose_provenance = req.verbose_provenance.unwrap_or(true);

    // v0.7.0 Gap 3 (#886) — fresh per-call recall_id stamped into
    // every observation row (and echoed back in the response so the
    // caller can cite it on a later memory_store / memory_link).
    let recall_id = uuid::Uuid::new_v4().to_string();

    // v0.7.0 Gap 4 (#887) — derived-tier filter (`"confirmed"` /
    // `"likely"` / `"ambiguous"`). When set, keeps only the matching
    // tier. Unknown / empty values fall through to "no filter" so a
    // typo on the client side doesn't silently inverter the filter.
    let confidence_tier_filter: Option<ConfidenceTier> = req
        .confidence_tier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(ConfidenceTier::parse);

    // Helper: serialize scored memories with score field (#95) and,
    // when `verbose_provenance` is set, the Gap 7 (#890) decoration
    // block (`confidence_tier`, `freshness_state`, `latest_link_attest_level`).
    // Plain serde already emits `confidence`, `source`, `source_uri`,
    // `access_count`, `last_accessed_at`; the Gap 7 contract just adds
    // the derived fields the substrate computes here.
    let scored_memories =
        |results: Vec<(Memory, f64)>, conn: &rusqlite::Connection| -> Vec<Value> {
            // v0.8.0 #1709 §2.5 T0 — route the MCP recall path through the
            // batched decorator. The pre-T0 per-row `decorate_memory` loop
            // issued one `latest_link_attest_level` (→ `get_links`) query
            // PER row under verbose provenance — O(K) DB round-trips over
            // the top-K. `decorate_memory_many` does a single
            // `latest_link_attest_level_many` IN(...) prefetch over the
            // whole batch and decorates each row identically (same per-row
            // JSON: score + confidence_tier + freshness_state +
            // latest_link_attest_level under verbose; bare score otherwise),
            // so the output Vec stays byte-identical while collapsing K
            // attestation queries into one. The top-K is already a
            // materialised `Vec<(Memory, f64)>` (bounded to the limit), so
            // we pass it by reference with no extra allocation.
            decorate_memory_many(&results, verbose_provenance, conn)
        };

    // v0.7.0 Gap 4 (#887) — filter `(Memory, f64)` candidates by the
    // derived confidence tier. No-op when `confidence_tier_filter` is
    // None.
    let apply_confidence_tier_filter = |results: Vec<(Memory, f64)>| -> Vec<(Memory, f64)> {
        match confidence_tier_filter {
            None => results,
            Some(target) => results
                .into_iter()
                .filter(|(m, _)| m.confidence_tier() == target)
                .collect(),
        }
    };

    // v0.7.0 #1468 — per-row ownership visibility filter. Applied at every
    // retrieval branch immediately before serialization so a cross-agent
    // `scope=private` row never reaches the wire.
    //
    // v1.0.0 #3348 — routed through the visibility SSOT
    // (`crate::visibility::is_readable_on_query`) instead of the old
    // `match caller { None => results, .. }` shape. `None` used to mean "trust
    // every row", so an UNSCOPED recall on a shared store returned every other
    // agent's `_messages/<them>` inbox mail and the `_agents` registry, ranked
    // ABOVE the operator's own memories. Substrate namespaces now require the
    // request to name them; ordinary namespaces keep the historical contract
    // byte-for-byte.
    let requested_namespace = req.namespace.as_deref();
    let apply_visibility_filter = |results: Vec<(Memory, f64)>| -> Vec<(Memory, f64)> {
        results
            .into_iter()
            .filter(|(m, _)| {
                crate::visibility::is_readable_on_query_with_scope(
                    m,
                    caller,
                    requested_namespace,
                    req.as_agent.as_deref(),
                )
            })
            .collect()
    };

    // Intentional discard (rust-1.98 ERRORS-19: "Never silently drop a
    // `Result`; handle it, propagate with `?`, or discard with an explicit
    // `let _ =` only when intentional"). The recall response is already
    // assembled, so a failed opportunistic sweep must not fail the read.
    // `gc_if_needed` already swallows its own expiry-probe error
    // (`unwrap_or(false)`); the only errors left are the record-stop gate and
    // the `gc` sweep itself, and a missed sweep degrades to "expired rows
    // linger until the next gc tick", never corrupts. This is the
    // `gc_if_needed` member of the declared read-path side-effect set
    // (design: the `gc_if_needed` doc in `src/storage/mod.rs`, #2308;
    // `docs/USER_GUIDE.md` section "Read-path side effects").
    let _ = db::gc_if_needed(conn, archive_on_gc);
    let context = req.context.as_str();
    if context.is_empty() {
        return Err(crate::errors::msg::CONTEXT_REQUIRED.to_string());
    }
    // v0.7.0 (issue #518) — when the caller passed
    // `session_default=true` AND a given filter axis is absent,
    // splice in the corresponding `[agents.defaults.recall_scope]`
    // value. Explicit args always win. Sqlite recall does not
    // expose a `tier` filter on the legacy `db::recall` /
    // `db::recall_hybrid` paths, so the `tier` axis is plumbed but
    // not consumed on this branch (the postgres SAL handler in
    // `handlers/recall.rs::recall_response` applies it via
    // `Filter.tier`).
    let session_default = req.session_default.unwrap_or(false);
    let scope = if session_default { recall_scope } else { None };
    // Compute owned defaults so they outlive the parse step.
    let scope_namespace: Option<String> = scope
        .and_then(|s| s.namespaces.as_ref())
        .and_then(|v| v.first())
        .cloned();
    let scope_since: Option<String> = scope.and_then(|s| {
        s.since.as_deref().and_then(|d| {
            crate::config::parse_duration_string(d).map(|dur| {
                let cutoff = chrono::Utc::now() - dur;
                cutoff.to_rfc3339()
            })
        })
    });
    let explicit_namespace = req.namespace.as_deref();
    let explicit_since = req.since.as_deref();
    let namespace: Option<&str> = explicit_namespace.or(scope_namespace.as_deref());
    let limit = if let Some(v) = req.limit
        && v > 0
    {
        usize::try_from(v).unwrap_or(usize::MAX)
    } else if let Some(v) = scope.and_then(|s| s.limit) {
        usize::try_from(v).unwrap_or(usize::MAX)
    } else {
        10
    };
    let tags = req.tags.as_deref();
    let since: Option<&str> = explicit_since.or(scope_since.as_deref());
    let until = req.until.as_deref();
    let valid_at = req.valid_at.as_deref();
    // v1.0.0 #1834 — RFC3339-validate the claim-bitemporal AS-OF at this entry
    // surface so a malformed value errors instead of mis-filtering.
    if let Some(v) = valid_at {
        validate::validate_valid_at(v).map_err(|e| e.to_string())?;
    }
    // v1.0.0 #3366 — since/until are bound as TEXT against created_at; a
    // non-RFC3339 string silently mis-filters. Refuse, matching valid_at,
    // then canonicalize to micros+`Z` so an offset (`+05:00`) compares
    // as the same instant as `+00:00` / `Z`.
    if let Some(v) = since {
        validate::validate_rfc3339_timestamp("since", v).map_err(|e| e.to_string())?;
    }
    if let Some(v) = until {
        validate::validate_rfc3339_timestamp("until", v).map_err(|e| e.to_string())?;
    }
    // v1.0.1 #10741 — reject non-finite or negative `min_score` up front.
    if let Some(v) = req.min_score {
        validate::validate_min_score(v).map_err(|e| e.to_string())?;
    }
    let since_canon = since.map(validate::canonical_rfc3339);
    let until_canon = until.map(validate::canonical_rfc3339);
    let since = since_canon.as_deref();
    let until = until_canon.as_deref();
    // #151 visibility
    let as_agent = req.as_agent.as_deref();
    if let Some(a) = as_agent {
        validate::validate_namespace(a).map_err(|e| e.to_string())?;
    }
    // Task 1.11 / Phase P6 (R1): optional token budget. R1 semantics
    // permit `0` ("give me nothing") and return an empty result with
    // `meta.budget_overflow = false` — see the comment on
    // `db::apply_token_budget`. This supersedes the v0.6.3 Ultrareview
    // #348 hard-reject of 0; the meta block now disambiguates "user
    // asked for zero" from "buggy uninitialized counter" by always
    // round-tripping the requested budget.
    let budget_tokens = req.resolved_budget_tokens();

    // v0.7.x Form 6 — Batman-taxonomy `kinds` filter. Parsed once
    // and applied to every result vector below (keyword, hybrid,
    // hybrid+rerank). OR-of-kinds within the param, AND with the
    // other filters (namespace, tags, time window, visibility).
    let kinds_filter = req.kinds.as_ref().and_then(KindsFilter::parse);

    // v0.7.0 WT-1-E — atom-preference recall semantics.
    //
    // By default recall surfaces atoms in place of archived sources
    // (the WT-1-B atomiser sets `atomised_into > 0` AND
    // `metadata.atomisation_archived_at` on the parent row when atoms
    // exist). Auditors and the forensic-export path opt in via
    // `include_archived=true` to see both atoms AND the archived
    // source for the same query — the substrate read is the same;
    // only the WHERE clause changes.
    //
    // Composes with namespace, memory_kind (via storage filter),
    // time-window, tier, and the existing visibility predicate.
    let include_archived = req.include_archived.unwrap_or(false);

    // v0.7.0 Form 4 (issue #757) — fact-provenance post-filters.
    // `has_citations` keeps only memories with a non-empty citations
    // array; `source_uri_prefix` keeps only memories whose
    // `source_uri` column begins with the supplied string. Both
    // compose with the existing SQL-side filters; we run them in
    // Rust after the recall returns so the substrate signature
    // doesn't grow another two positional args. Tool-count baseline
    // preserved (no new MCP tool).
    let has_citations_filter = req.has_citations.unwrap_or(false);
    let source_uri_prefix: Option<String> = req.source_uri_prefix.clone();

    // v0.7.0 (issue #518) — per-session "recently accessed" boost.
    // When the caller passes a non-empty `session_id`, the rerank
    // post-step adds `SESSION_RECENCY_BOOST` to every candidate
    // already in the session's ring buffer and records the post-
    // boost hit set back into the buffer so the next recall in the
    // same session reuses the new context. `None` / empty preserves
    // pre-#518 recall semantics exactly.
    let session_id: Option<String> = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(std::string::ToString::to_string);
    let session_tracker = crate::reranker::global_session_recall_tracker();

    // v0.6.0.0 contextual recall — caller-supplied recent conversation tokens.
    let context_tokens: Vec<String> = req
        .context_tokens
        .as_ref()
        .map(|arr| arr.iter().filter(|s| !s.is_empty()).cloned().collect())
        .unwrap_or_default();

    // Helper: tack tokens_used / budget_tokens onto the response, plus
    // — when a budget was supplied — the Phase P6 RecallMeta-style
    // sub-block (`meta.budget_tokens_used`, `budget_tokens_remaining`,
    // `memories_dropped`, `budget_overflow`). The legacy top-level
    // `tokens_used` / `budget_tokens` fields are preserved verbatim so
    // pre-P6 callers continue to work byte-for-byte.
    //
    // NOTE on RecallMeta: Phase P3 introduces a top-level `meta` block
    // (recall_mode, reranker_used, candidate_counts, blend_weight). This
    // P6 worktree pre-dates the P3 merge, so we define the budget-mode
    // sub-block directly under `meta.budget` and let P3's rebase fold
    // its fields in alongside ours. See REMEDIATIONv0631.md L488-489.
    let decorate_budget = |resp: &mut Value, outcome: &db::BudgetOutcome| {
        resp["tokens_used"] = json!(outcome.tokens_used);
        if let Some(b) = budget_tokens {
            resp["budget_tokens"] = json!(b);
            // Phase P6 R1 meta block. Always emitted when a budget is
            // supplied so callers can rely on the field set. Kept under
            // a dedicated `meta` key so the top-level shape stays
            // backward-compatible — pre-P6 callers ignore unknown keys.
            let meta = resp
                .as_object_mut()
                .expect("recall response is always a JSON object")
                .entry("meta".to_string())
                .or_insert_with(|| json!({}));
            meta[field_names::BUDGET_TOKENS_USED] = json!(outcome.tokens_used);
            meta[field_names::BUDGET_TOKENS_REMAINING] =
                json!(outcome.tokens_remaining.unwrap_or(0));
            meta[field_names::MEMORIES_DROPPED] = json!(outcome.memories_dropped);
            meta[field_names::BUDGET_OVERFLOW] = json!(outcome.budget_overflow);
        }
    };

    // v0.6.3.1 (P3): build the per-request meta block from retrieval-stage
    // telemetry + the runtime reranker variant. The block is always
    // present in the response — clients that don't read it ignore unknown
    // fields per JSON-RPC convention. Closes audit gaps G2/G8/G11 by
    // making silent-degrade paths visible at request time.
    // v0.7.0 R3-S2 — distinguish *originally lexical* from
    // *degraded lexical* so the recall response surfaces an in-band
    // signal when the operator's configured neural cross-encoder
    // failed to load and fell back. Pre-R3 this was a tracing-event-
    // only signal; the G8 closure claim required a per-call field
    // and now has one. Wire shape:
    //   - "neural"          — configured + loaded
    //   - "lexical"         — operator chose lexical or never asked
    //                         for a neural cross-encoder
    //   - "degraded_lexical"— configured neural, runtime fell back
    //   - "none"            — no reranker plumbed at all
    let reranker_used = match reranker {
        Some(ce) if ce.is_neural() => "neural",
        Some(ce) if ce.is_degraded_lexical() => "degraded_lexical",
        Some(_) => "lexical",
        None => "none",
    };
    let attach_meta = |resp: &mut Value, recall_mode: &str, telemetry: &RecallTelemetry| {
        // Round blend_weight to 3 decimals — matches the score field
        // precision and keeps the wire shape stable regardless of f64
        // representation jitter.
        let blend_weight = (telemetry.blend_weight_avg * crate::SCORE_DISPLAY_ROUND_FACTOR).round()
            / crate::SCORE_DISPLAY_ROUND_FACTOR;
        let meta = RecallMeta {
            recall_mode: recall_mode.to_string(),
            reranker_used: reranker_used.to_string(),
            candidate_counts: CandidateCounts {
                fts: telemetry.fts_candidates,
                hnsw: telemetry.hnsw_candidates,
            },
            blend_weight,
            // F-L8a — MCP recall is a MEASURED sqlite funnel: surface the
            // already-computed space/unverified/dim exclusion counts so a
            // JSON-only stdio NHI sees in-band that `mode:"hybrid"` scored
            // fewer rows semantically than the corpus holds.
            semantic_withheld: SemanticWithheld::measured(telemetry),
        };
        // Merge into existing meta object rather than replacing — P6's
        // decorate_budget may have already populated budget_* keys here.
        if let Ok(Value::Object(p3_fields)) = serde_json::to_value(&meta) {
            let meta_obj = resp
                .as_object_mut()
                .expect("recall response is always a JSON object")
                .entry("meta".to_string())
                .or_insert_with(|| json!({}));
            if let Some(existing) = meta_obj.as_object_mut() {
                for (k, v) in p3_fields {
                    existing.insert(k, v);
                }
            }
        }
    };

    // #10839 — single-query batched correction/contradiction attachment +
    // strictly additive `recall_coverage` blind-spot envelope.
    let effective_limit = limit.min(50);
    let finalize_corrections_and_coverage =
        |memories: &mut [Value],
         total_candidates: usize,
         fetched_pre_filter: usize,
         budget_dropped: usize,
         post_filter_dropped: usize| {
            recall_continuity::finalize_corrections_and_coverage(
                conn,
                memories,
                caller,
                requested_namespace,
                as_agent,
                effective_limit,
                budget_tokens,
                total_candidates,
                fetched_pre_filter,
                budget_dropped,
                post_filter_dropped,
            )
        };

    // #10839 — opt-in query over retracted/superseded claims for a topic/namespace.
    if req.retracted_only.unwrap_or(false) {
        let ret = recall_continuity::run_retracted_only_recall(
            conn,
            context,
            namespace,
            requested_namespace,
            effective_limit,
            tags,
            since,
            until,
            as_agent,
            caller,
            has_citations_filter,
            source_uri_prefix.as_deref(),
            kinds_filter.as_deref(),
            confidence_tier_filter,
            session_id.as_deref(),
            session_tracker,
            req.min_score,
            verbose_provenance,
            budget_tokens,
        )?;
        let mut resp = json!({
            "recall_id": recall_id,
            "memories": ret.memories,
            "count": ret.memories.len(),
            "mode": crate::models::RECALL_MODE_RETRACTED_ONLY,
            (field_names::RECALL_COVERAGE): ret.coverage,
        });
        attach_meta(
            &mut resp,
            crate::models::RECALL_MODE_RETRACTED_ONLY,
            &RecallTelemetry::default(),
        );
        if confidence_tier_filter.is_some() {
            insert_confidence_filter_meta(&mut resp, ret.confidence_filtered_out);
        }
        super::namespace_standard::inject_namespace_standard(conn, namespace, caller, &mut resp);
        return Ok(resp);
    }

    // Use hybrid recall if embedder is available
    if let Some(emb) = embedder {
        // v1.0.0 #2577 — bounded funnel (cache -> wall-clock budget ->
        // degrade-to-keyword). This matters most HERE: the MCP stdio loop
        // is single-threaded by JSON-RPC protocol design (#965 audit), so
        // an unbounded embed stall blocks EVERY subsequent tool call on
        // this server, not just this recall.
        match crate::embeddings::recall_query_embedding_shared(emb, context) {
            Some(primary_emb) => {
                // v0.6.0.0: fuse primary query with context-token embedding
                // at 70/30 when caller supplied conversation tokens.
                let query_emb: std::borrow::Cow<'_, [f32]> = if context_tokens.is_empty() {
                    std::borrow::Cow::Borrowed(primary_emb.as_ref())
                } else {
                    let joined = context_tokens.join(" ");
                    match crate::embeddings::recall_query_embedding_shared(emb, &joined) {
                        Some(ctx_emb) => {
                            std::borrow::Cow::Owned(crate::embeddings::Embedder::fuse(
                                &primary_emb,
                                &ctx_emb,
                                crate::RECALL_PRIMARY_CTX_BLEND,
                            ))
                        }
                        // The funnel already WARNed + counted; the primary
                        // embedding alone is a complete, correct query
                        // vector, so this stays a hybrid recall.
                        None => std::borrow::Cow::Borrowed(primary_emb.as_ref()),
                    }
                };
                // v1.0.0 #2167 §3 — the active embedder fingerprint gates
                // every stored vector so recall never scores a foreign or
                // unverified embedding space.
                let mcp_active_space = emb.space_fingerprint();
                let (results, outcome, telemetry) = db::recall_hybrid_with_telemetry(
                    conn,
                    context,
                    &query_emb,
                    namespace,
                    effective_limit,
                    tags,
                    since,
                    until,
                    vector_index,
                    resolved_ttl.short_extend_secs,
                    resolved_ttl.mid_extend_secs,
                    as_agent,
                    budget_tokens,
                    resolved_scoring,
                    include_archived,
                    // v0.7.0 Cluster-A PERF-3 — push source-URI prefix
                    // into SQL WHERE so the partial
                    // `idx_memories_source_uri` index covers the lookup.
                    // The post-filter call below is a no-op when the
                    // SQL push-down already constrained the set; we
                    // keep it for the `has_citations` axis only.
                    source_uri_prefix.as_deref(),
                    // v0.8.0 #1720 A3 — owner-keyed visibility caller.
                    caller,
                    // v1.0.0 #2167 §3 — active embedder fingerprint gate.
                    Some(mcp_active_space.as_str()),
                    // v1.0.0 #1834 — claim-bitemporal AS-OF instant.
                    valid_at,
                )
                .map_err(|e| {
                    crate::error_text::mcp_foreign_err(recall_continuity::HANDLE_RECALL_DTO_SITE, e)
                })?;
                // Apply visibility BEFORE counting coverage candidates so
                // cross-tenant invisible rows never leak via `omitted`.
                let results = apply_visibility_filter(results);
                let fetched_visible = results.len();
                let budget_dropped = outcome.memories_dropped;
                let total_candidates = fetched_visible.saturating_add(budget_dropped);
                let results = crate::models::recall_filters::apply_form4_recall_filters(
                    results,
                    has_citations_filter,
                    source_uri_prefix.as_deref(),
                );

                // Apply cross-encoder reranking if available
                if let Some(ce) = reranker {
                    let ce_reranked = ce.rerank(context, results);
                    let ce_reranked = apply_kinds_filter(ce_reranked, kinds_filter.as_deref());
                    // v0.8.0 #1709 §2.5 T3 (A2) — capture before/after the
                    // tier filter so the response can report how many
                    // candidates were dropped for being below the bar.
                    let ce_before = ce_reranked.len();
                    let ce_reranked = apply_confidence_tier_filter(ce_reranked);
                    let confidence_filtered_out = ce_before - ce_reranked.len();
                    // v0.7.0 (#518) + v1.0.1 (#10741) — boost, apply min_score,
                    // then record only surviving rows into the session ring.
                    let ce_reranked = crate::reranker::apply_session_recency_boost_with_min_score(
                        ce_reranked,
                        session_id.as_deref(),
                        session_tracker,
                        req.min_score,
                    );
                    let post_filter_dropped = fetched_visible.saturating_sub(ce_reranked.len());
                    let mut memories = scored_memories(ce_reranked, conn);
                    let coverage = finalize_corrections_and_coverage(
                        &mut memories,
                        total_candidates,
                        fetched_visible,
                        budget_dropped,
                        post_filter_dropped,
                    );
                    record_recall_observations(
                        conn,
                        &recall_id,
                        &memories,
                        crate::models::RECALL_MODE_HYBRID_RERANK,
                        caller,
                        namespace,
                    );
                    maybe_fold_recall_accesses_opportunistic(conn, resolved_ttl);
                    let mut resp = json!({
                        "recall_id": recall_id,
                        "memories": memories,
                        "count": memories.len(),
                        "mode": crate::models::RECALL_MODE_HYBRID_RERANK,
                        (field_names::RECALL_COVERAGE): coverage,
                    });
                    decorate_budget(&mut resp, &outcome);
                    attach_meta(&mut resp, "hybrid", &telemetry);
                    if confidence_tier_filter.is_some() {
                        insert_confidence_filter_meta(&mut resp, confidence_filtered_out);
                    }
                    super::namespace_standard::inject_namespace_standard(
                        conn, namespace, caller, &mut resp,
                    );
                    return Ok(resp);
                }

                let results = apply_kinds_filter(results, kinds_filter.as_deref());
                // v0.8.0 #1709 §2.5 T3 (A2) — before/after the tier filter.
                let confidence_before = results.len();
                let results = apply_confidence_tier_filter(results);
                let confidence_filtered_out = confidence_before - results.len();
                // v0.7.0 (#518) + v1.0.1 (#10741) — boost, apply min_score,
                // then record only surviving rows into the session ring.
                let results = crate::reranker::apply_session_recency_boost_with_min_score(
                    results,
                    session_id.as_deref(),
                    session_tracker,
                    req.min_score,
                );
                let post_filter_dropped = fetched_visible.saturating_sub(results.len());
                let mut memories = scored_memories(results, conn);
                let coverage = finalize_corrections_and_coverage(
                    &mut memories,
                    total_candidates,
                    fetched_visible,
                    budget_dropped,
                    post_filter_dropped,
                );
                record_recall_observations(
                    conn,
                    &recall_id,
                    &memories,
                    crate::models::RECALL_MODE_HYBRID,
                    caller,
                    namespace,
                );
                maybe_fold_recall_accesses_opportunistic(conn, resolved_ttl);
                let mut resp = json!({
                    "recall_id": recall_id,
                    "memories": memories,
                    "count": memories.len(),
                    "mode": crate::models::RECALL_MODE_HYBRID,
                    (field_names::RECALL_COVERAGE): coverage,
                });
                decorate_budget(&mut resp, &outcome);
                // NB: `meta.recall_mode` is a DELIBERATELY separate telemetry
                // vocabulary (e.g. "keyword_only" vs the mode field "keyword");
                // left as a literal so the two lanes stay decoupled (#1839).
                attach_meta(&mut resp, "hybrid", &telemetry);
                if confidence_tier_filter.is_some() {
                    insert_confidence_filter_meta(&mut resp, confidence_filtered_out);
                }
                super::namespace_standard::inject_namespace_standard(
                    conn, namespace, caller, &mut resp,
                );
                return Ok(resp);
            }
            None => {
                // v0.6.3.1 (P3, G11): the embedder being present but the
                // per-query embed failing is a different silent-degrade
                // path than "embedder unavailable at startup" — fall
                // through to keyword_only mode below, which is what the
                // meta block will report.
                //
                // v1.0.0 #2577 — the WARN + the
                // `ai_memory_recall_embed_degraded_total` counter are
                // emitted by `recall_query_embedding` itself, so every
                // surface reports the degrade identically instead of each
                // call site inventing its own message.
            }
        }
    }

    // Fallback to keyword-only recall
    let (results, outcome, telemetry) = db::recall_with_telemetry(
        conn,
        context,
        namespace,
        effective_limit,
        tags,
        since,
        until,
        resolved_ttl.short_extend_secs,
        resolved_ttl.mid_extend_secs,
        as_agent,
        budget_tokens,
        include_archived,
        // v0.7.0 Cluster-A PERF-3 — see hybrid branch above.
        source_uri_prefix.as_deref(),
        // v0.8.0 #1720 A3 — owner-keyed visibility caller.
        caller,
        valid_at,
    )
    .map_err(|e| {
        crate::error_text::mcp_foreign_err(recall_continuity::HANDLE_RECALL_DTO_SITE, e)
    })?;
    let results = apply_visibility_filter(results);
    let fetched_visible = results.len();
    let budget_dropped = outcome.memories_dropped;
    let total_candidates = fetched_visible.saturating_add(budget_dropped);
    let results = crate::models::recall_filters::apply_form4_recall_filters(
        results,
        has_citations_filter,
        source_uri_prefix.as_deref(),
    );
    let results = apply_kinds_filter(results, kinds_filter.as_deref());
    // v0.8.0 #1709 §2.5 T3 (A2) — before/after the tier filter.
    let confidence_before = results.len();
    let results = apply_confidence_tier_filter(results);
    let confidence_filtered_out = confidence_before - results.len();
    // v0.7.0 (#518) + v1.0.1 (#10741) — boost, apply min_score, then record
    // only surviving rows into the session ring on keyword-only fallback.
    let results = crate::reranker::apply_session_recency_boost_with_min_score(
        results,
        session_id.as_deref(),
        session_tracker,
        req.min_score,
    );
    let post_filter_dropped = fetched_visible.saturating_sub(results.len());
    let mut memories = scored_memories(results, conn);
    let coverage = finalize_corrections_and_coverage(
        &mut memories,
        total_candidates,
        fetched_visible,
        budget_dropped,
        post_filter_dropped,
    );
    record_recall_observations(
        conn,
        &recall_id,
        &memories,
        crate::models::RECALL_MODE_KEYWORD,
        caller,
        namespace,
    );
    maybe_fold_recall_accesses_opportunistic(conn, resolved_ttl);
    let mut resp = json!({
        "recall_id": recall_id,
        "memories": memories,
        "count": memories.len(),
        "mode": crate::models::RECALL_MODE_KEYWORD,
        (field_names::RECALL_COVERAGE): coverage,
    });
    decorate_budget(&mut resp, &outcome);
    // `keyword_only` is the separate telemetry-lane label — left literal (#1839).
    attach_meta(&mut resp, "keyword_only", &telemetry);
    if confidence_tier_filter.is_some() {
        insert_confidence_filter_meta(&mut resp, confidence_filtered_out);
    }
    super::namespace_standard::inject_namespace_standard(conn, namespace, caller, &mut resp);
    Ok(resp)
}

#[cfg(test)]
#[path = "recall_tests.rs"]
mod tests;
