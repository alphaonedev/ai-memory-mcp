// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_session_start` handler.

use crate::boot_cluster::{
    BOOT_COORD_SLOT_CAP, BOOT_PAYLOAD_LIST_CAP, overfetch_limit, stratify_boot_memories,
};
use crate::db;
use crate::llm::OllamaClient;
use crate::validate;
use serde_json::{Value, json};

/// The `mode` / read-surface tag for `memory_session_start` — SSOT for the
/// literal so the read-governance gate kind, the response `mode` field, and
/// the HTTP IDOR endpoint label share one site (pm-v3.1 no-hardcoded-literal
/// discipline; the hardcoded-literal ratchet flagged the third occurrence).
pub const SESSION_START_MODE: &str = "session_start";

/// MCP / HTTP entry point for `memory_session_start`.
///
/// `caller` is the resolved caller's agent_id (HTTP: via
/// `resolve_http_agent_id(body.agent_id, header_agent_id)`; MCP: via
/// `ctx.mcp_client` captured from `initialize.clientInfo.name`). When
/// `Some`, the post-list result set is filtered through
/// `crate::visibility::is_visible_to_caller` so `scope=private` rows owned by
/// OTHER agents are dropped before the caller sees them — closing the
/// v0.7.0 #1420 cross-agent visibility leak (6-agent review
/// reviewer 3 finding F3.3, memory `cd28329a`).
///
/// v1.0.0 #3348 — the whole post-filter now runs through
/// [`crate::visibility::is_readable_on_query`] whether or not a caller
/// resolved. `None` USED TO SKIP the filter entirely — the sentence below
/// describes that superseded posture. Substrate namespaces (`_messages/*`,
/// `_agents`, …) are withheld from an unscoped start regardless of caller;
/// ordinary namespaces keep the historical `None` = trust-all contract.
/// Superseded: when `None`, the
/// post-filter is skipped — this preserves the single-tenant MCP
/// stdio posture where no caller identity was captured at handshake;
/// HTTP always synthesizes a caller (`anonymous:req-…`) so the HTTP
/// surface is never in the `None` branch.
pub fn handle_session_start(
    conn: &rusqlite::Connection,
    params: &Value,
    llm: Option<&OllamaClient>,
    caller: Option<&str>,
) -> Result<Value, String> {
    let namespace = params["namespace"].as_str();
    // B4 (R2-LOW) — every MCP entry point that accepts a `namespace`
    // arg must call `validate::validate_namespace` so a payload like
    // `{"namespace": "foo bar"}` is rejected with a typed error
    // instead of silently flowing through to `db::list` (where it
    // may interact with FTS5 escape semantics or downstream filters
    // in surprising ways). Skip when omitted — the handler defaults
    // to "all namespaces" in that case.
    if let Some(ns) = namespace {
        validate::validate_namespace(ns).map_err(|e| e.to_string())?;
    }
    // v0.8.0 PE-2 (#1730) — read-action governance gate (zero-config
    // fast-path when no read_action rules exist).
    {
        // Bind the surface name once (the gate kind + the refusal action
        // share it) so the literal lives on a single site — pm-v3.1
        // no-hardcoded-duplication discipline.
        let surface = SESSION_START_MODE;
        let actor = caller
            .or_else(|| params["agent_id"].as_str())
            .unwrap_or_default();
        crate::governance::agent_action::gate_read_surface(conn, actor, surface, namespace, None)
            .map_err(|r| {
            crate::governance::deny_message(
                surface,
                crate::governance::DenyGate::Governance,
                &r.reason,
            )
        })?;
    }
    let limit = usize::try_from(params["limit"].as_u64().unwrap_or(10))
        .unwrap_or(usize::MAX)
        .min(BOOT_PAYLOAD_LIST_CAP);

    let long_raw = db::list(
        conn,
        namespace,
        Some(&crate::models::Tier::Long),
        overfetch_limit(limit),
        0,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .map_err(|e| crate::error_text::mcp_foreign_err("session_start_long", e))?;

    let raw_results = db::list(
        conn,
        namespace,
        None,
        overfetch_limit(limit),
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )
    .map_err(|e| crate::error_text::mcp_foreign_err("valid_at", e))?;

    // v1.0.0 #3348 + #10830 (`NHI-P1-1`) — apply visibility filter to BOTH
    // strata before clustering/stratification so a private-other-agent row can
    // never become an anchor or cluster representative.
    let visible_long = long_raw
        .into_iter()
        .filter(|m| crate::visibility::is_readable_on_query(m, caller, namespace))
        .collect::<Vec<_>>();
    let visible = raw_results
        .into_iter()
        .filter(|m| crate::visibility::is_readable_on_query(m, caller, namespace))
        .collect::<Vec<_>>();

    // #3352 + #10830 (`NHI-P1-1`) — stratify boot memory slots so permanent
    // `Tier::Long` attested anchors keep dedicated slots alongside the recent
    // working window.
    let clustered = stratify_boot_memories(visible_long, visible, limit, None);
    let results: Vec<crate::models::Memory> = clustered.iter().map(|c| c.memory.clone()).collect();

    // v0.8.0 #1709 §2.5 T2 — route session_start rows through the shared
    // recall decorator so provenance_tier / confidence_tier / freshness_state
    // are uniform across MCP recall, HTTP recall, and session_start (which
    // previously serialized rows directly, carrying only `score`). The
    // batched decorator issues ONE link-attestation prefetch over the rows
    // (O(1), not per-row); session_start has no recall score, so 0.0.
    let scored: Vec<(crate::models::Memory, f64)> =
        results.iter().map(|m| (m.clone(), 0.0)).collect();
    let mut memories = super::recall_decorate::decorate_memory_many(&scored, true, conn);
    for (decorated, member) in memories.iter_mut().zip(clustered.iter()) {
        if member.similar_count > 0
            && let Some(obj) = decorated.as_object_mut()
        {
            obj.insert(
                crate::models::field_names::SIMILAR_COUNT.to_string(),
                json!(member.similar_count),
            );
        }
    }

    let mut response = json!({
        "memories": memories,
        "count": memories.len(),
        "mode": SESSION_START_MODE,
    });

    // v1.1.0 (#10837) — unconditionally load ALL active operator-signed pinned
    // rules for `"*"` + namespace ancestor chain (zero semantic ranking, zero
    // top-K cutoff; bounded only by PINNED_RULES_HARD_CAP with explicit
    // `pinned_rules_truncated` + warning).
    {
        let pinned_chain = match namespace {
            Some(ns) => super::namespace_standard::build_namespace_chain(conn, ns),
            None => vec!["*".to_string()],
        };
        let pinned_raw =
            crate::governance::rules_store::list_pinned_for_namespaces(conn, &pinned_chain)
                .unwrap_or_default();
        let operator_pubkey = crate::governance::rules_store::resolve_operator_pubkey();
        let (pinned_rendered, truncated, warning) =
            crate::governance::rules_store::format_pinned_rules_for_session_start(
                &pinned_raw,
                operator_pubkey.as_ref(),
            );
        response[crate::models::field_names::PINNED_RULES] = json!(pinned_rendered);
        if truncated {
            response[crate::models::field_names::PINNED_RULES_TRUNCATED] = json!(true);
            if let Some(msg) = warning {
                response[crate::models::field_names::PINNED_RULES_WARNING] = json!(msg);
            }
        }
    }

    if let Some(llm_client) = llm
        && !results.is_empty()
    {
        // #8443 — foreign-principal rows are labelled; the owner is the caller.
        let (owner, pairs) = crate::role_grounding::summary_inputs_for(&results, caller);
        match llm_client.summarize_memories_grounded(owner.as_deref(), &pairs) {
            Ok(summary) => {
                response["summary"] = json!(summary);
            }
            Err(e) => {
                // #9213 — a failed summary is a degraded outcome: one
                // structured WARN (the first summarized row stands for the
                // batch) and the `summary_degraded` reason code on the
                // response, never the provider text.
                let lead_id = results.first().map_or("", |m| m.id.as_str());
                let reason = crate::llm::record_degraded_hook(
                    lead_id,
                    crate::llm::DEGRADED_HOOK_SESSION_SUMMARY,
                    &e,
                );
                response[crate::models::field_names::SUMMARY_DEGRADED] = json!(reason);
            }
        }
    }

    // Auto-register parent chain from filesystem path — disabled by default
    // to prevent filesystem structure leakage into the memory database.
    // Uncomment or gate behind a config flag if desired.

    // Auto-prepend namespace standard (after LLM summary, separate field)
    super::namespace_standard::inject_namespace_standard(conn, namespace, caller, &mut response);

    // #10830 (`NHI-P1-1`) — stratified boot slots: active Persona (lifecycle-
    // and visibility-checked) plus open `action_frontier` and `open_checkpoints`
    // in the scoped namespace.
    let effective_ns = namespace.unwrap_or(crate::DEFAULT_NAMESPACE);
    if let Some(c) = caller
        && let Ok(Some(persona)) = crate::persona::get_latest_persona(conn, c, effective_ns)
        && let Ok(Some(pmem)) = db::get_any(conn, &persona.id)
        && pmem.lifecycle_state.is_recall_visible()
        && crate::visibility::is_readable_on_query(&pmem, caller, Some(pmem.namespace.as_str()))
    {
        response["persona"] = json!(persona);
    }
    if let Ok(frontier) = crate::actions::frontier(conn, effective_ns, BOOT_COORD_SLOT_CAP)
        && !frontier.is_empty()
    {
        response[crate::boot_cluster::BOOT_SLOT_ACTION_FRONTIER] = json!(frontier);
    }
    if let Ok(checkpoints) = crate::checkpoints::query(
        conn,
        effective_ns,
        None,
        Some(crate::models::CheckpointState::Pending),
        BOOT_COORD_SLOT_CAP,
    ) && !checkpoints.is_empty()
    {
        response["open_checkpoints"] = json!(checkpoints);
    }

    // #10817 — surface overdue / stalled-blocked parked-note counts over the
    // already visibility-filtered results (omitted when all counts are zero).
    let parked = crate::curator::review_due::summarize_parked_notes(
        &results,
        chrono::Utc::now(),
        crate::models::review_due::DEFAULT_STALLED_BLOCKED_AFTER_SECS,
    );
    if parked.overdue_count > 0 || parked.stalled_blocked_count > 0 || parked.invalid_due_at > 0 {
        response["parked_review"] = json!(parked);
    }

    // `#10842` — deterministic compaction-anchor restoration with formal 4-way
    // continuity verdict when `restore_anchor_id` is provided.
    if let Some(raw_anchor_id) = params
        .get(crate::param_names::RESTORE_ANCHOR_ID)
        .and_then(Value::as_str)
    {
        let anchor_id = raw_anchor_id.trim();
        if anchor_id.is_empty() {
            return Err("restore_anchor_id must not be empty".to_string());
        }
        let report = crate::checkpoints::compaction::verify_compaction_anchor(
            conn, anchor_id, caller, None, false,
        )
        .map_err(|e| crate::error_text::mcp_foreign_err("compaction_anchor_verify", e))?;
        response["compaction_restore"] =
            serde_json::to_value(&report).map_err(|e| e.to_string())?;
    }

    Ok(response)
}

// --- D1.5 (#986): per-tool McpTool impl for memory_session_start ---

use crate::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_session_start`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct SessionStartRequest {
    /// Namespace filter.
    #[serde(default)]
    pub namespace: Option<String>,

    /// Limit cap 50; default 10.
    #[serde(default)]
    pub limit: Option<i64>,

    /// Output envelope: `json`, `toon`, or `toon_compact` (default).
    #[serde(default)]
    pub format: Option<String>,

    /// #3171 — read-governance actor (single-tenant fallback; the resolved
    /// caller wins when present).
    #[serde(default)]
    pub agent_id: Option<String>,

    /// Optional Compaction Anchor ID to restore deterministically with 4-way
    /// continuity verification (`#10842`).
    #[serde(default)]
    pub restore_anchor_id: Option<String>,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_session_start`.
#[allow(dead_code)]
pub struct SessionStartTool;

impl McpTool for SessionStartTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_SESSION_START
    }
    fn description() -> &'static str {
        "Auto-recall recent memories on session start."
    }
    fn docs() -> &'static str {
        "Most-recently-accessed/updated. At smart/autonomous tier, includes LLM summary. as_agent is unsupported; visibility uses the enforced caller. summary_degraded (#9213): the reason code when the LLM summary failed; absent when clean."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<SessionStartRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Meta.name()
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_session_start`.
    //! Shared helpers live at [`crate::parity_test_helpers`].
    use super::*;
    use crate::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn session_start_parity_986() {
        let derived = derived_props_for::<SessionStartRequest>();
        assert_property_set_parity("memory_session_start", &derived);
        assert_descriptions_match("memory_session_start", &derived);
    }

    #[test]
    fn session_start_tool_metadata_986() {
        assert_eq!(SessionStartTool::name(), "memory_session_start");
        assert_eq!(SessionStartTool::family(), "meta");
    }
}

#[cfg(test)]
mod tests {
    //! Coverage C-2 — focused tests for `handle_session_start`.

    use super::*;
    use crate::models::{Memory, Tier};
    use crate::storage as db;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn fresh_db() -> (
        rusqlite::Connection,
        crate::test_tmp_retain::SidecarTempFile,
    ) {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
        let conn = db::open(tmp.path()).expect("db::open");
        (conn, tmp)
    }

    fn seed_memory(conn: &rusqlite::Connection, ns: &str, title: &str) -> String {
        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: ns.to_string(),
            title: title.to_string(),
            content: format!("body for {title}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({"agent_id": "ai:test"}),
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
        };
        db::insert(conn, &mem).expect("insert")
    }

    // ---- #3348 — substrate namespaces on the `memory_session_start` funnel --
    //
    // Reported: `boot` listed inbox-derived rows. Pre-#3348 a `None` caller
    // (single-tenant MCP stdio, no handshake identity) skipped the visibility
    // post-filter entirely, so every other agent's `_messages/*` mail was
    // eligible boot context on a shared store.

    fn seed_in(conn: &rusqlite::Connection, ns: &str, title: &str, metadata: serde_json::Value) {
        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: ns.to_string(),
            title: title.to_string(),
            content: format!("body for {title}"),
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            created_at: now.clone(),
            updated_at: now,
            metadata,
            memory_kind: crate::models::MemoryKind::Observation,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            version: 1,
            ..Memory::default()
        };
        db::insert(conn, &mem).expect("insert");
    }

    fn boot_namespaces(resp: &serde_json::Value) -> Vec<String> {
        resp["memories"]
            .as_array()
            .expect("memories array")
            .iter()
            .filter_map(|m| m["namespace"].as_str().map(str::to_string))
            .collect()
    }

    #[test]
    fn unscoped_session_start_withholds_substrate_rows_3348() {
        let (conn, _tmp) = fresh_db();
        seed_in(&conn, "proj", "own", json!({"agent_id": "ai:alice"}));
        seed_in(
            &conn,
            "_messages/ai:carol",
            "mail",
            json!({"agent_id": "ai:bob", "target_agent_id": "ai:carol"}),
        );
        seed_in(
            &conn,
            "_agents",
            "registry",
            json!({"agent_id": "ai:bob", "scope": "collective"}),
        );

        for caller in [None, Some("ai:alice")] {
            let resp =
                handle_session_start(&conn, &json!({"limit": 50}), None, caller).expect("ok");
            let namespaces = boot_namespaces(&resp);
            assert!(
                !namespaces.iter().any(|n| n.starts_with("_messages/")),
                "#3348: an unscoped session_start must not serve another agent's \
                 inbox mail as boot context (caller={caller:?}); got {namespaces:?}"
            );
            assert!(
                !namespaces.iter().any(|n| n == "_agents"),
                "#3348: a BROAD scope must not make the agent registry ambient boot \
                 context (caller={caller:?}); got {namespaces:?}"
            );
        }
    }

    #[test]
    fn naming_the_inbox_namespace_still_boots_your_own_mail_3348() {
        // #3517 — this test asserts an EXPLICIT-caller path, but the handler
        // resolves the caller from `AI_MEMORY_AGENT_ID` FIRST. A sibling test
        // installing a principal concurrently silently overrides the caller
        // passed here (`subscription_dlq_list_cross_tenant_refused_1118`
        // reproduced at 4/10 under `--test-threads=4`). Pin the unset posture
        // this test depends on — the #1874 fixture exists for exactly this.
        let _envg = crate::identity::agent_id_env_unset_guard();
        let (conn, _tmp) = fresh_db();
        seed_in(
            &conn,
            "_messages/ai:carol",
            "mail",
            json!({"agent_id": "ai:bob", "target_agent_id": "ai:carol"}),
        );
        let mine = handle_session_start(
            &conn,
            &json!({"namespace": "_messages/ai:carol", "limit": 50}),
            None,
            Some("ai:carol"),
        )
        .expect("ok");
        assert_eq!(
            boot_namespaces(&mine).len(),
            1,
            "#3348: naming the namespace is the opt-in — the recipient must still \
             reach their OWN inbox"
        );

        let theirs = handle_session_start(
            &conn,
            &json!({"namespace": "_messages/ai:carol", "limit": 50}),
            None,
            Some("ai:dave"),
        )
        .expect("ok");
        assert!(
            boot_namespaces(&theirs).is_empty(),
            "#3348: the opt-in lifts the AMBIENT exclusion only — the owner/inbox \
             predicate still confines the row to its addressee"
        );
    }

    // Happy path without LLM — returns memories + count, mode tag.
    #[test]
    fn no_llm_returns_memories_and_count() {
        let (conn, _tmp) = fresh_db();
        let _ = seed_memory(&conn, "ss-ns", "hi");
        let resp =
            handle_session_start(&conn, &json!({"namespace": "ss-ns"}), None, None).expect("ok");
        assert_eq!(resp["mode"], "session_start");
        assert_eq!(resp["count"].as_u64(), Some(1));
        let mems = resp["memories"].as_array().unwrap();
        assert_eq!(mems.len(), 1);
        assert_eq!(mems[0]["score"].as_f64(), Some(0.0));
    }

    // Invalid namespace rejected.
    #[test]
    fn invalid_namespace_rejected() {
        let (conn, _tmp) = fresh_db();
        let err = handle_session_start(&conn, &json!({"namespace": "has spaces"}), None, None)
            .unwrap_err();
        assert!(!err.is_empty());
    }

    fn seed_memory_with_content(
        conn: &rusqlite::Connection,
        ns: &str,
        title: &str,
        content: &str,
    ) -> String {
        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: ns.to_string(),
            title: title.to_string(),
            content: content.to_string(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({"agent_id": "ai:test"}),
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
        };
        db::insert(conn, &mem).expect("insert")
    }

    /// #3352 — 5 near-duplicates + 5 distinct → session_start limit=10
    /// returns 6 memories, with `similar_count` on the collapsed cluster.
    #[test]
    fn session_start_clusters_near_duplicates_3352() {
        let (conn, _tmp) = fresh_db();
        let body = "The Grok A2A channel wiring check requires the inbox \
                    poller to sort messages by created_at rather than priority \
                    so that P10 crowding cannot hide a P9 mail about the same \
                    channel fact.";
        for i in 1..=5 {
            let _ = seed_memory_with_content(
                &conn,
                "ss-dedupe",
                &format!("Grok A2A channel wiring {i}"),
                body,
            );
        }
        let distinct = [
            (
                "Rust ownership aliasing",
                "OWNERSHIP-10 many shared references xor one exclusive mutable borrow at a time.",
            ),
            (
                "Postgres pool sizing",
                "Read-path GET links p95 dropped after the handler stopped taking the writer lock.",
            ),
            (
                "Schema ladder v96",
                "embed_skip durable skip markers land as sqlite 0080 and postgres 0053 after v95.",
            ),
            (
                "TLS listener 9077",
                "Do not restart the live mTLS endpoint; tests must never point at production PG 5445.",
            ),
            (
                "Cargo slot flock",
                "Wrap every clippy and test invocation in cargo-slot.sh with CARGO_BUILD_JOBS set.",
            ),
        ];
        for (title, content) in distinct {
            let _ = seed_memory_with_content(&conn, "ss-dedupe", title, content);
        }
        let resp = handle_session_start(
            &conn,
            &json!({"namespace": "ss-dedupe", "limit": 10}),
            None,
            None,
        )
        .expect("ok");
        assert_eq!(resp["count"].as_u64(), Some(6));
        let mems = resp["memories"].as_array().expect("memories array");
        assert_eq!(mems.len(), 6);
        let similar = mems
            .iter()
            .filter_map(|m| m.get("similar_count").and_then(Value::as_u64))
            .collect::<Vec<_>>();
        assert_eq!(similar, vec![4]);
    }

    // Limit clamped at 50 — pass 1000, ensure no overflow.
    #[test]
    fn large_limit_does_not_explode() {
        let (conn, _tmp) = fresh_db();
        let _ = seed_memory(&conn, "lim-ns", "a");
        let resp = handle_session_start(
            &conn,
            &json!({"namespace": "lim-ns", "limit": 1000}),
            None,
            None,
        )
        .expect("ok");
        // Only seeded one row.
        assert_eq!(resp["count"].as_u64(), Some(1));
    }

    // Namespace omitted — all-namespaces list.
    #[test]
    fn omitted_namespace_returns_all() {
        let (conn, _tmp) = fresh_db();
        let _ = seed_memory(&conn, "ns-a", "a");
        let _ = seed_memory(&conn, "ns-b", "b");
        let resp = handle_session_start(&conn, &json!({}), None, None).expect("ok");
        assert!(resp["count"].as_u64().unwrap() >= 2);
    }

    // LLM-summary happy path — summary field populated.
    #[tokio::test(flavor = "multi_thread")]
    async fn llm_summary_populates_field() {
        let server = MockServer::start().await;
        // Ollama chat endpoint
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "message": {"content": "summary text"}, "done_reason": "stop",
                "done": true,
            })))
            .mount(&server)
            .await;
        // Ensure-model tags endpoint
        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
            .mount(&server)
            .await;
        let uri = server.uri();
        let resp = tokio::task::spawn_blocking(move || {
            let (conn, _tmp) = fresh_db();
            let _ = seed_memory(&conn, "llm-ns", "title-1");
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_session_start(&conn, &json!({"namespace": "llm-ns"}), Some(&client), None)
                .expect("ok")
        })
        .await
        .unwrap();
        assert_eq!(resp["summary"].as_str(), Some("summary text"));
    }

    // LLM-summary fails — warning logged, but response still returned.
    #[tokio::test(flavor = "multi_thread")]
    async fn llm_summary_error_is_non_fatal() {
        let server = MockServer::start().await;
        // /api/chat returns 500 — the summarize_memories call fails.
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
            .mount(&server)
            .await;
        let uri = server.uri();
        let resp = tokio::task::spawn_blocking(move || {
            let (conn, _tmp) = fresh_db();
            let _ = seed_memory(&conn, "errllm-ns", "title-2");
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_session_start(
                &conn,
                &json!({"namespace": "errllm-ns"}),
                Some(&client),
                None,
            )
            .expect("ok")
        })
        .await
        .unwrap();
        // Summary field absent on error — handler tracing::warns.
        assert!(resp.get("summary").is_none());
        // But the response is still well-formed.
        assert_eq!(resp["count"].as_u64(), Some(1));
    }

    // LLM provided but no memories — summarize not invoked, no panic.
    #[tokio::test(flavor = "multi_thread")]
    async fn empty_results_skip_llm_summarize() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
            .mount(&server)
            .await;
        let uri = server.uri();
        let resp = tokio::task::spawn_blocking(move || {
            let (conn, _tmp) = fresh_db();
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_session_start(
                &conn,
                &json!({"namespace": "empty-ns"}),
                Some(&client),
                None,
            )
            .expect("ok")
        })
        .await
        .unwrap();
        assert_eq!(resp["count"].as_u64(), Some(0));
        // No LLM call fired → no summary field.
        assert!(resp.get("summary").is_none());
    }
}
