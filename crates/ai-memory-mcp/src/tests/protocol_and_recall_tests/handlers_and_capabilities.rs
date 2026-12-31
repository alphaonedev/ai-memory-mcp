// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::super::*;
use crate::models::{Memory, Tier};
use serde_json::json;

// ------------------------------------------------------------------
// Tool-handler happy-path coverage (paired with error tests below).
// The smoke matrix above already confirms every tool dispatches; the
// tests below assert on the *shape* of the success result so a
// handler that silently changes its return key set fails loudly.
// ------------------------------------------------------------------

#[test]
fn handle_store_happy_returns_id_and_tier() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_store",
        json!({"title": "t", "content": "c", "namespace": "m9-store", "tier": Tier::Short.as_str()}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["id"].is_string());
    assert_eq!(val["tier"], Tier::Short.as_str());
}

#[test]
fn handle_store_error_missing_title() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_store", json!({"content": "c"}));
    let resp = invoke_handle_request(&conn, &req);
    // Handler-level errors come back as ok_response with isError=true.
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_recall_happy_returns_memories_array() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_recall",
        json!({"context": "anything", "format": "json"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["memories"].is_array());
    assert!(val["count"].is_u64());
}

#[test]
fn handle_recall_budget_tokens_zero_returns_empty() {
    // Phase P6 (R1): budget_tokens=0 is now a valid request — the
    // user explicitly asked for zero context. Returns an empty
    // memories array with meta.budget_overflow=false (the user
    // didn't overflow anything, they asked for nothing). Supersedes
    // the v0.6.3 Ultrareview #348 hard-reject of 0.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_recall",
        json!({"context": "x", "budget_tokens": 0, "format": "json"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "budget_tokens=0 must not error");
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["count"], 0, "budget_tokens=0 returns zero memories");
    assert_eq!(val["budget_tokens"], 0);
    assert_eq!(val["tokens_used"], 0);
    assert_eq!(val["meta"]["budget_overflow"], false);
    assert_eq!(val["meta"]["budget_tokens_used"], 0);
    assert_eq!(val["meta"]["budget_tokens_remaining"], 0);
}

#[test]
fn handle_search_happy_returns_results_array() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_search",
        json!({"query": "needle", "format": "json"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["results"].is_array());
    assert!(val["count"].is_u64());
}

#[test]
fn handle_search_error_missing_query() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_search", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_get_error_unknown_id() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_get",
        json!({"id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("not found")
    );
}

#[test]
fn handle_list_happy_returns_memories_array() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_list", json!({"format": "json"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["memories"].is_array());
}

#[test]
fn handle_list_error_invalid_agent_id() {
    // Invalid agent_id (contains a space) is rejected upstream.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_list", json!({"agent_id": "has space"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_delete_happy_removes_existing_memory() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "m9-del".into(),
        title: "t".into(),
        content: "c".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}),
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
    let id = db::insert(&conn, &mem).unwrap();
    let req = make_tools_call("memory_delete", json!({"id": id}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["deleted"], true);
}

#[test]
fn handle_delete_error_empty_id() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_delete", json!({"id": ""}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_link_happy_returns_linked_true() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mut ids = Vec::new();
    for tag in ["a", "b"] {
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: "m9-link".into(),
            title: tag.into(),
            content: "c".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: chrono::Utc::now().to_rfc3339(),
            updated_at: chrono::Utc::now().to_rfc3339(),
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({}),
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
        ids.push(db::insert(&conn, &mem).unwrap());
    }
    let req = make_tools_call(
        "memory_link",
        json!({"source_id": ids[0], "target_id": ids[1], "relation": "related_to"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["linked"], true);
    // v0.7 H2 — wire response carries attest_level. Default
    // `invoke_handle_request` passes `active_keypair = None` so
    // the level is "unsigned" — the v0.6.4 backward-compat shape.
    assert_eq!(val["attest_level"], "unsigned");
}

// Issue #1315 — `memory_reflect` MCP **wire-layer** metadata
// passthrough regression pin.
//
// The PR #1177 / issue #1172 fix landed the substrate pin
// (`db_reflect_preserves_caller_supplied_entity_id`) and a
// direct-handler pin (`mcp_handle_reflect_preserves_caller_
// supplied_entity_id` in `tests/issue_1172_reflect_metadata_
// passthrough.rs`) — but invariant 3 of that suite calls
// `mcp::handle_reflect` **directly**, bypassing the JSON-RPC
// `tools/call` dispatcher (`handle_request`'s `arguments`
// extraction → `lookup_dispatch` → `dispatch_memory_reflect` →
// `handle_reflect`). The gap left every layer between
// `req.params["arguments"]` extraction and the substrate write
// path unpinned — a future refactor that, say, threaded the
// dispatcher through `serde_json::from_value::<ReflectRequest>`
// with `#[schemars(deny_unknown_fields)]` would silently strip
// every custom caller key and the existing #1172 suite would
// still pass.
//
// This pin closes the gap. It builds a real JSON-RPC `tools/call`
// request and runs it through `handle_request` (the same surface
// `run_mcp_server`'s stdin loop drives) so a regression in any of
// the layers between `req.params["arguments"]` extraction and
// `handle_reflect`'s `params["metadata"]` read fires here, not in
// production. Asserts:
//
//   1. `metadata.entity_id` (the PERF-8 step-1 path) survives the
//      transport.
//   2. An arbitrary caller-supplied key (`probe="P2"`) survives —
//      pins that the drop point is not specific to `entity_id` but
//      preserves the full additive contract.
//   3. `mentioned_entity_id` denormalised column is populated, the
//      end-to-end persona-binding path (#1172 invariant 4) holds
//      via the wire layer too.
#[test]
fn issue_1315_memory_reflect_wire_layer_preserves_caller_metadata() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Seed three source observations the reflection will fan out
    // to (matching the #815 test shape so the reflect transaction
    // exercises the same code paths).
    let mut source_ids = Vec::new();
    for tag in ["src-a", "src-b", "src-c"] {
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: "issue-1315-wire".into(),
            title: tag.into(),
            content: format!("body for {tag}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "api".into(),
            access_count: 0,
            created_at: chrono::Utc::now().to_rfc3339(),
            updated_at: chrono::Utc::now().to_rfc3339(),
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({"scope": "collective"}),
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
        source_ids.push(db::insert(&conn, &mem).unwrap());
    }

    // Build a wire-shape JSON-RPC tools/call with caller-supplied
    // custom metadata keys. `entity_id` and `probe` are both
    // expected to survive transport per the documented additive
    // metadata contract — the #1172 PR claimed to fix entity_id,
    // but the wire path drops every custom key in flight.
    let req = make_tools_call(
        "memory_reflect",
        json!({
            "source_ids": source_ids,
            "title": "issue-1315 wire-layer metadata pin",
            "content": "caller metadata.entity_id + probe must round-trip through tools/call",
            "namespace": "issue-1315-wire",
            "metadata": {
                "entity_id": "entity-1315-wire",
                "probe": "P2",
            },
        }),
    );

    let resp = invoke_handle_request(&conn, &req);
    assert!(
        resp.error.is_none(),
        "expected ok rpc envelope; got error: {:?}",
        resp.error
    );
    // MCP-spec tool envelope: success carries `content[0].text`
    // with the handler's JSON result serialized as a string.
    let result = resp.result.expect("result envelope");
    assert!(
        result.get("isError").is_none_or(|v| v != true),
        "tools/call must not surface isError=true; result: {result}"
    );
    let text = result["content"][0]["text"]
        .as_str()
        .expect("content[0].text on memory_reflect ok envelope");
    let parsed: Value = serde_json::from_str(text).expect("reflect result text is JSON");
    let reflection_id = parsed["id"]
        .as_str()
        .expect("reflect result carries the new memory id")
        .to_string();

    // Pull the row's metadata + denormalised mention column
    // straight from sqlite — this is the same shape the #1172
    // suite probes and the same column `persona::load_
    // reflections_for_entity` keys off in production.
    let (meta_str, mention): (String, Option<String>) = conn
        .query_row(
            "SELECT metadata, mentioned_entity_id FROM memories WHERE id = ?1",
            rusqlite::params![&reflection_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("select reflection row");
    let meta: Value = serde_json::from_str(&meta_str).expect("metadata is JSON");

    // Invariant (1): entity_id round-trips through the wire path.
    assert_eq!(
        meta.get("entity_id").and_then(Value::as_str),
        Some("entity-1315-wire"),
        "wire path must preserve metadata.entity_id; full metadata = {meta}"
    );
    // Invariant (2): arbitrary caller-supplied key survives too.
    // The defect drops every custom key — not just entity_id — so
    // pinning a second key proves the fix isn't a one-key hack.
    assert_eq!(
        meta.get("probe").and_then(Value::as_str),
        Some("P2"),
        "wire path must preserve every caller-supplied metadata key; full metadata = {meta}"
    );
    // Invariant (3): PERF-8 denormalised column reflects the
    // round-tripped entity_id so the persona-binding query
    // (`WHERE mentioned_entity_id = ?`) still finds the row when
    // it was minted through the wire path.
    assert_eq!(
        mention.as_deref(),
        Some("entity-1315-wire"),
        "mentioned_entity_id column must be populated from the wire-supplied metadata.entity_id"
    );
    // The system-generated keys also land alongside (additive
    // contract — caller wins on collision, but the system splices
    // its own keys when the caller didn't pre-set them).
    assert!(
        meta.get("agent_id").is_some(),
        "system-generated agent_id must still be present"
    );
    assert!(
        meta.get("reflection_metadata").is_some(),
        "system-generated reflection_metadata block must still be present"
    );
}

#[test]
fn handle_link_error_missing_target_id() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_link", json!({"source_id": "x"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_promote_error_unknown_id() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_promote",
        json!({"id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_consolidate_error_missing_summary_keyword_tier() {
    // Keyword tier has no LLM, so `summary` is required.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Source admission precedes summary resolution (#3380).
    let ids: Vec<_> = ["a", "b"]
        .into_iter()
        .map(|title| {
            db::insert(
                &conn,
                &Memory {
                    id: uuid::Uuid::new_v4().to_string(),
                    title: title.into(),
                    content: "source observation".into(),
                    metadata: json!({"scope": "collective"}),
                    created_at: chrono::Utc::now().to_rfc3339(),
                    updated_at: chrono::Utc::now().to_rfc3339(),
                    ..Memory::default()
                },
            )
            .unwrap()
        })
        .collect();
    let req = make_tools_call("memory_consolidate", json!({"ids": ids, "title": "t"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("summary"));
}

#[test]
fn handle_capabilities_happy_returns_tier_struct() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_capabilities", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["tier"].is_string());
    assert!(val["features"].is_object());
}

/// v0.6.3.1 (capabilities schema v2 — P1 honesty patch).
/// Every new top-level block is present with the expected shape.
/// Dropped fields (`rule_summary`, `by_event`, `subscribers`,
/// `default_timeout_seconds`) must be absent from v2 output.
///
/// v0.7.0 A5: this test pins v2 explicitly via `accept="v2"` since
/// the default is now v3. v2 backward-compat is preserved
/// indefinitely; this test is the contract that proves it.
#[test]
fn mcp_capabilities_v2_schema_includes_all_blocks() {
    // v0.7.0 K3: serialize on the gate-mode atomic + clear any
    // sibling-test override so `permissions.mode` reflects the
    // documented `advisory` zero-state.
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::clear_permissions_mode_override_for_test();
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_capabilities", json!({"accept": "v2"}));
    let resp = invoke_handle_request(&conn, &req);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();

    assert_eq!(val["schema_version"], "2", "schema_version bumped to 2");

    // permissions block — `mode` flipped from "ask" to "advisory"
    // (P1 honesty patch: no enforcement gate exists pre-P4).
    assert!(val["permissions"].is_object(), "permissions block present");
    assert_eq!(val["permissions"]["mode"], "advisory");
    assert!(val["permissions"]["active_rules"].is_number());
    assert!(
        val["permissions"].get("rule_summary").is_none(),
        "v2 drops rule_summary (no per-rule serializer)"
    );
    // v0.6.3.1 (P4, audit G1): inheritance posture must be reported
    // as "enforced" so consumers can distinguish a fixed deployment
    // from a pre-fix one (which historically returned "display_only").
    assert_eq!(val["permissions"]["inheritance"], "enforced");

    // hooks block — `by_event` dropped (no event registry).
    assert!(val["hooks"].is_object(), "hooks block present");
    assert!(val["hooks"]["registered_count"].is_number());
    assert!(
        val["hooks"].get("by_event").is_none(),
        "v2 drops hooks.by_event (no event registry)"
    );

    // compaction block — #2400: shipped-feature shape (v0.8.0 #1749);
    // planned=false at the current package version, enabled reflects the
    // opt-in runtime state (unseeded default false here).
    assert!(val["compaction"].is_object(), "compaction block present");
    assert_eq!(val["compaction"]["planned"], false);
    assert_eq!(val["compaction"]["enabled"], false);
    assert_eq!(val["compaction"]["version"], env!("CARGO_PKG_VERSION"));
    assert!(val["compaction"].get("interval_minutes").is_none());
    assert!(val["compaction"].get("last_run_at").is_none());
    assert!(val["compaction"].get("last_run_stats").is_none());

    // approval block — `subscribers` and `default_timeout_seconds`
    // dropped (no subscription API, no sweeper).
    assert!(val["approval"].is_object(), "approval block present");
    assert!(val["approval"]["pending_requests"].is_number());
    assert!(
        val["approval"].get("subscribers").is_none(),
        "v2 drops approval.subscribers (no subscription API)"
    );
    assert!(
        val["approval"].get("default_timeout_seconds").is_none(),
        "v2 drops approval.default_timeout_seconds (no sweeper)"
    );

    // v0.7.0 #1324 — transcripts substrate shipped at v0.7.0
    // (zstd-3 BLOB store, memory_transcripts table,
    // memory_transcript_links join, replay_transcript_union,
    // memory_replay MCP tool, lifecycle sweep). Capability flag
    // reads `planned: false, enabled: false` at zero-state — no
    // rows in `memory_transcripts` yet. The MCP / HTTP overlay
    // flips `enabled: true` when a non-zero count is observed.
    assert!(val["transcripts"].is_object(), "transcripts block present");
    assert_eq!(val["transcripts"]["planned"], false);
    assert_eq!(val["transcripts"]["enabled"], false);
    assert_eq!(val["transcripts"]["version"], env!("CARGO_PKG_VERSION"));

    // memory_reflection: planned-feature object (was bool in v1).
    // v0.7.0 recursive-learning (issue #655) Tasks 1-6 shipped the
    // primitive, so the flag is `planned=false, enabled=true`.
    assert_eq!(val["features"]["memory_reflection"]["planned"], false);
    assert_eq!(val["features"]["memory_reflection"]["enabled"], true);

    // Live runtime overlays: keyword-tier daemon with no embedder
    // and no reranker → disabled / off.
    assert_eq!(val["features"]["recall_mode_active"], "disabled");
    assert_eq!(val["features"]["reranker_active"], "off");
}

/// v0.6.3.1 (P1 honesty patch). Default v2 response keeps the legacy
/// top-level keys (`tier`, `version`, `features`, `models`) so old
/// path-readers don't break, even though `memory_reflection` was
/// reshaped into an object.
#[test]
fn mcp_capabilities_v2_backwards_compatible() {
    // #7450 — `memory_capabilities` resolves the key dir, so it reads the
    // process-global `AI_MEMORY_KEY_DIR` the `handle_verify_*` tests
    // rebind; serialise with them.
    let _g = verify_key_env_guard()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_capabilities", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();

    // v1 top-level keys preserved at the same paths
    assert!(val["tier"].is_string(), "v1: tier preserved");
    assert!(val["version"].is_string(), "v1: version preserved");
    assert!(val["features"].is_object(), "v1: features preserved");
    assert!(val["models"].is_object(), "v1: models preserved");

    // Well-known v1 sub-fields still resolve.
    assert!(val["features"]["keyword_search"].is_boolean());
    assert!(val["features"]["semantic_search"].is_boolean());
    assert!(val["features"]["embedder_loaded"].is_boolean());
    assert!(val["models"]["embedding"].is_string());
    assert!(val["models"]["llm"].is_string());
    assert!(val["models"]["cross_encoder"].is_string());
}

/// P1 honesty patch: explicit `accept = "v1"` returns the legacy
/// shape (no `schema_version`, `memory_reflection` is a bool, no
/// v2-only blocks).
#[test]
fn mcp_capabilities_accept_v1_returns_legacy_shape() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_capabilities", json!({"accept": "v1"}));
    let resp = invoke_handle_request(&conn, &req);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();

    // Round-2 F13 — v1 wire shape now carries
    // `schema_version: "1"` so clients can negotiate wire-version.
    // The struct itself (`CapabilitiesV1`) still doesn't have the
    // field; the dispatcher injects it on the wire. This is the
    // F13 fix: clients need the discriminator to detect they're
    // looking at v1 vs an accidental v2.
    assert_eq!(
        val.get("schema_version").and_then(Value::as_str),
        Some("1"),
        "Round-2 F13 — v1 must carry schema_version on the wire"
    );
    // v2-only blocks are absent
    assert!(val.get("permissions").is_none());
    assert!(val.get("hooks").is_none());
    assert!(val.get("compaction").is_none());
    assert!(val.get("approval").is_none());
    assert!(val.get("transcripts").is_none());
    // v1 features.memory_reflection is a bool (not the v2 object)
    assert!(val["features"]["memory_reflection"].is_boolean());
    // v1 features carry no recall_mode_active / reranker_active
    assert!(val["features"].get("recall_mode_active").is_none());
    assert!(val["features"].get("reranker_active").is_none());
}

/// v0.6.3 (capabilities schema v2). `approval.pending_requests`
/// reflects the live `pending_actions` count — the one block that is
/// already wired through to a real subsystem instead of zero-state.
#[test]
fn mcp_capabilities_pending_requests_reflects_db() {
    // #7450 — same shared `AI_MEMORY_KEY_DIR` read as above.
    let _g = verify_key_env_guard()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Insert a pending action by hand (the queue path is exercised
    // elsewhere; here we only need the count to bump).
    let payload = serde_json::json!({"foo": "bar"}).to_string();
    conn.execute(
        "INSERT INTO pending_actions (id, action_type, memory_id, namespace,
            payload, requested_by, requested_at, status)
         VALUES ('p-1', 'store', NULL, 'global', ?1, 'agent-1',
            '2026-04-27T00:00:00Z', 'pending')",
        rusqlite::params![payload],
    )
    .unwrap();

    let req = make_tools_call("memory_capabilities", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();

    assert_eq!(
        val["approval"]["pending_requests"], 1,
        "pending_actions(status=pending) count surfaces live"
    );
}

#[test]
fn handle_subscribe_error_unregistered_agent() {
    // memory_subscribe refuses unregistered callers (#301 item 4).
    // R3-S1.HMAC (2026-05-13): supply secret so the registration
    // gate (not the HMAC gate) is what this test pins.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_subscribe",
        json!({"url": "https://example.com/hook", "secret": "mcp-sub-test-secret"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("not registered"));
}
