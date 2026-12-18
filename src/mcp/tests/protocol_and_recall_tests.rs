// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::models::{Memory, Tier};
use serde_json::json;

/// Test-only helper that mirrors the parse-then-dispatch portion of
/// `run_mcp_server`'s stdin loop for a single line. Returns:
/// - `Some(RpcResponse)` for any line that produces a response
///   (including parse errors and successful dispatches),
/// - `None` for lines that should not produce a response (blank
///   lines, valid notifications without an id).
///
/// This is the minimum factor-out needed to exercise the framing
/// branches that live inside `run_mcp_server` (parse error, blank
/// skip, notification skip) without spinning up real stdio.
pub(super) fn dispatch_line(conn: &rusqlite::Connection, line: &str) -> Option<RpcResponse> {
    if line.trim().is_empty() {
        return None;
    }
    let req: RpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            return Some(err_response(
                Value::Null,
                -32700,
                format!("parse error: {e}"),
            ));
        }
    };
    if req.id.is_none() || req.id == Some(Value::Null) {
        return None;
    }
    Some(invoke_handle_request(conn, &req))
}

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
fn handle_get_happy_returns_memory() {
    let _env = crate::identity::agent_id_env_unset_guard(); // #3475
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Insert a memory directly to know the id.
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "m9-get".into(),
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
    };
    let id = db::insert(&conn, &mem).unwrap();
    let req = make_tools_call("memory_get", json!({"id": id}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["title"], "t");
    assert_eq!(val["namespace"], "m9-get");
    assert!(val["links"].is_array());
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

// v0.7 H2 — when an active keypair is plumbed through to the
// memory_link MCP handler, the wire response reports
// attest_level = "self_signed" and the underlying row carries a
// 64-byte signature.
#[test]
fn handle_link_with_active_keypair_returns_self_signed() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mut ids = Vec::new();
    for tag in ["a", "b"] {
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: "h2-link".into(),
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
        };
        ids.push(db::insert(&conn, &mem).unwrap());
    }
    let req = make_tools_call(
        "memory_link",
        json!({"source_id": ids[0], "target_id": ids[1], "relation": "related_to"}),
    );

    // Drive handle_request directly so we can pass an active keypair.
    let kp = crate::identity::keypair::generate("alice").unwrap();
    let tier_config = FeatureTier::Keyword.config();
    let resolved_ttl = crate::config::ResolvedTtl::default();
    let resolved_scoring = crate::config::ResolvedScoring::default();
    let resp = handle_request(
        &conn,
        std::path::Path::new(":memory:"),
        &req,
        None,
        None,
        None,
        &tier_config,
        &crate::config::ResolvedModels::from_tier_preset(&tier_config),
        None,
        &resolved_ttl,
        &resolved_scoring,
        true,
        false,
        None,
        &crate::profile::Profile::full(),
        None,
        Some(&kp),
        None,
        None,           // federation_forward_url (#318)
        None,           // recall_scope (#518)
        None,           // atomise_handler (WT-1-C)
        None,           // atomise_queue (#2986)
        None,           // ingest_multistep_handler (Form 3 / #756)
        None,           // nag_watcher (#1389/#1398 L1)
        "test-session", // nag_session_id (#1389/#1398 L1)
    );
    assert!(resp.error.is_none(), "MCP error: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["linked"], true);
    assert_eq!(
        val["attest_level"], "self_signed",
        "active keypair path must surface self_signed"
    );

    // The signature column is now populated and 64 bytes.
    let sig: Option<Vec<u8>> = conn
        .query_row(
            "SELECT signature FROM memory_links \
             WHERE source_id = ?1 AND target_id = ?2",
            rusqlite::params![&ids[0], &ids[1]],
            |r| r.get(0),
        )
        .unwrap();
    let sig_bytes = sig.expect("signed link must persist a signature blob");
    assert_eq!(sig_bytes.len(), 64);
}

// Issue #815 — when an active keypair is plumbed through to the
// memory_reflect MCP handler, every reflects_on edge written
// inside the reflect transaction lands as attest_level =
// 'self_signed' with a 64-byte Ed25519 signature. Mirrors the
// `handle_link_with_active_keypair_returns_self_signed` shape
// above so the substrate's two write-paths-that-create-links
// (memory_link, memory_reflect) are pinned by parallel
// regression tests.
//
// Pre-#815 every reflects_on edge from memory_reflect landed
// as 'unsigned' because storage::reflect_with_hooks called
// `create_link` (the unsigned helper) regardless of whether
// the caller had loaded a daemon keypair. The fix routes
// through `create_link_signed` with the keypair threaded via
// ReflectHooks::active_keypair; this test pins that contract.
#[test]
fn handle_reflect_with_active_keypair_returns_signed_reflects_on_edges() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Three source observations the reflection will fan out to.
    // Three is the minimum interesting count: it pins that every
    // link in the loop gets signed, not just the first.
    let mut source_ids = Vec::new();
    for tag in ["src-a", "src-b", "src-c"] {
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: "issue-815-reflect".into(),
            title: tag.into(),
            content: format!("body for {tag}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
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
        };
        source_ids.push(db::insert(&conn, &mem).unwrap());
    }
    let req = make_tools_call(
        "memory_reflect",
        json!({
            "source_ids": source_ids,
            "title": "issue-815 reflect signing pin",
            "content": "reflects_on edges must come back self_signed",
            "namespace": "issue-815-reflect",
        }),
    );

    let kp = crate::identity::keypair::generate("alice").unwrap();
    let tier_config = FeatureTier::Keyword.config();
    let resolved_ttl = crate::config::ResolvedTtl::default();
    let resolved_scoring = crate::config::ResolvedScoring::default();
    let resp = handle_request(
        &conn,
        std::path::Path::new(":memory:"),
        &req,
        None,
        None,
        None,
        &tier_config,
        &crate::config::ResolvedModels::from_tier_preset(&tier_config),
        None,
        &resolved_ttl,
        &resolved_scoring,
        true,
        false,
        None,
        &crate::profile::Profile::full(),
        None,
        Some(&kp),
        None,
        None,           // federation_forward_url (#318)
        None,           // recall_scope (#518)
        None,           // atomise_handler (WT-1-C)
        None,           // atomise_queue (#2986)
        None,           // ingest_multistep_handler (Form 3 / #756)
        None,           // nag_watcher (#1389/#1398 L1)
        "test-session", // nag_session_id (#1389/#1398 L1)
    );
    assert!(resp.error.is_none(), "MCP error: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    let reflection_id = val["id"]
        .as_str()
        .expect("reflect response must carry the new memory id")
        .to_string();

    // Every reflects_on edge from this reflection must be signed
    // with a 64-byte Ed25519 signature, and the row's attest_level
    // must read 'self_signed'. We check all three edges so a
    // partial-fix regression (signs the first edge only) cannot
    // pass.
    let mut stmt = conn
        .prepare(
            "SELECT target_id, attest_level, signature \
             FROM memory_links \
             WHERE source_id = ?1 AND relation = 'reflects_on' \
             ORDER BY created_at",
        )
        .unwrap();
    let rows: Vec<(String, String, Option<Vec<u8>>)> = stmt
        .query_map(rusqlite::params![&reflection_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<Vec<u8>>>(2)?,
            ))
        })
        .unwrap()
        .map(std::result::Result::unwrap)
        .collect();
    assert_eq!(
        rows.len(),
        source_ids.len(),
        "expected one reflects_on edge per source; got {rows:?}"
    );
    for (target_id, attest_level, signature) in &rows {
        assert_eq!(
            attest_level, "self_signed",
            "reflects_on edge to {target_id} must surface self_signed (got {attest_level})"
        );
        let sig_bytes = signature.as_ref().unwrap_or_else(|| {
            panic!("reflects_on edge to {target_id} must persist a signature blob")
        });
        assert_eq!(
            sig_bytes.len(),
            64,
            "reflects_on edge to {target_id} signature must be 64 bytes (got {})",
            sig_bytes.len()
        );
    }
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

// ------------------------------------------------------------------
// JSON-RPC framing — drives `dispatch_line` and `handle_request`.
// ------------------------------------------------------------------

#[test]
fn test_jsonrpc_handles_well_formed_request() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let line = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let resp = dispatch_line(&conn, line).expect("expected response");
    assert!(resp.error.is_none());
    let result = resp.result.unwrap();
    assert!(result["tools"].is_array());
}

#[test]
fn test_jsonrpc_handles_malformed_json() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Garbage on a single line.
    let resp = dispatch_line(&conn, "this is not json at all").expect("expected response");
    let err = resp.error.unwrap();
    assert_eq!(err.code, -32700);
    assert!(err.message.contains("parse error"));
    // Spec: id MUST be Null for parse errors.
    assert_eq!(resp.id, Value::Null);
}

#[test]
fn test_jsonrpc_handles_truncated_request() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Incomplete JSON object — serde_json must reject.
    let resp =
        dispatch_line(&conn, r#"{"jsonrpc":"2.0","id":1,"method":"#).expect("expected response");
    let err = resp.error.unwrap();
    assert_eq!(err.code, -32700);
}

#[test]
fn test_jsonrpc_handles_two_requests_per_line() {
    // The MCP framing is line-delimited JSON: one request per line.
    // If a peer accidentally pastes two JSON objects on one line
    // (`{...}{...}`), serde_json::from_str must reject as parse
    // error rather than silently process the first.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let line = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"} {"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    let resp = dispatch_line(&conn, line).expect("expected response");
    let err = resp.error.unwrap();
    assert_eq!(err.code, -32700);
}

#[test]
fn test_jsonrpc_handles_blank_line() {
    // Blank lines are skipped (no response).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    assert!(dispatch_line(&conn, "").is_none());
    assert!(dispatch_line(&conn, "   \t  ").is_none());
}

#[test]
fn test_jsonrpc_handles_notification_no_response() {
    // Requests without an `id` are JSON-RPC notifications — no
    // response should be emitted per spec.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let line = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    assert!(dispatch_line(&conn, line).is_none());
    // Explicit id:null is also a notification.
    let line_null = r#"{"jsonrpc":"2.0","id":null,"method":"notifications/initialized"}"#;
    assert!(dispatch_line(&conn, line_null).is_none());
}

#[test]
fn test_jsonrpc_handles_method_not_found() {
    // Unknown JSON-RPC method must return -32601.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(7)),
        method: "no/such/method".into(),
        params: json!({}),
    };
    let resp = invoke_handle_request(&conn, &req);
    let err = resp.error.unwrap();
    assert_eq!(err.code, -32601);
    assert!(err.message.contains("method not found"));
}

#[test]
fn test_jsonrpc_handles_invalid_params() {
    // tools/call with a missing tool name must surface -32602.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(8)),
        method: "tools/call".into(),
        params: json!({"arguments": {}}),
    };
    let resp = invoke_handle_request(&conn, &req);
    let err = resp.error.unwrap();
    assert_eq!(err.code, -32602);
}

/// #3204 item 4 — a PRESENT-but-non-object `arguments` is a protocol
/// violation, not "no arguments". Coercing it to `{}` ran the tool with
/// every argument absent (a destructive tool took its unscoped defaults).
#[test]
fn tools_call_non_object_arguments_is_minus_32602_3204() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    for arguments in [
        json!("namespace=acme"),
        json!(["namespace", "acme"]),
        json!(1),
        json!(true),
    ] {
        let req = RpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "tools/call".into(),
            params: json!({ "name": "memory_list", "arguments": arguments }),
        };
        let resp = invoke_handle_request(&conn, &req);
        let err = resp.error.expect("non-object arguments must be -32602");
        assert_eq!(err.code, jsonrpc::INVALID_PARAMS, "{arguments}");
        assert!(err.message.contains("JSON object"), "got: {}", err.message);
    }
}

/// #3204 item 4 — an ABSENT `arguments` still means "no arguments".
#[test]
fn tools_call_absent_arguments_means_empty_object_3204() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(1)),
        method: "tools/call".into(),
        params: json!({ "name": "memory_list" }),
    };
    let resp = invoke_handle_request(&conn, &req);
    assert!(
        resp.error.is_none(),
        "absent arguments must still dispatch; got {:?}",
        resp.error
    );
}

/// #3204 item 4 — a reserved sentinel must not stamp the audit actor.
#[test]
fn resolve_mcp_agent_id_rejects_reserved_sentinel_3204() {
    // #3393 — the synthesized fallback is the canonical durable
    // `ai:<client>@<hostname>` derivation, never the raw `ai:<client>`.
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let forged = resolve_mcp_agent_id(&json!({"agent_id": "daemon"}), Some("claude"));
    assert!(
        forged.starts_with("ai:claude@"),
        "reserved sentinel must fall through to the synthesized client id: {forged}"
    );
    crate::validate::validate_agent_id(&forged).expect("synthesized id is valid");
    let ok = resolve_mcp_agent_id(&json!({"agent_id": "alice"}), None);
    assert_eq!(ok, "alice");
    let newline = resolve_mcp_agent_id(&json!({"agent_id": "a\nb"}), Some("claude"));
    assert!(newline.starts_with("ai:claude@"), "{newline}");
}

/// #3393 — a client name the id grammar forbids never reaches the audit
/// actor raw (control characters were a log-injection vector, #3204).
#[test]
fn resolve_mcp_agent_id_never_stamps_raw_client_name_3393() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let actor = resolve_mcp_agent_id(&json!({}), Some("bad name\nwith newline"));
    assert!(!actor.contains('\n') && !actor.contains(' '), "{actor}");
    crate::validate::validate_agent_id(&actor).expect("actor is a valid id");
    let env = crate::identity::test_agent_id::AgentIdOverride::set("ai:env-owner");
    let actor = resolve_mcp_agent_id(&json!({}), Some("claude"));
    assert_eq!(actor, "ai:env-owner", "the configured identity wins");
    drop(env);
}

#[test]
fn test_jsonrpc_handles_unknown_tool_returns_minus_32601() {
    // Ultrareview #349: unknown tool = method-not-found, not isError.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_does_not_exist", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    let err = resp.error.unwrap();
    assert_eq!(err.code, -32601);
    assert!(err.message.contains("memory_does_not_exist"));
}

/// #1254 (MED, 2026-05-25) — regression: by default a `tools/call`
/// against a tool that exists in a higher-profile family returns a
/// uniform `"unknown tool: <name>"` error from a lower-profile
/// client. Pre-#1254 the daemon leaked the family name + a
/// "Restart with --profile <name>" hint, which an untrusted
/// lower-profile client could walk to enumerate the higher-profile
/// surface (e.g. probe for admin tool names from a core profile).
///
/// Operators opt back into the helpful hint via the new
/// `McpConfig.profile_hint_in_errors = true` knob for single-tenant
/// dev posture where every caller sees the full surface anyway.
#[test]
fn issue_1254_tool_name_leak_gated_behind_profile_hint_in_errors() {
    use crate::config::McpConfig;
    let tier_config = FeatureTier::Keyword.config();
    let resolved_ttl = crate::config::ResolvedTtl::default();
    let resolved_scoring = crate::config::ResolvedScoring::default();
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();

    // `memory_atomise` lives in `Family::Power` — it is registered
    // under `--profile full` and `--profile power`, NOT under the
    // default `--profile core`. The pre-#1254 leak was: a
    // `--profile core` client could call `memory_atomise` and the
    // refusal text named the family + advised `--profile power`
    // / `--profile core,power` to load it. That string leaks the
    // higher-profile tool name + family membership to a probing
    // client.
    let core_profile = crate::profile::Profile::core();
    assert!(
        !core_profile.loads("memory_atomise"),
        "test sentinel: memory_atomise must not be loaded under --profile core; \
         pick a different higher-profile tool if this changes"
    );
    let req = make_tools_call("memory_atomise", json!({}));

    // ---- Default posture (profile_hint_in_errors absent) ----
    // No McpConfig at all — same as a daemon booted without a
    // `[mcp]` block.
    let resp_default = handle_request(
        &conn,
        std::path::Path::new(":memory:"),
        &req,
        None,
        None,
        None,
        &tier_config,
        &crate::config::ResolvedModels::from_tier_preset(&tier_config),
        None,
        &resolved_ttl,
        &resolved_scoring,
        true,
        false,
        None,
        &core_profile,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,           // atomise_queue (#2986)
        None,           // nag_watcher (#1389/#1398 L1)
        "test-session", // nag_session_id (#1389/#1398 L1)
    );
    let err_default = resp_default
        .error
        .expect("tools/call against a non-loaded tool must error");
    assert_eq!(
        err_default.code, -32601,
        "method-not-found code unchanged across the hint posture"
    );
    // The default-secure message must be the uniform shape.
    assert!(
        err_default.message.starts_with("unknown tool: "),
        "#1254: default posture must return a uniform 'unknown tool: <name>' \
         error regardless of family membership; got: {}",
        err_default.message
    );
    assert!(
        err_default.message.contains("memory_atomise"),
        "the refused tool name is fine — the leak was the FAMILY name, not the \
         tool name (the client supplied that); got: {}",
        err_default.message
    );
    // The pre-#1254 leak fingerprint MUST be absent.
    assert!(
        !err_default.message.contains("family"),
        "#1254: default posture must NOT leak family membership; got: {}",
        err_default.message
    );
    assert!(
        !err_default.message.contains("--profile"),
        "#1254: default posture must NOT advise which profile would load the tool; got: {}",
        err_default.message
    );

    // ---- Opt-in dev posture (profile_hint_in_errors = true) ----
    let cfg_with_hint = McpConfig {
        profile_hint_in_errors: true,
        ..McpConfig::default()
    };
    let resp_hint = handle_request(
        &conn,
        std::path::Path::new(":memory:"),
        &req,
        None,
        None,
        None,
        &tier_config,
        &crate::config::ResolvedModels::from_tier_preset(&tier_config),
        None,
        &resolved_ttl,
        &resolved_scoring,
        true,
        false,
        None,
        &core_profile,
        Some(&cfg_with_hint),
        None,
        None,
        None,
        None,
        None,
        None,
        None,           // atomise_queue (#2986)
        None,           // nag_watcher (#1389/#1398 L1)
        "test-session", // nag_session_id (#1389/#1398 L1)
    );
    let err_hint = resp_hint
        .error
        .expect("hint-enabled tools/call must still error on non-loaded tool");
    assert_eq!(err_hint.code, -32601);
    // Hint-enabled message restores the family-membership advisory
    // so the operator-debug posture still works.
    assert!(
        err_hint.message.contains("family"),
        "#1254: profile_hint_in_errors=true must surface the family hint; \
         got: {}",
        err_hint.message
    );
    assert!(
        err_hint.message.contains("--profile"),
        "#1254: profile_hint_in_errors=true must advise the operator on \
         how to load the tool; got: {}",
        err_hint.message
    );
}

#[test]
fn test_jsonrpc_rejects_wrong_version() {
    // jsonrpc field must be exactly "2.0" — anything else = -32600.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "1.0".into(),
        id: Some(json!(1)),
        method: "tools/list".into(),
        params: json!({}),
    };
    let resp = invoke_handle_request(&conn, &req);
    let err = resp.error.unwrap();
    assert_eq!(err.code, -32600);
}

#[test]
fn test_jsonrpc_handles_initialize() {
    // Initialize handshake returns serverInfo + protocolVersion.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(1)),
        method: "initialize".into(),
        params: json!({"clientInfo": {"name": "test-client"}}),
    };
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let result = resp.result.unwrap();
    // No `protocolVersion` requested: the newest supported (#6157).
    assert_eq!(
        result["protocolVersion"],
        jsonrpc::SUPPORTED_PROTOCOL_REVISIONS[0]
    );
    assert_eq!(result["serverInfo"]["name"], "ai-memory");
}

/// #1868 (B7-STREAM) — the `initialize` response advertises `tools` +
/// `prompts` capabilities ONLY, with NO progress/streaming capability: MCP
/// tool responses are single-terminal today (§ the doc at
/// `METHOD_INITIALIZE`). This is an observable drift-guard — a future
/// `notifications/progress` streaming impl (#2076) would add a progress
/// capability here, deliberately flipping this test.
#[test]
fn initialize_advertises_no_streaming_capability_1868() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(1)),
        method: "initialize".into(),
        params: json!({"clientInfo": {"name": "test-client"}}),
    };
    let resp = invoke_handle_request(&conn, &req);
    let caps = resp.result.unwrap()["capabilities"].clone();
    let keys: std::collections::BTreeSet<String> = caps
        .as_object()
        .expect("capabilities is an object")
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        keys,
        ["prompts", "tools"]
            .iter()
            .map(ToString::to_string)
            .collect(),
        "MCP advertises tools+prompts ONLY — no progress/streaming capability \
         at v1.0.0 (streaming is deferred to #2076); got {keys:?}"
    );
    // Explicitly: no progress/streaming/logging capability is advertised.
    for absent in ["progress", "streaming", "logging", "experimental"] {
        assert!(
            caps.get(absent).is_none(),
            "no `{absent}` capability should be advertised at v1.0.0"
        );
    }
}

// ------------------------------------------------------------------
// auto_register_path_hierarchy — exercises the bail-out branches.
//
// The function only mutates rows whose `parent_namespace IS NULL`,
// walking from `cwd().parent()` up to the home directory. The
// working directory in `cargo test` is the crate root, which
// typically lives under `home`, so the walk runs but finds no
// matching parent (no namespace_meta row for any ancestor dir
// name). Tests below cover: (1) no-op when an explicit parent is
// already set, (2) no-op when the namespace has no row, (3) safe
// call with an empty-string namespace, (4) idempotency.
// ------------------------------------------------------------------

#[test]
fn test_auto_register_creates_top_level_namespace() {
    // With no namespace_meta row at all, the walk finds nothing
    // and the table stays empty (silent no-op, never panics).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    super::auto_register_path_hierarchy(&conn, "m9-top");
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM namespace_meta", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn test_auto_register_creates_nested_hierarchy() {
    // Pre-seed a row for "repo/team/sub" with parent NULL. The walk
    // looks for any ancestor *directory name* that has a standard;
    // since none of the test-runner's cwd ancestors will collide
    // with synthetic namespace names, the row's parent stays NULL.
    // The contract tested is: function tolerates nested-form inputs
    // without panicking and never overwrites a row whose parent is
    // already set.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Insert a synthetic standard for "m9-parent" so the walk *could*
    // match if cwd happened to be inside a "m9-parent" dir; in
    // practice it won't, so the row's parent stays NULL.
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "m9-parent".into(),
        title: "parent standard".into(),
        content: "...".into(),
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
    };
    let std_id = db::insert(&conn, &mem).unwrap();
    db::set_namespace_standard(&conn, "m9-parent", &std_id, None).unwrap();
    // Seed a child row with parent NULL.
    let child_mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "repo/team/sub".into(),
        title: "child".into(),
        content: "...".into(),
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
    };
    let child_id = db::insert(&conn, &child_mem).unwrap();
    db::set_namespace_standard(&conn, "repo/team/sub", &child_id, None).unwrap();
    // Run the walk — must not panic, must not corrupt rows.
    super::auto_register_path_hierarchy(&conn, "repo/team/sub");
    // The seeded standard is still readable.
    let id = db::get_namespace_standard(&conn, "repo/team/sub")
        .unwrap()
        .unwrap();
    assert_eq!(id, child_id);
}

#[test]
fn test_auto_register_idempotent() {
    // Calling twice must not corrupt state — even when no match is
    // found, the second call observes the same DB.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    super::auto_register_path_hierarchy(&conn, "m9-idem");
    super::auto_register_path_hierarchy(&conn, "m9-idem");
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM namespace_meta", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn test_auto_register_handles_empty_string_or_root() {
    // Empty / root-y inputs must not panic. The walk is a pure
    // observer when the namespace_meta row is absent.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    super::auto_register_path_hierarchy(&conn, "");
    super::auto_register_path_hierarchy(&conn, "/");
    super::auto_register_path_hierarchy(&conn, "*");
    // Still no rows, no crash.
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM namespace_meta", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn test_auto_register_skips_when_explicit_parent_set() {
    // Early-return path: if `get_namespace_parent` already returns
    // Some, the walk is skipped entirely. We verify by calling the
    // function and asserting that the explicit parent is preserved.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Seed two memories so we can register parent and child.
    let parent_mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "m9-explicit-parent".into(),
        title: "p".into(),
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
    };
    let parent_id = db::insert(&conn, &parent_mem).unwrap();
    db::set_namespace_standard(&conn, "m9-explicit-parent", &parent_id, None).unwrap();

    let child_mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "m9-explicit-child".into(),
        title: "c".into(),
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
    };
    let child_id = db::insert(&conn, &child_mem).unwrap();
    db::set_namespace_standard(
        &conn,
        "m9-explicit-child",
        &child_id,
        Some("m9-explicit-parent"),
    )
    .unwrap();

    // Pre-condition: parent is set.
    assert_eq!(
        db::get_namespace_parent(&conn, "m9-explicit-child"),
        Some("m9-explicit-parent".to_string())
    );
    super::auto_register_path_hierarchy(&conn, "m9-explicit-child");
    // Post-condition: parent unchanged.
    assert_eq!(
        db::get_namespace_parent(&conn, "m9-explicit-child"),
        Some("m9-explicit-parent".to_string())
    );
}

// ------------------------------------------------------------------
// inject_namespace_standard — coverage for the four shape branches.
// ------------------------------------------------------------------
