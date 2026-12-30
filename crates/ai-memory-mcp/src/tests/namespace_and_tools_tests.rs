// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::models::{Memory, Tier};
use serde_json::json;

mod agent_namespace_and_lifecycle;
mod archive_kg_and_session;
mod entity_and_graph_tools;

pub(super) fn make_recall_response(memories: Vec<Value>) -> Value {
    let count = memories.len();
    json!({
        "memories": memories,
        "count": count,
        "mode": "keyword",
    })
}

pub(super) fn seed_namespace_standard(
    conn: &rusqlite::Connection,
    namespace: &str,
    title: &str,
) -> String {
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: namespace.into(),
        title: title.into(),
        content: "policy text".into(),
        tags: vec!["_standard".into()],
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
    let id = db::insert(conn, &mem).unwrap();
    db::set_namespace_standard(conn, namespace, &id, None).unwrap();
    id
}

#[test]
fn test_inject_namespace_standard_attaches_when_present() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let std_id = seed_namespace_standard(&conn, "m9-inject-attach", "S");
    let mut resp = make_recall_response(vec![]);
    super::inject_namespace_standard(&conn, Some("m9-inject-attach"), None, &mut resp);
    assert!(resp["standard"].is_object(), "expected attached standard");
    assert_eq!(resp["standard"]["id"].as_str().unwrap(), std_id);
}

#[test]
fn inject_namespace_standard_skips_non_live_standard_2544() {
    // #2544 (CB-15) — a bound standard must be LIVE to govern. Pre-fix
    // `lookup_namespace_standard` resolved the bound memory via a bare
    // `db::get` with NO lifecycle/expiry predicate, so a tombstoned /
    // quarantined / expired standard was served as the governing
    // namespace standard into every recall / session_start. Assert the
    // fail-closed lifecycle allow-list + expiry guard now suppress it.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();

    // Control — a live (Open, unexpired) standard IS served.
    seed_namespace_standard(&conn, "ns2544-live", "S-live");
    let mut live = make_recall_response(vec![]);
    super::inject_namespace_standard(&conn, Some("ns2544-live"), None, &mut live);
    assert!(live["standard"].is_object(), "live standard must be served");

    // Tombstoned standard — bound, but excluded by the lifecycle
    // allow-list (would have matched a bare `db::get` pre-fix).
    let tomb_id = seed_namespace_standard(&conn, "ns2544-tomb", "S-tomb");
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'tombstoned' WHERE id = ?1",
        [&tomb_id],
    )
    .unwrap();
    let mut tomb = make_recall_response(vec![]);
    super::inject_namespace_standard(&conn, Some("ns2544-tomb"), None, &mut tomb);
    assert!(
        tomb.get("standard").is_none() && tomb.get("standards").is_none(),
        "#2544: a tombstoned standard must not be served; got {tomb}"
    );

    // Expired standard — bound, but past its `expires_at`.
    let exp_id = seed_namespace_standard(&conn, "ns2544-exp", "S-exp");
    let past = (chrono::Utc::now() - chrono::Duration::seconds(60)).to_rfc3339();
    conn.execute(
        "UPDATE memories SET expires_at = ?1 WHERE id = ?2",
        rusqlite::params![past, exp_id],
    )
    .unwrap();
    let mut exp = make_recall_response(vec![]);
    super::inject_namespace_standard(&conn, Some("ns2544-exp"), None, &mut exp);
    assert!(
        exp.get("standard").is_none() && exp.get("standards").is_none(),
        "#2544: an expired standard must not be served; got {exp}"
    );
}

#[test]
fn test_inject_namespace_standard_skips_when_absent() {
    // No standard set anywhere → response is unchanged (no
    // `standard` / `standards` field added).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mut resp = make_recall_response(vec![]);
    let before = resp.clone();
    super::inject_namespace_standard(&conn, Some("m9-inject-empty"), None, &mut resp);
    assert_eq!(resp, before);
    assert!(resp.get("standard").is_none());
    assert!(resp.get("standards").is_none());
}

#[test]
fn test_inject_namespace_standard_top_of_recall_response() {
    // v1.0.0 #2537 (5-agent vote `4d3ea1c5`, sub-decision H2-b) — the
    // standard's own memory is NO LONGER filtered out of `memories`.
    // Pre-fix this function ran `memories.retain(...)` + rewrote
    // `response["count"]`, so whoever controlled a namespace's binding
    // controlled which row left the results array for EVERY caller
    // recalling that namespace — silently, with the count adjusted so
    // nothing looked missing. `count` is now the TRUE match count and
    // the row the caller matched stays where the caller asked for it.
    // The standard body is still surfaced under `standard`; the only
    // cost is one duplicated row in the exact case where the caller's
    // own query matched the policy.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let std_id = seed_namespace_standard(&conn, "m9-inject-dedup", "S");
    // Pretend recall returned the standard as one of its hits.
    let dup = json!({"id": std_id, "title": "S", "content": "policy text"});
    let other = json!({"id": "other-id", "title": "noise", "content": "x"});
    let mut resp = make_recall_response(vec![dup.clone(), other.clone()]);
    super::inject_namespace_standard(&conn, Some("m9-inject-dedup"), None, &mut resp);
    assert_eq!(resp["standard"]["id"].as_str().unwrap(), std_id);
    let memories = resp["memories"].as_array().unwrap();
    assert_eq!(memories.len(), 2, "#2537 H2-b: no row is retained out");
    assert_eq!(memories[0]["id"], std_id);
    assert_eq!(memories[1]["id"], "other-id");
    assert_eq!(
        resp["count"], 2,
        "#2537 H2-b: count is the true match count"
    );
}

#[test]
fn test_inject_namespace_standard_preserves_other_response_fields() {
    // Mode / count / unrelated fields must survive injection.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    seed_namespace_standard(&conn, "m9-inject-preserve", "S");
    let mut resp = json!({
        "memories": [],
        "count": 0,
        "mode": "hybrid",
        "diagnostics": {"latency_ms": 42},
    });
    super::inject_namespace_standard(&conn, Some("m9-inject-preserve"), None, &mut resp);
    assert_eq!(resp["mode"], "hybrid");
    assert_eq!(resp["diagnostics"]["latency_ms"], 42);
    assert!(resp["standard"].is_object());
}

#[test]
fn test_inject_namespace_standard_no_namespace_uses_global() {
    // When `namespace` is None, only the global "*" standard is
    // consulted. We seed "*" and assert it's attached.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    seed_namespace_standard(&conn, "*", "global standard");
    let mut resp = make_recall_response(vec![]);
    super::inject_namespace_standard(&conn, None, None, &mut resp);
    assert_eq!(resp["standard"]["title"], "global standard");
}

#[test]
fn test_inject_namespace_standard_multiple_levels_emits_array() {
    // When more than one standard applies (global + namespace),
    // the response gets a `standards` array, not a single
    // `standard` object.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    seed_namespace_standard(&conn, "*", "GLOBAL");
    seed_namespace_standard(&conn, "m9-multi", "LOCAL");
    let mut resp = make_recall_response(vec![]);
    super::inject_namespace_standard(&conn, Some("m9-multi"), None, &mut resp);
    assert!(resp["standards"].is_array());
    let arr = resp["standards"].as_array().unwrap();
    assert_eq!(arr.len(), 2);
    // Order: global ("*") first, then namespace-specific.
    assert_eq!(arr[0]["title"], "GLOBAL");
    assert_eq!(arr[1]["title"], "LOCAL");
    assert!(resp.get("standard").is_none());
}

// =====================================================================
// W12 / Closer W12-A — mcp.rs deeper sweep
//
// M9 covered the first 40 tests. W12-A targets the residual ~750
// uncovered lines with focus on:
//   1) Less-common tool handlers (archive_*, kg_*, agent_*, notify,
//      inbox, namespace_*, pending_*, gc, session_start)
//   2) Per-handler error branches not hit by the smoke matrix's "drop
//      one required arg" pass — invalid argument shape, validation
//      failures, "not found" lookups
//   3) JSON-RPC framing edge cases beyond M9's six (nested method
//      strings, unicode, empty params, prompts/list, prompts/get
//      errors, ping)
//   4) Helper-fn coverage holes — `inject_namespace_standard` shape
//      branches, `auto_register_path_hierarchy` walk variants
//
// All tests use the test-only `invoke_handle_request` helper from
// M9 to avoid repeating the 13-arg call site.
// =====================================================================

/// #3356 configured this envelope-shape test's caller by INSTALLING
/// `AI_MEMORY_AGENT_ID=test-bot` process-wide, which #3475 showed makes
/// every concurrent lib test resolve a foreign identity. The envelope is
/// the subject here, so it now asserts against the DEFAULT fail-closed
/// posture's own derived owner instead — no env install.
#[test]
fn handle_inbox_returns_empty_for_unregistered_caller() {
    let _env = crate::identity::agent_id_env_unset_guard(); // #3475
    let owner = crate::identity::resolve_agent_id(None, None).unwrap();
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_inbox", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["agent_id"], owner);
    assert!(val["namespace"].as_str().unwrap().starts_with("_inbox/"));
    assert_eq!(val["count"], 0);
}

/// #4400 — the MCP dispatch fence never hands the caller the database
/// text behind a record-stop refusal. An unreadable audit chain makes the
/// gate refuse fail-closed (#3877) with `RecordStopIndeterminate`, whose
/// `reason` is the read error's text; the RPC error must carry our own
/// sentence and none of that text. Red if the fence renders
/// `e.to_string()` again. A file-backed DB gives the gate a key no other
/// test has cached.
#[test]
fn the_mcp_record_stop_fence_never_renders_database_text_4400() {
    let dir = tempfile::tempdir().expect("tempdir");
    let conn = db::open(&dir.path().join("fence-4400.db")).unwrap();
    conn.execute(
        "ALTER TABLE signed_events RENAME TO signed_events_4400_hidden",
        [],
    )
    .expect("make the record-stop read fail");
    let resp = invoke_handle_request(
        &conn,
        &make_tools_call(
            "memory_store",
            json!({"title": "t4400-fence", "content": "unreadable chain"}),
        ),
    );
    let err = resp.error.expect("the write is refused fail-closed");
    // The gate's `reason` is the read error's text; the caller gets our
    // own sentence, exactly, and none of that reason.
    let ours = crate::storage::record_stop::caller_message(
        &crate::storage::StorageError::RecordStopIndeterminate {
            reason: String::new(),
        },
    );
    assert!(
        !err.message.contains("read_state_sqlite"),
        "no database text reaches the caller: {}",
        err.message
    );
    assert_eq!(err.message, ours, "the refusal is our own sentence");
}

/// Same #3475 treatment as its sibling above.
#[test]
fn handle_inbox_with_unread_only_filter() {
    let _env = crate::identity::agent_id_env_unset_guard(); // #3475
    let req = make_tools_call("memory_inbox", json!({"unread_only": true, "limit": 10}));
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["unread_only"], true);
}

// ------------------------------------------------------------------
// JSON-RPC framing — additional edge cases beyond M9's six.
// ------------------------------------------------------------------

#[test]
fn test_jsonrpc_handles_ping() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(1)),
        method: "ping".into(),
        params: json!({}),
    };
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn test_jsonrpc_handles_notifications_initialized() {
    // The client→server "I'm ready" notification — handler returns
    // the same empty body as ping.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(2)),
        method: "notifications/initialized".into(),
        params: json!({}),
    };
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn test_jsonrpc_prompts_list_returns_array() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(3)),
        method: "prompts/list".into(),
        params: json!({}),
    };
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let result = resp.result.unwrap();
    assert!(result["prompts"].is_array());
}

#[test]
fn test_jsonrpc_prompts_get_known_name_returns_messages() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(4)),
        method: "prompts/get".into(),
        params: json!({"name": "recall-first"}),
    };
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let result = resp.result.unwrap();
    assert!(result["messages"].is_array());
}

#[test]
fn test_jsonrpc_prompts_get_with_namespace_arg_includes_hint() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(5)),
        method: "prompts/get".into(),
        params: json!({"name": "recall-first", "arguments": {"namespace": "w12-test"}}),
    };
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let result = resp.result.unwrap();
    let text = result["messages"][0]["content"]["text"].as_str().unwrap();
    assert!(text.contains("w12-test"));
}

#[test]
fn test_jsonrpc_prompts_get_unknown_name_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(6)),
        method: "prompts/get".into(),
        params: json!({"name": "no-such-prompt"}),
    };
    let resp = invoke_handle_request(&conn, &req);
    let err = resp.error.unwrap();
    assert_eq!(err.code, -32602);
}

#[test]
fn test_jsonrpc_prompts_get_missing_name_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(7)),
        method: "prompts/get".into(),
        params: json!({}),
    };
    let resp = invoke_handle_request(&conn, &req);
    let err = resp.error.unwrap();
    assert_eq!(err.code, -32602);
}

#[test]
fn test_jsonrpc_prompts_get_memory_workflow() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(8)),
        method: "prompts/get".into(),
        params: json!({"name": "memory-workflow"}),
    };
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let result = resp.result.unwrap();
    assert!(result["messages"].is_array());
}

#[test]
fn test_jsonrpc_tools_call_empty_tool_name_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(9)),
        method: "tools/call".into(),
        params: json!({"name": ""}),
    };
    let resp = invoke_handle_request(&conn, &req);
    let err = resp.error.unwrap();
    assert_eq!(err.code, -32602);
}

#[test]
fn test_jsonrpc_tools_call_arguments_not_object_uses_empty() {
    // arguments=null is replaced with an empty object before dispatch.
    // Combined with a tool that has no required args, this path
    // exercises the `is_object()` false branch of the arguments
    // resolution.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(json!(10)),
        method: "tools/call".into(),
        params: json!({"name": "memory_capabilities", "arguments": null}),
    };
    let resp = invoke_handle_request(&conn, &req);
    // Capabilities accepts no args; with empty defaults it succeeds.
    assert!(resp.error.is_none());
}

#[test]
fn test_jsonrpc_tools_call_unicode_in_args() {
    // Unicode strings round-trip through serde_json without issue —
    // verifies the dispatch path doesn't choke on non-ASCII args.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_store",
        json!({"title": "тест", "content": "日本語 ✨", "namespace": "w12-unicode"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn test_jsonrpc_dispatch_line_with_id_zero_treated_as_request() {
    // id=0 is a valid JSON-RPC id (numeric, non-null). Must NOT be
    // treated as a notification.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let line = r#"{"jsonrpc":"2.0","id":0,"method":"tools/list"}"#;
    let resp = dispatch_line(&conn, line);
    assert!(resp.is_some());
}

#[test]
fn test_jsonrpc_dispatch_line_string_id_passes_through() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let line = r#"{"jsonrpc":"2.0","id":"call-abc","method":"tools/list"}"#;
    let resp = dispatch_line(&conn, line).expect("expected response");
    assert_eq!(resp.id, json!("call-abc"));
}

// ------------------------------------------------------------------
// Helper-fn coverage — build_namespace_chain branches.
// ------------------------------------------------------------------

#[test]
fn test_build_namespace_chain_global_only() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let chain = super::build_namespace_chain(&conn, "*");
    assert_eq!(chain, vec!["*".to_string()]);
}

#[test]
fn test_build_namespace_chain_simple_namespace() {
    // A flat namespace produces ["*", "ns"].
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let chain = super::build_namespace_chain(&conn, "w12-flat");
    assert!(chain.contains(&"*".to_string()));
    assert!(chain.contains(&"w12-flat".to_string()));
}

#[test]
fn test_build_namespace_chain_nested_yields_ancestors() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let chain = super::build_namespace_chain(&conn, "a/b/c");
    // Must contain "*" and the full chain top-down.
    assert_eq!(chain.first().unwrap(), "*");
    assert!(chain.contains(&"a/b/c".to_string()));
    // Top-down order: a precedes a/b precedes a/b/c.
    let pos_a = chain.iter().position(|s| s == "a").unwrap();
    let pos_ab = chain.iter().position(|s| s == "a/b").unwrap();
    let pos_abc = chain.iter().position(|s| s == "a/b/c").unwrap();
    assert!(pos_a < pos_ab && pos_ab < pos_abc);
}

#[test]
fn test_build_namespace_chain_with_explicit_parent() {
    // Seeding an explicit `parent_namespace` row should prepend that
    // ancestor before the /-derived chain.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Insert a row in namespace_meta so the explicit-parent walk
    // has something to traverse. Use db helpers when possible.
    let parent_mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-explicit-grand".into(),
        title: "g".into(),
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
    let pid = db::insert(&conn, &parent_mem).unwrap();
    db::set_namespace_standard(&conn, "w12-explicit-grand", &pid, None).unwrap();

    let mut child_mem = parent_mem.clone();
    child_mem.id = uuid::Uuid::new_v4().to_string();
    child_mem.namespace = "w12-explicit-leaf".into();
    let cid = db::insert(&conn, &child_mem).unwrap();
    db::set_namespace_standard(&conn, "w12-explicit-leaf", &cid, Some("w12-explicit-grand"))
        .unwrap();

    let chain = super::build_namespace_chain(&conn, "w12-explicit-leaf");
    // Explicit-parent walk should include the grandparent.
    assert!(chain.contains(&"w12-explicit-grand".to_string()));
    assert!(chain.contains(&"w12-explicit-leaf".to_string()));
}

// ------------------------------------------------------------------
// extract_governance — surface the metadata.governance branch.
// ------------------------------------------------------------------

#[test]
fn test_extract_governance_default_when_metadata_absent() {
    let mem_val = json!({"id": "x"});
    let gov = super::extract_governance(&mem_val);
    // #3395: absent metadata has no governance policy -> null.
    assert!(
        gov.is_null(),
        "expected null for absent metadata; got: {gov}"
    );
}

#[test]
fn test_extract_governance_default_when_metadata_invalid() {
    // metadata.governance present but not a valid policy -> default.
    let mem_val = json!({"metadata": {"governance": {"unknown": "policy"}}});
    let gov = super::extract_governance(&mem_val);
    // Default policy is non-null and serializes to an object.
    assert!(gov.is_object());
}

// ------------------------------------------------------------------
// inbox_namespace — confirm both ASCII and ai: prefixes.
// ------------------------------------------------------------------
