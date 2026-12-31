// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::super::*;
use super::dispatch_line;
use crate::models::{Memory, Tier};
use serde_json::json;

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
    super::super::auto_register_path_hierarchy(&conn, "m9-top");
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let child_id = db::insert(&conn, &child_mem).unwrap();
    db::set_namespace_standard(&conn, "repo/team/sub", &child_id, None).unwrap();
    // Run the walk — must not panic, must not corrupt rows.
    super::super::auto_register_path_hierarchy(&conn, "repo/team/sub");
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
    super::super::auto_register_path_hierarchy(&conn, "m9-idem");
    super::super::auto_register_path_hierarchy(&conn, "m9-idem");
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
    super::super::auto_register_path_hierarchy(&conn, "");
    super::super::auto_register_path_hierarchy(&conn, "/");
    super::super::auto_register_path_hierarchy(&conn, "*");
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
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
    super::super::auto_register_path_hierarchy(&conn, "m9-explicit-child");
    // Post-condition: parent unchanged.
    assert_eq!(
        db::get_namespace_parent(&conn, "m9-explicit-child"),
        Some("m9-explicit-parent".to_string())
    );
}
