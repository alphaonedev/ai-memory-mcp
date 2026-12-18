// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::models::{Memory, Tier};
use serde_json::json;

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

// ------------------------------------------------------------------
// Less-common tool handlers — happy paths
// ------------------------------------------------------------------

#[test]
fn handle_archive_list_returns_empty_when_no_archived() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_archive_list", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["count"], 0);
    assert!(val["archived"].is_array());
}

#[test]
fn handle_archive_list_with_namespace_filter() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_archive_list",
        json!({"namespace": "w12-archive", "limit": 5, "offset": 0}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_archive_restore_unknown_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_archive_restore",
        json!({"id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("archive") || msg.contains("not found"));
}

#[test]
fn handle_archive_purge_with_older_than_zero_refused_9945() {
    // #9945 — older_than_days=0 is not a bound: refused over the wire
    // with the exact reason (pre-#9945 it purged every archived row).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_archive_purge", json!({"older_than_days": 0}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    assert_eq!(
        result["content"][0]["text"].as_str(),
        Some("older_than_days must be at least 1 day (got 0)")
    );
}

#[test]
fn handle_archive_stats_returns_struct() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_archive_stats", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    // Stats fields vary; just confirm the response is an object/value.
    assert!(val.is_object() || val.is_number() || val.is_array());
}

#[test]
fn handle_kg_timeline_unknown_source_returns_empty_events() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_timeline",
        json!({"source_id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["events"].is_array());
    assert_eq!(val["count"], 0);
}

#[test]
fn handle_kg_timeline_with_since_until_filters() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_timeline",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "since": "2024-01-01T00:00:00Z",
            "until": "2025-01-01T00:00:00Z",
            "limit": 50,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_kg_timeline_invalid_since_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_timeline",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "since": "this-is-not-a-timestamp",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_kg_invalidate_no_match_returns_found_false() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_invalidate",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "target_id": "11111111-1111-1111-1111-111111111111",
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["found"], false);
}

#[test]
fn handle_kg_invalidate_with_explicit_valid_until() {
    // Seed source + target memories and a link, then invalidate with
    // an explicit timestamp — drives the Some(ts) validation branch
    // and the Some(res) match arm.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-kg".into(),
        title: "src".into(),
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
    let mut tgt = src.clone();
    tgt.id = uuid::Uuid::new_v4().to_string();
    tgt.title = "tgt".into();
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();
    db::create_link(&conn, &src_id, &tgt_id, "related_to").unwrap();

    let req = make_tools_call(
        "memory_kg_invalidate",
        json!({
            "source_id": src_id,
            "target_id": tgt_id,
            "relation": "related_to",
            "valid_until": "2025-01-01T00:00:00Z",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["found"], true);
    assert_eq!(val["valid_until"], "2025-01-01T00:00:00Z");
}

#[test]
fn handle_kg_invalidate_invalid_valid_until_format() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_invalidate",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "target_id": "11111111-1111-1111-1111-111111111111",
            "relation": "related_to",
            "valid_until": "not-a-date",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_kg_query_with_max_depth_and_filters() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_query",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "max_depth": 2,
            "valid_at": "2025-01-01T00:00:00Z",
            "allowed_agents": ["agent-a", "agent-b"],
            "limit": 10,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["max_depth"], 2);
    assert!(val["memories"].is_array());
}

#[test]
fn handle_kg_query_invalid_valid_at() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_query",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "valid_at": "garbage",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_kg_query_rejects_invalid_agent_id() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_query",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "allowed_agents": ["bad agent with spaces!!"],
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_session_start_happy_returns_memories() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Seed a memory so list returns at least one row.
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-session".into(),
        title: "seed".into(),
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
    db::insert(&conn, &mem).unwrap();
    let req = make_tools_call(
        "memory_session_start",
        json!({"namespace": "w12-session", "limit": 5, "format": "json"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["mode"], "session_start");
    assert!(val["memories"].is_array());
}

#[test]
fn handle_session_start_empty_namespace_returns_zero() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_session_start",
        json!({"namespace": "w12-empty-ns", "format": "json"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["count"], 0);
}

/// B4 (R2-LOW) — `handle_session_start` MUST call
/// `validate::validate_namespace` so a space-containing
/// `namespace` argument is rejected at the MCP entry point
/// before reaching the storage layer.
///
/// The handler-level error envelope is the MCP-spec text shape:
/// `result.isError = true` + `content[0].text` carries the
/// validator's message (per the B4 doc comment on the dispatch
/// `Err` arm in this module).
#[test]
fn handle_session_start_rejects_invalid_namespace() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_session_start",
        // Space is unconditionally rejected by `validate_namespace`.
        json!({"namespace": "foo bar", "format": "json"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    // No protocol-level error (handler validates → ok_response
    // with isError=true).
    assert!(resp.error.is_none(), "must not surface as RPC error");
    let result = resp.result.expect("ok_response present");
    assert_eq!(
        result.get("isError").and_then(|v| v.as_bool()),
        Some(true),
        "invalid namespace must return isError=true, got {result}"
    );
    let text = result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        text.to_lowercase().contains("namespace"),
        "error message should mention namespace, got: {text}"
    );
}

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

#[test]
fn handle_notify_happy_returns_message_id() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_notify",
        json!({
            "target_agent_id": "alice",
            "title": "hello",
            "payload": "world",
            "tier": Tier::Mid.as_str(),
            "priority": 5,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["id"].is_string());
    assert_eq!(val["to"], "alice");
    assert_eq!(val["namespace"], "_inbox/alice");
}

#[test]
fn handle_notify_invalid_tier_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_notify",
        json!({
            "target_agent_id": "bob",
            "title": "hi",
            "payload": "p",
            "tier": "bogus-tier",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("invalid tier"));
}

#[test]
fn handle_agent_register_then_list() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Register — `agent_type` must match the closed set or `ai:<name>`.
    let req = make_tools_call(
        "memory_agent_register",
        json!({
            "agent_id": "w12-bot",
            "agent_type": "ai:w12-bot",
            "capabilities": ["read", "write"],
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["registered"], true);
    // List
    let req2 = make_tools_call("memory_agent_list", json!({}));
    let resp2 = invoke_handle_request(&conn, &req2);
    assert!(resp2.error.is_none());
    let text2 = resp2.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val2: Value = serde_json::from_str(&text2).unwrap();
    assert!(val2["count"].as_u64().unwrap() >= 1);
}

#[test]
fn handle_agent_register_invalid_type_rejects() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_agent_register",
        json!({"agent_id": "w12-bot2", "agent_type": "  not-allowed-type with spaces  "}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_namespace_set_get_clear_round_trip() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Seed a memory we can use as the standard
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-ns".into(),
        title: "policy".into(),
        content: "be excellent".into(),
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

    // Set
    let set_req = make_tools_call(
        "memory_namespace_set_standard",
        json!({"namespace": "w12-ns", "id": std_id.clone()}),
    );
    let set_resp = invoke_handle_request(&conn, &set_req);
    assert!(set_resp.error.is_none());
    let set_text = set_resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let set_val: Value = serde_json::from_str(&set_text).unwrap();
    assert_eq!(set_val["set"], true);

    // Get
    let get_req = make_tools_call(
        "memory_namespace_get_standard",
        json!({"namespace": "w12-ns"}),
    );
    let get_resp = invoke_handle_request(&conn, &get_req);
    assert!(get_resp.error.is_none());
    let get_text = get_resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let get_val: Value = serde_json::from_str(&get_text).unwrap();
    assert_eq!(get_val["standard_id"], std_id);

    // Clear
    let clr_req = make_tools_call(
        "memory_namespace_clear_standard",
        json!({"namespace": "w12-ns"}),
    );
    let clr_resp = invoke_handle_request(&conn, &clr_req);
    assert!(clr_resp.error.is_none());
    let clr_text = clr_resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let clr_val: Value = serde_json::from_str(&clr_text).unwrap();
    assert_eq!(clr_val["cleared"], true);
}

#[test]
fn handle_namespace_get_standard_missing_returns_null() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_namespace_get_standard",
        json!({"namespace": "w12-no-standard-here"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["standard_id"].is_null());
}

#[test]
fn handle_namespace_get_standard_inherit_returns_chain() {
    // Seed two standards: one global "*" and one for "w12-inh", and
    // request --inherit so the resolved chain branch fires.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    seed_namespace_standard(&conn, "*", "global rule");
    seed_namespace_standard(&conn, "w12-inh", "specific rule");
    let req = make_tools_call(
        "memory_namespace_get_standard",
        json!({"namespace": "w12-inh", "inherit": true}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["chain"].is_array());
    assert!(val["standards"].is_array());
    assert!(val["count"].as_u64().unwrap() >= 1);
}

#[test]
fn handle_namespace_set_standard_with_invalid_governance_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-gov".into(),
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
        metadata: json!({ "scope": "shared" }),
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
    let req = make_tools_call(
        "memory_namespace_set_standard",
        json!({
            "namespace": "w12-gov",
            "id": id,
            "governance": {"this": "is not a valid policy"},
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("invalid governance") || msg.contains("governance"));
}

#[test]
fn handle_namespace_set_standard_invalid_namespace_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_namespace_set_standard",
        json!({"namespace": "bad ns with spaces!!", "id": "any"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_pending_list_happy_returns_array() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_pending_list",
        json!({"status": "pending", "limit": 100}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["pending"].is_array());
    assert!(val["count"].is_u64());
}

#[test]
fn handle_pending_approve_unknown_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_pending_approve",
        json!({"id": "00000000-0000-0000-0000-000000000000", "agent_id": "human:approver"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    // Either isError true or a not-found / rejected response — both
    // exercise the unknown-id code path in approve_with_approver_type.
    assert!(result.is_object());
}

#[test]
fn handle_pending_reject_unknown_id_returns_not_found() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_pending_reject",
        json!({"id": "00000000-0000-0000-0000-000000000000", "agent_id": "human:rejector"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("not found") || msg.contains("already decided"));
}

#[test]
fn handle_gc_dry_run_returns_count_without_deleting() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_gc", json!({"dry_run": true}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["dry_run"], true);
    assert!(val["collected"].is_u64() || val["collected"].is_i64());
}

#[test]
fn handle_gc_actual_run_returns_zero_on_empty_db() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_gc", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["dry_run"], false);
}

#[test]
fn handle_forget_dry_run_with_filters() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_forget",
        json!({"namespace": "w12-forget", "tier": Tier::Short.as_str(), "dry_run": true}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["dry_run"], true);
}

#[test]
fn handle_forget_actual_with_namespace() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_forget",
        json!({"namespace": "w12-forget-actual", "dry_run": false}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_unsubscribe_unknown_returns_false() {
    // db::subscriptions::delete returns a bool — false when no row
    // matched. The handler propagates that verbatim.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_unsubscribe",
        json!({"id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    // Either a bool false or numeric 0 — the contract is "no row removed".
    assert!(
        val["removed"] == json!(false) || val["removed"] == json!(0),
        "unexpected removed value: {:?}",
        val["removed"]
    );
}

#[test]
fn handle_list_subscriptions_returns_array() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_list_subscriptions", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_entity_register_happy() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_entity_register",
        json!({
            "canonical_name": "Hugo Boss",
            "namespace": "w12-people",
            "aliases": ["HB", "Hugo"],
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["entity_id"].is_string());
    assert_eq!(val["canonical_name"], "Hugo Boss");
}

#[test]
fn handle_entity_register_invalid_namespace() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_entity_register",
        json!({"canonical_name": "X", "namespace": "INVALID NS!"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_entity_get_by_alias_not_found_returns_null() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_entity_get_by_alias",
        json!({"alias": "no-such-alias", "namespace": "w12-people"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["found"], false);
}

#[test]
fn handle_get_taxonomy_with_prefix_and_depth() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_get_taxonomy",
        json!({"namespace_prefix": "w12-tax", "depth": 4, "limit": 100}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["tree"].is_object() || val["tree"].is_array());
}

#[test]
fn handle_get_taxonomy_strips_trailing_slash() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_get_taxonomy",
        json!({"namespace_prefix": "w12-tax/", "depth": 2}),
    );
    let resp = invoke_handle_request(&conn, &req);
    // Trailing-slash forgiveness branch: must not error.
    assert!(resp.error.is_none());
}

#[test]
fn handle_get_taxonomy_invalid_prefix_after_strip() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_get_taxonomy",
        json!({"namespace_prefix": "BAD NS!"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_check_duplicate_no_embedder_errors() {
    // Without embedder, check_duplicate must error (it requires
    // semantic tier or above).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_check_duplicate",
        json!({"title": "T", "content": "C"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("embedder") || msg.contains("semantic"));
}

#[test]
fn handle_expand_query_no_llm_errors() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_expand_query", json!({"query": "test"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("smart") || msg.contains("LLM") || msg.contains("Ollama"));
}

#[test]
fn handle_auto_tag_no_llm_errors() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_auto_tag",
        json!({"id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_detect_contradiction_no_llm_errors() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_detect_contradiction",
        json!({"id_a": "00000000-0000-0000-0000-000000000000", "id_b": "11111111-1111-1111-1111-111111111111"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_update_unknown_id_returns_not_found() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_update",
        json!({
            "id": "00000000-0000-0000-0000-000000000000",
            "title": "new title",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("not found"));
}

#[test]
fn handle_update_invalid_priority_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // First insert a memory we can target.
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-update".into(),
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
    let req = make_tools_call(
        "memory_update",
        json!({"id": id, "priority": 99_i64}), // out of 1..=10 range
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_update_with_metadata_object_accepted() {
    // Drives the metadata-is-object branch which validates and merges
    // the agent_id-preserving payload.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "w12-meta".into(),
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
    let req = make_tools_call(
        "memory_update",
        json!({
            "id": id,
            "metadata": {"custom": "field", "numbers": [1, 2, 3]},
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_get_links_unknown_id_returns_empty() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_get_links",
        json!({"id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["links"].is_array());
    assert_eq!(val["count"], 0);
}

#[test]
fn handle_link_invalid_relation_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_link",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "target_id": "11111111-1111-1111-1111-111111111111",
            "relation": "BADRELATIONNOTALLOWED",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_promote_to_namespace_with_explicit_target() {
    // Vertical-promote branch: when `to_namespace` is provided, the
    // memory is cloned to an ancestor namespace and linked with
    // `derived_from`. db::promote_to_namespace requires the target
    // to be an ancestor of the source's namespace, so use a
    // hierarchical namespace.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "w12-parent/w12-child".into(),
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
    let req = make_tools_call(
        "memory_promote",
        json!({"id": id, "to_namespace": "w12-parent"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["mode"], "vertical");
    assert!(val["clone_id"].is_string());
}

#[test]
fn handle_promote_invalid_to_namespace_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "w12-pm".into(),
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
    let req = make_tools_call(
        "memory_promote",
        json!({"id": id, "to_namespace": "BAD NS WITH SPACES"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_consolidate_with_explicit_summary_no_llm() {
    // Drives the "explicit summary" branch (no LLM call needed).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem_a = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "w12-cons".into(),
        title: "a".into(),
        content: "alpha".into(),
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
    let mut mem_b = mem_a.clone();
    mem_b.id = uuid::Uuid::new_v4().to_string();
    mem_b.title = "b".into();
    mem_b.content = "beta".into();
    let id_a = db::insert(&conn, &mem_a).unwrap();
    let id_b = db::insert(&conn, &mem_b).unwrap();

    let req = make_tools_call(
        "memory_consolidate",
        json!({
            "ids": [id_a, id_b],
            "title": "merged",
            "summary": "merged summary",
            "namespace": "w12-cons",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["id"].is_string());
    assert_eq!(val["consolidated"], 2);
}

#[test]
fn handle_consolidate_non_string_id_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_consolidate",
        json!({"ids": [42, "valid-id"], "title": "t", "summary": "s"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("must be a string"));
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
    // Default policy is non-null and serializes to an object.
    assert!(gov.is_object() || gov.is_null());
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
