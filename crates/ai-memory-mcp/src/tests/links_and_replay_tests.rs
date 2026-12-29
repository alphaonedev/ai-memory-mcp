// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

mod crud_and_query_tests;
mod kg_and_governance_tests;

use super::*;
use crate::models::{Memory, Tier};
use serde_json::json;

#[test]
fn test_inbox_namespace_for_plain_id() {
    assert_eq!(crate::inbox_namespace("alice"), "_inbox/alice");
}

#[test]
fn test_inbox_namespace_for_ai_prefixed_id() {
    let ns = crate::inbox_namespace("ai:claude@host:pid-1");
    assert!(ns.starts_with("_inbox/"));
    assert!(ns.contains("ai:"));
}

// ------------------------------------------------------------------
// inject_namespace_standard — additional shape branches that M9
// didn't reach (no-namespace + no-global, dedup ordering).
// ------------------------------------------------------------------

#[test]
fn test_inject_namespace_standard_no_namespace_no_global() {
    // namespace=None and no "*" standard set → response unchanged.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mut resp = make_recall_response(vec![]);
    let before = resp.clone();
    super::inject_namespace_standard(&conn, None, None, &mut resp);
    assert_eq!(resp, before);
}

// ------------------------------------------------------------------
// W12-A — additional coverage targets discovered after the first
// sweep. These hit handler happy-paths that the smoke matrix
// skipped (tier-default promotion, dedup-update, registered
// subscriber) plus a few error / boundary branches.
// ------------------------------------------------------------------

#[test]
fn handle_subscribe_with_registered_agent_succeeds() {
    // Drives the subscribe-after-register happy path (the smoke
    // matrix only catches the unregistered-error case).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Register the caller (default agent_id resolved by mcp_client=None)
    // — we let resolve_agent_id mint one; by registering the resolved
    // value we can pass the subscribe gate.
    let resolved = crate::identity::resolve_agent_id(None, None).unwrap();
    db::register_agent(&conn, &resolved, "human", &[]).unwrap();
    // R3-S1.HMAC (2026-05-13): supply secret so the HMAC gate
    // passes (registration now requires per-sub or server-wide).
    let req = make_tools_call(
        "memory_subscribe",
        json!({
            "url": "https://example.com/hook",
            "events": "memory_store,memory_delete",
            "namespace_filter": "w12-sub",
            "secret": "mcp-sub-test-secret",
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
    assert_eq!(val["url"], "https://example.com/hook");
}

#[test]
fn handle_subscribe_invalid_url_after_registered() {
    // After registering, a malformed URL still falls through to the
    // url-validate branch.
    // R3-S1.HMAC (2026-05-13): supply secret so the URL-validate
    // branch (not the HMAC branch) is what this test pins.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let resolved = crate::identity::resolve_agent_id(None, None).unwrap();
    db::register_agent(&conn, &resolved, "human", &[]).unwrap();
    let req = make_tools_call(
        "memory_subscribe",
        json!({"url": "not-a-url-at-all", "secret": "mcp-sub-test-secret"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_get_resolves_by_prefix_and_includes_links() {
    let _env = crate::identity::agent_id_env_unset_guard(); // #3475
    // db::resolve_id walks both exact and prefix lookup. Insert a
    // memory and request it by its 8-char prefix to drive the
    // prefix branch.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-prefix".into(),
        title: "T".into(),
        content: "C".into(),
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
    let req = make_tools_call("memory_get", json!({"id": id}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["links"].is_array());
    assert_eq!(val["id"], id);
}

#[test]
fn handle_get_links_returns_outbound_and_inbound() {
    let _env = crate::identity::agent_id_env_unset_guard(); // #3475
    // Seed source+target+link, query links from source.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-getlinks".into(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let mut tgt = src.clone();
    tgt.id = uuid::Uuid::new_v4().to_string();
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();
    db::create_link(&conn, &src_id, &tgt_id, "supersedes").unwrap();

    let req = make_tools_call("memory_get_links", json!({"id": src_id}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["count"].as_u64().unwrap() >= 1);
}

#[test]
fn handle_inbox_without_configured_identity_binds_process_owner_3356() {
    let _env = crate::identity::agent_id_env_unset_guard();
    let owner = crate::identity::resolve_agent_id(None, None).unwrap();
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let notify = make_tools_call(
        "memory_notify",
        json!({
            "target_agent_id": &owner,
            "title": "ping",
            "payload": "are you there?",
            "tier": Tier::Short.as_str(),
        }),
    );
    let _ = invoke_handle_request(&conn, &notify);
    for params in [json!({}), json!({"agent_id": &owner})] {
        let resp = invoke_handle_request(&conn, &make_tools_call("memory_inbox", params));
        assert!(resp.error.is_none());
        let value: Value =
            serde_json::from_str(resp.result.unwrap()["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(value["agent_id"].as_str(), Some(owner.as_str()));
        assert_eq!(value["count"].as_u64(), Some(1));
    }
}

#[test]
fn handle_unsubscribe_after_subscribe_removes_row() {
    // Drives the removed=1 branch.
    // R3-S1.HMAC (2026-05-13): supply secret.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let resolved = crate::identity::resolve_agent_id(None, None).unwrap();
    db::register_agent(&conn, &resolved, "human", &[]).unwrap();
    let sub = make_tools_call(
        "memory_subscribe",
        json!({"url": "https://example.com/hook2", "secret": "mcp-sub-test-secret"}),
    );
    let sub_resp = invoke_handle_request(&conn, &sub);
    let sub_text = sub_resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let sub_val: Value = serde_json::from_str(&sub_text).unwrap();
    let id = sub_val["id"].as_str().unwrap().to_string();

    let unsub = make_tools_call("memory_unsubscribe", json!({"id": id}));
    let unsub_resp = invoke_handle_request(&conn, &unsub);
    assert!(unsub_resp.error.is_none());
    let unsub_text = unsub_resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let unsub_val: Value = serde_json::from_str(&unsub_text).unwrap();
    assert!(
        unsub_val["removed"] == json!(true) || unsub_val["removed"] == json!(1),
        "unexpected removed value: {:?}",
        unsub_val["removed"]
    );
}

#[test]
fn handle_list_subscriptions_after_subscribe_returns_one() {
    // R3-S1.HMAC (2026-05-13): supply secret.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let resolved = crate::identity::resolve_agent_id(None, None).unwrap();
    db::register_agent(&conn, &resolved, "human", &[]).unwrap();
    let sub = make_tools_call(
        "memory_subscribe",
        json!({"url": "https://example.com/listed", "secret": "mcp-sub-test-secret"}),
    );
    let _ = invoke_handle_request(&conn, &sub);
    let req = make_tools_call("memory_list_subscriptions", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    // subscriptions field holds the array; the count field may be at
    // top level — accept either key.
    assert!(val.get("subscriptions").is_some() || val.get("count").is_some() || val.is_array());
}

#[test]
fn test_inject_namespace_standard_dedup_keeps_originals_order() {
    // v1.0.0 #2537 (H2-b) — injection is now ORDER- AND
    // MEMBERSHIP-PRESERVING on the `memories` array: it neither drops
    // the bound row nor reorders its siblings. Pre-fix the middle
    // element was silently removed (see
    // `test_inject_namespace_standard_top_of_recall_response`).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let std_id = seed_namespace_standard(&conn, "w12-order", "S");
    let mems = vec![
        json!({"id": "first", "title": "f"}),
        json!({"id": std_id, "title": "S"}),
        json!({"id": "third", "title": "t"}),
    ];
    let mut resp = make_recall_response(mems);
    super::inject_namespace_standard(&conn, Some("w12-order"), None, &mut resp);
    let memories = resp["memories"].as_array().unwrap();
    assert_eq!(memories.len(), 3);
    assert_eq!(memories[0]["id"], "first");
    assert_eq!(memories[1]["id"], std_id);
    assert_eq!(memories[2]["id"], "third");
}

// =====================================================================
// v0.7.0 I4 — `memory_replay` tool. Tests cover the four documented
// shapes: empty / single / multiple / truncation (verbose=false vs
// verbose=true). Each test seeds the I1 transcript table + I2 join
// table directly via the public helpers, then dispatches a real
// `tools/call` request through the MCP envelope so the response goes
// through the JSON wrapping layer the daemon emits in production.
// =====================================================================

/// I4 test helper — INSERT a stub `memories` row so the I2 join
/// table FK is satisfied. Mirrors the same helper in
/// `transcripts::tests::insert_test_memory` so the I4 test suite
/// doesn't need to import the test-only path.
pub(super) fn i4_insert_test_memory(conn: &rusqlite::Connection, id: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    // v0.7.0 fix campaign R1-M2 — substrate CHECK trigger enforces
    // tier ∈ {short, mid, long}. The pre-fix label "short_term"
    // pre-dated the closed-set enum and was silently accepted.
    //
    // v0.7.0 #1075 (SR-1 #1, HIGH) — seed a world-readable scope so
    // these fixtures pass the visibility gate added to
    // `memory_replay` regardless of which agent_id the caller
    // resolves to (test caller resolution depends on env / PID).
    // Real-world rows owned by a specific agent rely on the
    // owner check; the test fixtures use the world-readable branch
    // so they survive the gate without taking a dependency on a
    // stable caller identity.
    //
    // #2633 — this said `scope: "public"` and seeded that literal.
    // `public` is NOT a `MemoryScope`; `validate_scope` refuses it on
    // every write surface, and it only survived the gate because the
    // pre-#2633 read path treated any unrecognised token as
    // world-readable. `collective` is the real world-readable scope.
    conn.execute(
        "INSERT INTO memories (
            id, tier, namespace, title, content, created_at, updated_at, metadata
         ) VALUES (?1, 'short', 'team/eng', ?2, 'body', ?3, ?3, '{\"scope\":\"collective\"}')",
        rusqlite::params![id, format!("title-{id}"), now],
    )
    .unwrap();
}

/// I4 test helper — pull the inner JSON out of an MCP wire response
/// (which wraps the handler's payload as `result.content[0].text`).
pub(super) fn i4_decode_response_payload(resp: &RpcResponse) -> Value {
    let text = resp
        .result
        .as_ref()
        .expect("expected ok response")
        .get("content")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("text"))
        .and_then(Value::as_str)
        .expect("response wrapper must have content[0].text");
    serde_json::from_str(text).expect("response payload must be JSON")
}

/// I4-EMPTY — a memory with no linked transcripts returns an empty
/// `transcripts` array (and `count: 0`). Documents the lower
/// boundary of the replay surface so an LLM that calls
/// `memory_replay` on a memory with no provenance gets an honest
/// "nothing to replay" response instead of an error.
#[test]
fn i4_replay_no_links_returns_empty_array() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-empty");

    let req = make_tools_call("memory_replay", json!({"memory_id": "mem-empty"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);

    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["memory_id"], "mem-empty");
    assert_eq!(payload["count"], 0);
    let transcripts = payload["transcripts"].as_array().unwrap();
    assert!(transcripts.is_empty());
}

/// I4-SINGLE — one linked transcript flows through with
/// decompressed content and full span metadata
/// (`compressed_size`, `original_size`, `span_start`, `span_end`,
/// `created_at`).
#[test]
fn i4_replay_single_transcript_returns_content_and_metadata() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-single");
    let body = "the canonical conversation that produced this memory";
    let t = crate::transcripts::store(&conn, "team/eng", body, None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-single", &t.id, Some(2), Some(20)).unwrap();

    let req = make_tools_call("memory_replay", json!({"memory_id": "mem-single"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);

    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["memory_id"], "mem-single");
    assert_eq!(payload["count"], 1);
    let transcripts = payload["transcripts"].as_array().unwrap();
    assert_eq!(transcripts.len(), 1);
    let entry = &transcripts[0];
    assert_eq!(entry["id"], t.id);
    assert_eq!(entry["content"], body);
    assert_eq!(entry["span_start"], 2);
    assert_eq!(entry["span_end"], 20);
    assert_eq!(entry["original_size"].as_i64().unwrap(), body.len() as i64);
    // compressed_size is whatever zstd-3 emits; assert it's positive
    // so a future encoder swap that emits zero-byte blobs gets caught.
    assert!(entry["compressed_size"].as_i64().unwrap() > 0);
    assert!(entry["created_at"].is_string());
    // No truncation flag on a sub-threshold transcript.
    assert!(entry.get("truncated").is_none());
}

/// I4-MULTI — two linked transcripts come back in chronological
/// order (oldest first) regardless of the order they were linked.
/// Pins the chronological-replay contract so a future refactor
/// can't silently fall back to insertion order.
#[test]
fn i4_replay_multiple_transcripts_chronological_order() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-multi");

    // Insert the OLDER transcript first, then backdate it so its
    // `created_at` is unambiguously earlier than the SECOND insert.
    let older = crate::transcripts::store(&conn, "team/eng", "older body", None).unwrap();
    let backdate =
        (chrono::Utc::now() - chrono::Duration::seconds(crate::SECS_PER_HOUR)).to_rfc3339();
    conn.execute(
        "UPDATE memory_transcripts SET created_at = ?1 WHERE id = ?2",
        rusqlite::params![backdate, older.id],
    )
    .unwrap();

    let newer = crate::transcripts::store(&conn, "team/eng", "newer body", None).unwrap();

    // Link the NEWER one first so the I2 helper's
    // ORDER-BY-transcript-id natural ordering doesn't already
    // happen to give us the right result by accident.
    crate::transcripts::link_transcript(&conn, "mem-multi", &newer.id, None, None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-multi", &older.id, None, None).unwrap();

    let req = make_tools_call("memory_replay", json!({"memory_id": "mem-multi"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);

    let payload = i4_decode_response_payload(&resp);
    let transcripts = payload["transcripts"].as_array().unwrap();
    assert_eq!(transcripts.len(), 2);
    // Older first, newer second.
    assert_eq!(transcripts[0]["id"], older.id);
    assert_eq!(transcripts[0]["content"], "older body");
    assert_eq!(transcripts[1]["id"], newer.id);
    assert_eq!(transcripts[1]["content"], "newer body");
}

/// I4-TRUNCATE-DEFAULT — a > 100 KB transcript with the default
/// `verbose=false` returns the metadata block + `truncated: true`
/// and OMITS the content field, forcing operators to opt into the
/// large-dump path.
#[test]
fn i4_replay_large_transcript_truncates_when_verbose_false() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-large");

    // 200 KB body — well past the 100 KB threshold.
    let body: String = "abcdefghij".repeat(20_000); // 200_000 bytes
    assert!(body.len() > REPLAY_VERBOSE_THRESHOLD_BYTES as usize);
    let t = crate::transcripts::store(&conn, "team/eng", &body, None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-large", &t.id, None, None).unwrap();

    let req = make_tools_call("memory_replay", json!({"memory_id": "mem-large"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);

    let payload = i4_decode_response_payload(&resp);
    let transcripts = payload["transcripts"].as_array().unwrap();
    assert_eq!(transcripts.len(), 1);
    let entry = &transcripts[0];
    assert_eq!(entry["truncated"], true);
    assert!(
        entry.get("content").is_none(),
        "content must be OMITTED when truncated; got: {entry}"
    );
    // Metadata is still present so the caller can decide whether
    // to re-issue with verbose=true.
    assert_eq!(entry["original_size"].as_i64().unwrap(), body.len() as i64);
    assert!(entry["compressed_size"].as_i64().unwrap() > 0);
}

/// I4-TRUNCATE-VERBOSE — the same > 100 KB transcript with
/// `verbose=true` returns the full content (no `truncated` flag).
/// Pins the opt-in-large-dump escape hatch.
#[test]
fn i4_replay_large_transcript_returns_content_when_verbose_true() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-large-verbose");

    let body: String = "abcdefghij".repeat(20_000);
    let t = crate::transcripts::store(&conn, "team/eng", &body, None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-large-verbose", &t.id, None, None).unwrap();

    let req = make_tools_call(
        "memory_replay",
        json!({"memory_id": "mem-large-verbose", "verbose": true}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);

    let payload = i4_decode_response_payload(&resp);
    let transcripts = payload["transcripts"].as_array().unwrap();
    assert_eq!(transcripts.len(), 1);
    let entry = &transcripts[0];
    assert!(
        entry.get("truncated").is_none(),
        "verbose=true must NOT set truncated"
    );
    assert_eq!(entry["content"].as_str().unwrap(), body);
}

/// I4-MISSING-ARG — omitting the required `memory_id` argument
/// returns a handler-level error (wrapped as an isError result),
/// not a JSON-RPC -32601. Same shape as the rest of the smoke
/// matrix for required-arg validation.
#[test]
fn i4_replay_missing_memory_id_yields_handler_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_replay", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    // Handler errors come back as ok_response with isError=true.
    // The RPC error field stays None so a downstream client can
    // distinguish "method not found" from "the method ran and
    // failed".
    assert!(
        resp.error.is_none(),
        "expected handler-level error, not RPC error"
    );
    let result = resp.result.expect("must surface a result envelope");
    assert_eq!(result["isError"], true);
}

/// I4-DANGLING-LINK — a link row whose target transcript was
/// pruned (I3) is silently dropped from the replay output.
/// Documents the contract so a future refactor that surfaces
/// dangling ids to the caller fails this test loudly.
#[test]
fn i4_replay_skips_dangling_transcript_link() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-dangling");

    let live = crate::transcripts::store(&conn, "team/eng", "live body", None).unwrap();
    let pruned = crate::transcripts::store(&conn, "team/eng", "pruned body", None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-dangling", &live.id, None, None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-dangling", &pruned.id, None, None).unwrap();

    // Sneak past the I2 ON DELETE CASCADE by disabling foreign keys
    // for this single DELETE — production won't get here (cascade
    // would clean up the link), but the handler must still be
    // robust if the substrate ever surfaces a dangling row.
    conn.execute("PRAGMA foreign_keys = OFF", []).unwrap();
    conn.execute(
        "DELETE FROM memory_transcripts WHERE id = ?1",
        rusqlite::params![pruned.id],
    )
    .unwrap();
    conn.execute("PRAGMA foreign_keys = ON", []).unwrap();

    let req = make_tools_call("memory_replay", json!({"memory_id": "mem-dangling"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);

    let payload = i4_decode_response_payload(&resp);
    let transcripts = payload["transcripts"].as_array().unwrap();
    assert_eq!(
        transcripts.len(),
        1,
        "only the live transcript should appear; pruned id is silently dropped"
    );
    assert_eq!(transcripts[0]["id"], live.id);
}

// =====================================================================
// L0.7-3 Tier B coverage closure — `memory_reflect` MCP handler.
//
// The substrate-level `db::reflect` primitive is exhaustively pinned by
// `tests/recursive_learning_task4_memory_reflect.rs` and the approval
// gate by `tests/approval_reflect.rs`. This block exercises the
// *handler* surface: argument parsing, agent_id resolution, embedder
// fan-out (best-effort, not fatal), `ReflectError` → MCP error mapping,
// and the L1-8 pre-substrate `require_approval_above_depth` gate.
//
// Coverage targets `src/mcp/tools/reflect.rs` (baseline 0%).
// =====================================================================
