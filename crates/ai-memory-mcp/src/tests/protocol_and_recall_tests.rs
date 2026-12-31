// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::models::{Memory, Tier};
use serde_json::json;

mod handlers_and_capabilities;
mod jsonrpc_and_hierarchy;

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
    assert_eq!(val["title"], "t");
    assert_eq!(val["namespace"], "m9-get");
    assert!(val["links"].is_array());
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
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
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
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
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

// ------------------------------------------------------------------
// inject_namespace_standard — coverage for the four shape branches.
// ------------------------------------------------------------------
