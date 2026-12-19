// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::super::{
    db, i4_decode_response_payload, i4_insert_test_memory, invoke_handle_request, make_tools_call,
};
use super::{chunkc_lock_perms, chunkc_seed_memory};
use crate::models::Tier;
use serde_json::json;

// ─── archive.rs — close gaps ──────────────────────────────────────────

/// Happy: list, restore, stats round-trip on a real archived row.
#[test]
fn chunkc_archive_list_then_restore_round_trip() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let id = chunkc_seed_memory(&conn, "chunkc-archroot", "archived-mem", Tier::Mid);
    // Move into the archive directly so list/restore have a row.
    db::forget(
        &conn,
        Some("chunkc-archroot"),
        None,
        None,
        true, // archive=true so the row lands in archived_memories
    )
    .unwrap();

    // list — must surface the archived row.
    let list_req = make_tools_call(
        "memory_archive_list",
        json!({"namespace": "chunkc-archroot", "limit": 10}),
    );
    let resp = invoke_handle_request(&conn, &list_req);
    let payload = i4_decode_response_payload(&resp);
    assert!(payload["count"].as_u64().unwrap() >= 1);

    // restore — must succeed and return the same id.
    let restore_req = make_tools_call("memory_archive_restore", json!({"id": id}));
    let resp = invoke_handle_request(&conn, &restore_req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["restored"], true);
    assert_eq!(payload["id"], id);
}

/// Input validation — archive_restore rejects an invalid id format.
#[test]
fn chunkc_archive_restore_invalid_id_returns_validation_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_archive_restore",
        json!({"id": "bad id with spaces!"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

/// Missing required `id` → validation error.
#[test]
fn chunkc_archive_restore_missing_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_archive_restore", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("id"));
}

/// Authz — archive_purge denied by permission rule. Drives the
/// `Decision::Deny` branch (lines 55-57 of archive.rs). The rule
/// scopes to the `global` namespace (which the handler uses for
/// archive across-namespace ops) AND a unique agent pattern so it
/// doesn't collide with parallel tests.
#[test]
fn chunkc_archive_purge_denied_by_permission_rule() {
    let _gate = chunkc_lock_perms();
    crate::permissions::set_active_permission_rules(vec![crate::permissions::PermissionRule {
        namespace_pattern: crate::DEFAULT_NAMESPACE.to_string(),
        op: "memory_archive".to_string(),
        // Unique agent_pattern so other tests' implicit calls don't
        // match this rule.
        agent_pattern: "chunkc-archdeny-*".to_string(),
        decision: crate::permissions::RuleDecision::Deny,
        reason: Some("chunkc: archive denied".to_string()),
    }]);
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_archive_purge",
        json!({
            "older_than_days": 30,
            "agent_id": "chunkc-archdeny-bot",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("archive denied") || msg.contains("denied"));
    crate::permissions::clear_active_permission_rules_for_test();
}

/// Authz — archive_purge prompts (Ask) under advisory mode. Drives
/// the `Decision::Ask` branch. Scoped to a unique agent pattern.
#[test]
fn chunkc_archive_purge_ask_returns_pending_payload() {
    let _gate = chunkc_lock_perms();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Advisory,
    );
    crate::permissions::set_active_permission_rules(vec![crate::permissions::PermissionRule {
        namespace_pattern: crate::DEFAULT_NAMESPACE.to_string(),
        op: "memory_archive".to_string(),
        agent_pattern: "chunkc-archask-*".to_string(),
        decision: crate::permissions::RuleDecision::Ask,
        reason: Some("chunkc: confirm purge".to_string()),
    }]);
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_archive_purge",
        json!({
            "older_than_days": 30,
            "agent_id": "chunkc-archask-bot",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["status"], "ask");
    assert_eq!(payload["action"], "archive");
    crate::permissions::clear_active_permission_rules_for_test();
}

// ─── forget.rs + memory_stats — close gaps ────────────────────────────

/// Happy: handle_stats returns the live stats object.
#[test]
fn chunkc_stats_returns_struct() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let _ = chunkc_seed_memory(&conn, "chunkc-stats", "title", Tier::Mid);
    let req = make_tools_call("memory_stats", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    // Stats response is a serialised db::Stats — must have totals.
    assert!(payload.is_object());
}

/// State — pattern filter under forget hits the with-pattern branch.
#[test]
fn chunkc_forget_pattern_filter_actual_run_deletes() {
    // #1772 — serialize against the owner-scoped forget tests that mutate
    // AI_MEMORY_AGENT_ID (these chunkc rows are owned by a different id, so
    // a leaked env would scope this forget to zero rows and break the count).
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let _ = chunkc_seed_memory(&conn, "chunkc-pat", "abc-xyz", Tier::Mid);
    let _ = chunkc_seed_memory(&conn, "chunkc-pat", "def-xyz", Tier::Mid);
    let _ = chunkc_seed_memory(&conn, "chunkc-pat", "qqq-only", Tier::Mid);
    let req = make_tools_call(
        "memory_forget",
        json!({
            "namespace": "chunkc-pat",
            "pattern": "xyz",
            "dry_run": false,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    assert!(payload["deleted"].as_u64().unwrap() >= 2);
}

/// State — tier filter under forget with dry_run reports correct count
/// (matches the substrate-level `forget_count` branch).
#[test]
fn chunkc_forget_dry_run_pattern_with_tier_filter() {
    // #1772 — see chunkc_forget_pattern_filter_actual_run_deletes: this
    // env lock serializes against the AI_MEMORY_AGENT_ID-mutating forget
    // tests so the env-unset would_delete count assertion is stable.
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let _ = chunkc_seed_memory(&conn, "chunkc-mix", "a-short", Tier::Short);
    let _ = chunkc_seed_memory(&conn, "chunkc-mix", "a-long", Tier::Long);
    let req = make_tools_call(
        "memory_forget",
        json!({
            "namespace": "chunkc-mix",
            "pattern": "a-",
            "tier": Tier::Short.as_str(),
            "dry_run": true,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["dry_run"], true);
    assert_eq!(payload["would_delete"].as_u64().unwrap(), 1);
}

// ─── search.rs — already 96% but add agent_id / namespace / tier paths
// for branch coverage.

/// Happy — search with namespace + tier + agent_id filters.
/// `format: "json"` is set so the result wrapper is JSON-decodable.
#[test]
fn chunkc_search_with_all_optional_filters() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let _ = chunkc_seed_memory(&conn, "chunkc-search-ns", "needle target", Tier::Long);
    let req = make_tools_call(
        "memory_search",
        json!({
            "query": "needle",
            "namespace": "chunkc-search-ns",
            "tier": Tier::Long.as_str(),
            "limit": 5,
            "agent_id": "test-agent-chunkc",
            "format": "json",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    assert!(payload["results"].is_array());
}

/// Validation — invalid agent_id rejected.
#[test]
fn chunkc_search_invalid_agent_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_search",
        json!({"query": "x", "agent_id": "bad agent with spaces!"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

/// Validation — invalid as_agent rejected (namespace validator).
#[test]
fn chunkc_search_invalid_as_agent_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_search",
        json!({"query": "x", "as_agent": "bad agent with spaces!"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

// ─── promote.rs — close gaps ──────────────────────────────────────────

/// Validation — missing `id`.
#[test]
fn chunkc_promote_missing_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_promote", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

/// State — id resolves via 8-char prefix lookup (drives the
/// `db::get_by_prefix` branch of the resolver).
#[test]
fn chunkc_promote_resolves_by_prefix() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let id = chunkc_seed_memory(&conn, "chunkc-pfx", "p", Tier::Mid);
    let prefix = &id[..8];
    let req = make_tools_call("memory_promote", json!({"id": prefix}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "got: {:?}", resp.error);
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["promoted"], true);
    assert_eq!(payload["mode"], "tier");
}

// ─── consolidate.rs — close gaps ──────────────────────────────────────

/// Validation — missing required `ids` array.
#[test]
fn chunkc_consolidate_missing_ids_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_consolidate", json!({"title": "t", "summary": "s"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("ids"));
}

/// Validation — missing required `title`.
#[test]
fn chunkc_consolidate_missing_title_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_consolidate", json!({"ids": ["a"], "summary": "s"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("title"));
}

/// Validation — invalid id format in `ids` array.
#[test]
fn chunkc_consolidate_invalid_id_format_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_consolidate",
        json!({
            "ids": ["bad id with spaces!"],
            "title": "t",
            "summary": "s",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

/// Authz — consolidate denied by permission rule.
#[test]
fn chunkc_consolidate_denied_by_permission_rule() {
    let _gate = chunkc_lock_perms();
    crate::permissions::set_active_permission_rules(vec![crate::permissions::PermissionRule {
        namespace_pattern: "chunkc-cons-deny/**".to_string(),
        op: "memory_consolidate".to_string(),
        agent_pattern: "*".to_string(),
        decision: crate::permissions::RuleDecision::Deny,
        reason: Some("chunkc: consolidate denied".to_string()),
    }]);
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let id_a = chunkc_seed_memory(&conn, "chunkc-cons-deny/a", "a", Tier::Mid);
    let id_b = chunkc_seed_memory(&conn, "chunkc-cons-deny/a", "b", Tier::Mid);
    let req = make_tools_call(
        "memory_consolidate",
        json!({
            "ids": [id_a, id_b],
            "title": "merged",
            "summary": "summary",
            "namespace": "chunkc-cons-deny/a",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    crate::permissions::clear_active_permission_rules_for_test();
}

/// Authz — consolidate prompts (Ask) under advisory.
#[test]
fn chunkc_consolidate_ask_returns_pending_payload() {
    let _gate = chunkc_lock_perms();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Advisory,
    );
    crate::permissions::set_active_permission_rules(vec![crate::permissions::PermissionRule {
        namespace_pattern: "chunkc-cons-ask/**".to_string(),
        op: "memory_consolidate".to_string(),
        agent_pattern: "*".to_string(),
        decision: crate::permissions::RuleDecision::Ask,
        reason: Some("chunkc: confirm consolidate".to_string()),
    }]);
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let id_a = chunkc_seed_memory(&conn, "chunkc-cons-ask/a", "a", Tier::Mid);
    let id_b = chunkc_seed_memory(&conn, "chunkc-cons-ask/a", "b", Tier::Mid);
    let req = make_tools_call(
        "memory_consolidate",
        json!({
            "ids": [id_a, id_b],
            "title": "merged",
            "summary": "summary",
            "namespace": "chunkc-cons-ask/a",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["status"], "ask");
    assert_eq!(payload["action"], "consolidate");
    crate::permissions::clear_active_permission_rules_for_test();
}

// ─── replay.rs — close gaps ───────────────────────────────────────────

/// Validation — empty memory_id (after trim) returns validation error.
#[test]
fn chunkc_replay_invalid_memory_id_returns_validation_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Empty string after trim → validate_id rejects with
    // "id cannot be empty".
    let req = make_tools_call("memory_replay", json!({"memory_id": "   "}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

/// Validation — missing memory_id returns "memory_id is required".
#[test]
fn chunkc_replay_missing_memory_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_replay", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("memory_id"));
}

/// State — dangling transcript link (transcript pruned between join
/// and fetch) is silently dropped, surface returns count=0.
#[test]
fn chunkc_replay_dangling_transcript_link_silently_dropped() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-dangle");
    let t = crate::transcripts::store(&conn, "team/eng", "dangling body", None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-dangle", &t.id, None, None).unwrap();
    // Manually delete the transcript row to simulate the prune race.
    conn.execute(
        "DELETE FROM memory_transcripts WHERE id = ?1",
        rusqlite::params![t.id],
    )
    .unwrap();
    let req = make_tools_call("memory_replay", json!({"memory_id": "mem-dangle"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["count"], 0);
}

/// Authz — replay denied by permission rule on transcript's
/// namespace. Lines 117-119 of replay.rs. Uses a unique
/// `team/eng-denyrule` namespace pattern that won't collide with
/// the happy-path replay tests (`team/eng`).
#[test]
fn chunkc_replay_denied_by_permission_rule() {
    let _gate = chunkc_lock_perms();
    crate::permissions::set_active_permission_rules(vec![crate::permissions::PermissionRule {
        namespace_pattern: "team/eng-denyrule".to_string(),
        op: "memory_replay".to_string(),
        agent_pattern: "*".to_string(),
        decision: crate::permissions::RuleDecision::Deny,
        reason: Some("chunkc: replay denied".to_string()),
    }]);
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Insert a memory whose namespace doesn't matter — what
    // matters is the transcript's namespace which we control here.
    let now = chrono::Utc::now().to_rfc3339();
    // v0.7.0 #1075 — world-readable scope so the visibility gate passes.
    // #2633 — was the literal `"public"`, which is NOT a `MemoryScope`; it
    // only passed because the pre-#2633 read path treated any unrecognised
    // token as world-readable. `collective` is the real world-readable scope.
    // exercising the permission-rule branch that this test pins.
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at, metadata)
         VALUES (?1, 'short', 'team/eng-denyrule', ?2, 'body', ?3, ?3, '{\"scope\":\"collective\"}')",
        rusqlite::params!["mem-deny-uniq", "title-mem-deny-uniq", now],
    )
    .unwrap();
    let t = crate::transcripts::store(&conn, "team/eng-denyrule", "denied body", None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-deny-uniq", &t.id, None, None).unwrap();
    let req = make_tools_call("memory_replay", json!({"memory_id": "mem-deny-uniq"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("replay denied") || msg.contains("denied"));
    crate::permissions::clear_active_permission_rules_for_test();
}

/// Authz — replay Ask returns the pending payload. Uses
/// `team/eng-askrule` to avoid colliding with other tests.
#[test]
fn chunkc_replay_ask_returns_pending_payload() {
    let _gate = chunkc_lock_perms();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Advisory,
    );
    crate::permissions::set_active_permission_rules(vec![crate::permissions::PermissionRule {
        namespace_pattern: "team/eng-askrule".to_string(),
        op: "memory_replay".to_string(),
        agent_pattern: "*".to_string(),
        decision: crate::permissions::RuleDecision::Ask,
        reason: Some("chunkc: confirm replay".to_string()),
    }]);
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let now = chrono::Utc::now().to_rfc3339();
    // v0.7.0 #1075 — world-readable scope so the visibility gate passes.
    // #2633 — was the literal `"public"`, which is NOT a `MemoryScope`; it
    // only passed because the pre-#2633 read path treated any unrecognised
    // token as world-readable. `collective` is the real world-readable scope.
    // exercising the permission-rule Ask branch this test pins.
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at, metadata)
         VALUES (?1, 'short', 'team/eng-askrule', ?2, 'body', ?3, ?3, '{\"scope\":\"collective\"}')",
        rusqlite::params!["mem-ask-uniq", "title-mem-ask-uniq", now],
    )
    .unwrap();
    let t = crate::transcripts::store(&conn, "team/eng-askrule", "ask body", None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-ask-uniq", &t.id, None, None).unwrap();
    let req = make_tools_call("memory_replay", json!({"memory_id": "mem-ask-uniq"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["status"], "ask");
    assert_eq!(payload["action"], "replay");
    crate::permissions::clear_active_permission_rules_for_test();
}
