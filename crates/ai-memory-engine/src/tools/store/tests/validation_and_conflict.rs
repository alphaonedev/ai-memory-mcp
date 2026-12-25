// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core validation, conflict modes, and autonomy-skip tests for `handle_store`.

#![cfg(test)]
#![allow(clippy::too_many_lines)]

use super::*;

// OnConflict::parse: all valid + invalid
#[test]
fn on_conflict_parse_variants() {
    assert_eq!(OnConflict::parse("error").unwrap(), OnConflict::Error);
    assert_eq!(OnConflict::parse("merge").unwrap(), OnConflict::Merge);
    assert_eq!(OnConflict::parse("version").unwrap(), OnConflict::Version);
    assert!(OnConflict::parse("nope").is_err());
}

// default_on_conflict_for_client: matrix
#[test]
fn default_on_conflict_for_client_matrix() {
    assert_eq!(default_on_conflict_for_client(None), OnConflict::Merge);
    assert_eq!(
        default_on_conflict_for_client(Some("ai:claude-code@host:pid-1")),
        OnConflict::Error
    );
    assert_eq!(
        default_on_conflict_for_client(Some("AI:Claude-Code@whatever")),
        OnConflict::Error,
        "case-insensitive prefix match"
    );
    assert_eq!(
        default_on_conflict_for_client(Some("ai:ai-memory-cli/v2-something")),
        OnConflict::Error
    );
    assert_eq!(
        default_on_conflict_for_client(Some("ai:unknown-client@host:pid-1")),
        OnConflict::Merge
    );
}

// A. happy path — no embedder, no LLM, no hooks
#[test]
fn happy_path_basic_store() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let resp = handle_store(
        &conn,
        &db_path,
        &base_params("first"),
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect("ok");
    assert!(resp["id"].is_string());
    assert_eq!(resp["title"].as_str(), Some("first"));
    assert_eq!(resp["agent_id"].as_str(), Some("ai:alice"));
}

/// #8443 security M1: a caller-supplied `content_principal` is stripped at
/// the MCP store ingress; the server alone stamps the marker.
#[test]
fn caller_supplied_content_principal_is_stripped_on_store_8443() {
    let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
    let conn = fresh_conn();
    let ttl = ResolvedTtl::default();
    for forged in ["owner", "ai:attacker"] {
        let mut params = base_params(&format!("forged-{forged}"));
        params["metadata"] = json!({"content_principal": forged});
        let resp = handle_store(
            &conn,
            &db_path(),
            &params,
            None,
            None,
            None,
            &ttl,
            false,
            None,
            None,
            None,
        )
        .expect("ok");
        let id = resp["id"].as_str().expect("id");
        let mem = db::get(&conn, id).expect("get").expect("row");
        assert!(
            mem.metadata.get("content_principal").is_none(),
            "forged marker {forged:?} must not persist: {}",
            mem.metadata
        );
    }
}

// A. happy path — Embedder Some-branch (semantic write)
#[test]
fn happy_path_with_embedder() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mock = MockEmbedder::new_local().expect("mock");
    let idx = VectorIndex::empty();
    let resp = handle_store(
        &conn,
        &db_path,
        &base_params("embedded"),
        Some(&mock as &dyn Embed),
        None,
        Some(&idx),
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect("ok");
    let id = resp["id"].as_str().unwrap();
    // embedding written
    let emb = db::get_embedding(&conn, id).expect("ok").expect("some");
    assert_eq!(emb.len(), 384);
}

// B. validation — missing title
#[test]
fn missing_title_errors() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let err = handle_store(
        &conn,
        &db_path,
        &json!({"content": "body"}),
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("title"));
}

// B. validation — missing content
#[test]
fn missing_content_errors() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let err = handle_store(
        &conn,
        &db_path,
        &json!({"title": "t"}),
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("content"));
}

// B. validation — invalid tier
#[test]
fn invalid_tier_errors() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("bt");
    params["tier"] = json!("flibbertigibbet");
    let err = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .unwrap_err();
    assert!(err.contains("invalid tier"));
}

// B. validation — invalid title (empty)
#[test]
fn empty_title_errors() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("x");
    params["title"] = json!("");
    let err = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .unwrap_err();
    assert!(!err.is_empty());
}

// B. validation — invalid namespace
#[test]
fn invalid_namespace_errors() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("ns");
    params["namespace"] = json!("has space");
    let err = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .unwrap_err();
    assert!(!err.is_empty());
}

// B. validation — invalid priority
#[test]
fn invalid_priority_errors() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("p");
    params["priority"] = json!(99);
    let err = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .unwrap_err();
    assert!(!err.is_empty());
}

// B. validation — invalid on_conflict
#[test]
fn invalid_on_conflict_errors() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("oc");
    params["on_conflict"] = json!("bogus");
    let err = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .unwrap_err();
    assert!(err.contains("invalid on_conflict"));
}

// B. priority i64 → i32 saturate (extreme value handled, validation catches it)
#[test]
fn priority_extreme_saturates_and_validates() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("p");
    params["priority"] = json!(9_999_999_999_i64);
    let err = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .unwrap_err();
    assert!(!err.is_empty());
}

// OnConflict::Error path — second store with same title errors
#[test]
fn on_conflict_error_rejects_duplicate() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("dup");
    params["on_conflict"] = json!("error");
    let _ = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .expect("first");
    let err = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .unwrap_err();
    assert!(err.contains("CONFLICT"));
}

// OnConflict::Version path — second store gets suffixed title
#[test]
fn on_conflict_version_suffixes_title() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("ver");
    params["on_conflict"] = json!("version");
    let r1 = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .expect("first");
    let r2 = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .expect("second");
    assert_eq!(r1["title"].as_str(), Some("ver"));
    assert_ne!(r2["title"].as_str(), Some("ver"));
    assert!(r2["title"].as_str().unwrap().contains("ver"));
}

// OnConflict::Merge (legacy default) — dedup branch yields duplicate=true
#[test]
fn on_conflict_merge_dedup_branch() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("merged");
    params["on_conflict"] = json!("merge");
    let r1 = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .expect("first");
    let r2 = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .expect("second");
    assert_eq!(r1["id"], r2["id"], "dedup yields same id");
    assert_eq!(r2["duplicate"].as_bool(), Some(true));
}

/// v0.7.x issue #1592 regression — a downgrade-attempt upsert
/// (`tier=short` over an existing `long` row, merge mode) must echo
/// the POST-WRITE tier. Storage correctly enforces monotonicity
/// (keeps max); pre-#1592 the response echoed the REQUESTED tier
/// ("short") while the row stayed "long" — a wire-truthfulness lie.
#[test]
fn issue_1592_upsert_response_echoes_stored_tier_not_requested() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();

    // Seed a LONG-tier row.
    let mut first = base_params("tier-echo-1592");
    first["tier"] = json!(Tier::Long.as_str());
    first["on_conflict"] = json!("merge");
    let r1 = handle_store(
        &conn, &db_path, &first, None, None, None, &ttl, false, None, None, None,
    )
    .expect("seed long row");
    assert_eq!(r1["tier"].as_str(), Some(Tier::Long.as_str()));

    // Downgrade-attempt upsert: request SHORT over the LONG row.
    let mut second = base_params("tier-echo-1592");
    second["tier"] = json!(Tier::Short.as_str());
    second["on_conflict"] = json!("merge");
    let r2 = handle_store(
        &conn, &db_path, &second, None, None, None, &ttl, false, None, None, None,
    )
    .expect("downgrade-attempt upsert");
    assert_eq!(r2["duplicate"].as_bool(), Some(true));
    assert_eq!(r2["action"].as_str(), Some("updated existing memory"));

    // The stored row kept its LONG tier (monotonicity)...
    let row_id = r2["id"].as_str().expect("id");
    let stored = db::get(&conn, row_id).expect("get").expect("row exists");
    assert_eq!(stored.tier, Tier::Long, "storage keeps max tier");
    // ...and the response now reports the SAME (post-write) tier.
    assert_eq!(
        r2["tier"].as_str(),
        Some(Tier::Long.as_str()),
        "#1592: response.tier must equal the stored tier, not the requested one"
    );
    assert_eq!(
        r2["namespace"].as_str(),
        Some(stored.namespace.as_str()),
        "namespace echo comes from the post-write row too"
    );
}

// Merge dedup with embedder — content_changed triggers re-embed
#[test]
fn merge_dedup_reembeds_on_content_change() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mock = MockEmbedder::new_local().expect("mock");
    let idx = VectorIndex::empty();
    let mut params = base_params("dup-emb");
    params["on_conflict"] = json!("merge");
    let _ = handle_store(
        &conn,
        &db_path,
        &params,
        Some(&mock as &dyn Embed),
        None,
        Some(&idx),
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect("first");
    // Change content for the second call to drive content_changed=true
    params["content"] = json!("Now this is a brand new body that differs from the first.");
    let r2 = handle_store(
        &conn,
        &db_path,
        &params,
        Some(&mock as &dyn Embed),
        None,
        Some(&idx),
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect("second");
    assert_eq!(r2["duplicate"].as_bool(), Some(true));

    params["content"] =
        json!("A third body proves re-embedding also works without an in-memory index.");
    let r3 = handle_store(
        &conn,
        &db_path,
        &params,
        Some(&mock as &dyn Embed),
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect("third merge without vector index");
    assert_eq!(r3["duplicate"].as_bool(), Some(true));
}

// E. idempotency — same write twice produces same id under Merge default
#[test]
fn idempotent_merge_default_for_unknown_client() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    // Unknown client → Merge default
    let params = base_params("idem");
    let r1 = handle_store(
        &conn,
        &db_path,
        &params,
        None,
        None,
        None,
        &ttl,
        false,
        Some("ai:unknown@host"),
        None,
        None,
    )
    .expect("first");
    let r2 = handle_store(
        &conn,
        &db_path,
        &params,
        None,
        None,
        None,
        &ttl,
        false,
        Some("ai:unknown@host"),
        None,
        None,
    )
    .expect("second");
    assert_eq!(r1["id"], r2["id"]);
}

// scope (#151) — metadata.scope path
#[test]
fn scope_validated_and_merged_into_metadata() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("scoped");
    params["scope"] = json!("team");
    let resp = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .expect("ok");
    let mem = db::get(&conn, resp["id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(mem.metadata["scope"].as_str(), Some("team"));
}

// metadata.agent_id passthrough (alternative location)
#[test]
fn agent_id_via_metadata_inline() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let resp = handle_store(
        &conn,
        &db_path,
        &json!({
            "title": "mid",
            "content": "long enough content body for the post-store autonomy hook gate",
            "namespace": "ns",
            "metadata": {"agent_id": "ai:bob"},
        }),
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect("ok");
    assert_eq!(resp["agent_id"].as_str(), Some("ai:bob"));
}

// Hooks-skipped-reason="disabled" branch — autonomous_hooks=false
#[test]
fn autonomy_hook_skipped_disabled_no_field_when_off() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let resp = handle_store(
        &conn,
        &db_path,
        &base_params("auto-off"),
        None,
        None,
        None,
        &ttl,
        false, // hooks disabled
        None,
        None,
        None,
    )
    .expect("ok");
    // Field only emitted when autonomous_hooks=true; off => absent
    assert!(resp.get("autonomy_hook_skipped").is_none());
}

// Hooks enabled but no LLM → "no_llm" reason surfaced
#[test]
fn autonomy_hook_skipped_no_llm_reason() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let resp = handle_store(
        &conn,
        &db_path,
        &base_params("no-llm"),
        None,
        None,
        None,
        &ttl,
        true, // hooks enabled
        None,
        None,
        None,
    )
    .expect("ok");
    assert_eq!(resp["autonomy_hook_skipped"].as_str(), Some("no_llm"));
}

// Hooks enabled, content_too_short
#[test]
fn autonomy_hook_skipped_content_too_short() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    // Stub LLM via `new_for_testing` (no Ollama liveness check, so the
    // test runs in CI without an Ollama daemon). The skip-reason
    // waterfall returns `content_too_short` BEFORE any RPC fires, so
    // the client itself never touches the network.
    let llm = Some(crate::llm::OllamaClient::new_for_testing("dummy-model"));
    let resp = handle_store(
        &conn,
        &db_path,
        &json!({
            "title": "tiny",
            "content": "short",
            "namespace": "ns",
        }),
        None,
        llm.as_ref(),
        None,
        &ttl,
        true,
        None,
        None,
        None,
    )
    .expect("ok");
    assert_eq!(
        resp["autonomy_hook_skipped"].as_str(),
        Some("content_too_short")
    );
}
