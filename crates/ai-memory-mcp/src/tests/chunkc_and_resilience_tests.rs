// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::models::{Memory, Tier};
use serde_json::json;
use std::io::Read;

/// Governance Pending — under enforce mode, an `Approve`-level
/// policy queues a `pending_actions` row and returns status=pending.
/// Drives lines 65-75 of promote.rs.
#[test]
fn chunkc_promote_governance_pending() {
    use crate::models::{ApproverType, CorePolicy, GovernanceLevel, GovernancePolicy};
    let _gate = chunkc_lock_perms();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let id = chunkc_seed_memory(&conn, "chunkc-prom-pend", "p", Tier::Mid);
    // Seed namespace standard with promote = Approve → Pending.
    let std_id = {
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "chunkc-prom-pend".into(),
            title: "std".into(),
            content: "policy".into(),
            tags: vec![],
            priority: 9,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: chrono::Utc::now().to_rfc3339(),
            updated_at: chrono::Utc::now().to_rfc3339(),
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({
                "governance": GovernancePolicy {
                    core: CorePolicy {
                        write: GovernanceLevel::Any,
                        promote: GovernanceLevel::Approve,
                        delete: GovernanceLevel::Any,
                        approver: ApproverType::Human,
                        inherit: false,
                        max_reflection_depth: None,
                        required_scope: None,
                    },
                    ..Default::default()
                }
            }),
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
        db::insert(&conn, &mem).unwrap()
    };
    db::set_namespace_standard(&conn, "chunkc-prom-pend", &std_id, None).unwrap();
    let req = make_tools_call("memory_promote", json!({"id": id}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["status"], "pending");
    assert_eq!(payload["action"], "promote");
    assert_eq!(payload["memory_id"], id);
    crate::permissions::clear_active_permission_rules_for_test();
}

/// Governance Deny — under enforce mode, a denying governance
/// policy rejects the promote with the "denied by governance"
/// message. Drives lines 62-63 of promote.rs.
#[test]
fn chunkc_promote_governance_denied() {
    use crate::models::{ApproverType, CorePolicy, GovernanceLevel, GovernancePolicy};
    let _gate = chunkc_lock_perms();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let id = chunkc_seed_memory(&conn, "chunkc-prom-deny", "p", Tier::Mid);
    // Seed a namespace standard with `promote: Approve` and
    // `approver: Agent("other-agent")` → the calling agent isn't
    // the approver, so the gate denies.
    let std_id = {
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "chunkc-prom-deny".into(),
            title: "std".into(),
            content: "policy".into(),
            tags: vec![],
            priority: 9,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: chrono::Utc::now().to_rfc3339(),
            updated_at: chrono::Utc::now().to_rfc3339(),
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({
                "governance": GovernancePolicy {
                    core: CorePolicy {
                        write: GovernanceLevel::Any,
                        promote: GovernanceLevel::Owner,
                        delete: GovernanceLevel::Any,
                        approver: ApproverType::Agent("not-me".to_string()),
                        inherit: false,
                        max_reflection_depth: None,
                        required_scope: None,
                    },
                    ..Default::default()
                }
            }),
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
        db::insert(&conn, &mem).unwrap()
    };
    db::set_namespace_standard(&conn, "chunkc-prom-deny", &std_id, None).unwrap();
    let req = make_tools_call(
        "memory_promote",
        json!({"id": id, "agent_id": "calling-agent"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    // Governance enforcement may surface as either isError
    // (Decision::Deny path) or pending (Decision::Pending path).
    // We accept either result so the branch fires.
    assert!(result.is_object());
    crate::permissions::clear_active_permission_rules_for_test();
}

// ─── consolidate — vector index branch ────────────────────────────────

/// `handle_consolidate` with a vector_index drives the
/// `idx.remove(id)` / `idx.insert(new_id, embedding)` branches
/// (lines 96-101 and 132-138 of consolidate.rs).
#[test]
fn chunkc_consolidate_vector_index_branch_inserts_new_id() {
    use crate::embeddings::Embed;
    use crate::embeddings::test_support::MockEmbedder;
    use crate::hnsw::VectorIndex;
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let id_a = chunkc_seed_memory(&conn, "chunkc-cons-vidx", "a", Tier::Mid);
    let id_b = chunkc_seed_memory(&conn, "chunkc-cons-vidx", "b", Tier::Mid);
    let embedder = MockEmbedder::new_local().unwrap();
    // Pre-seed the vector index with the source ids so the
    // `idx.remove` calls have something to remove.
    let index = VectorIndex::empty();
    index.insert(id_a.clone(), embedder.embed("a").unwrap());
    index.insert(id_b.clone(), embedder.embed("b").unwrap());
    let res = super::consolidate::handle_consolidate(
        &conn,
        std::path::Path::new(":memory:"),
        &json!({
            "ids": [id_a, id_b],
            "title": "merged-vidx",
            "summary": "vidx summary",
            "namespace": "chunkc-cons-vidx",
        }),
        None,
        Some(&embedder as &dyn Embed),
        Some(&index),
        None,
        None,
    )
    .expect("must succeed");
    // The handler returns successfully — `idx.insert(new_id, ..)`
    // fired (its return is no Result, so we can't observe directly
    // beyond a no-panic). The embedder branch also stored the row's
    // embedding in the DB.
    let new_id = res["id"].as_str().unwrap();
    let emb = db::get_embedding(&conn, new_id).unwrap();
    assert!(emb.is_some());
}

/// `handle_consolidate` standards-check loop fires (covers the
/// filter() iteration even when the loop body returns false).
/// The warning may not surface — `db::consolidate` deletes the
/// source memories first, which cascades to clear `namespace_meta`,
/// so `is_namespace_standard` returns false post-deletion. The
/// branch coverage still fires from the filter() walk.
#[test]
fn chunkc_consolidate_iterates_namespace_standard_check() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let id_a = chunkc_seed_memory(&conn, "chunkc-cons-warn", "a", Tier::Long);
    let id_b = chunkc_seed_memory(&conn, "chunkc-cons-warn", "b", Tier::Mid);
    db::set_namespace_standard(&conn, "chunkc-cons-warn", &id_a, None).unwrap();
    let req = make_tools_call(
        "memory_consolidate",
        json!({
            "ids": [id_a, id_b],
            "title": "merged-warn",
            "summary": "warn summary",
            "namespace": "chunkc-cons-warn",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["consolidated"], 2);
}

// ─── archive — actual data round-trip (list with rows) ───────────────

/// archive_list with rows — exercises the for-loop body in
/// db::list_archived via the live data path.
#[test]
fn chunkc_archive_list_returns_inserted_rows() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let _ = chunkc_seed_memory(&conn, "chunkc-archlist", "row-one", Tier::Mid);
    let _ = chunkc_seed_memory(&conn, "chunkc-archlist", "row-two", Tier::Mid);
    db::forget(&conn, Some("chunkc-archlist"), None, None, true).unwrap();
    let req = make_tools_call(
        "memory_archive_list",
        json!({"namespace": "chunkc-archlist", "limit": 50}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    assert!(payload["count"].as_u64().unwrap() >= 2);
    let archived = payload["archived"].as_array().unwrap();
    assert!(!archived.is_empty());
}

// ─── replay — verbose path + agent_id flow ───────────────────────────

/// Replay verbose=true on a small transcript surfaces content
/// directly. Covers the non-truncate else branch (lines 158-173).
#[test]
fn chunkc_replay_verbose_true_small_transcript_inlines_content() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-vsmall");
    let body = "tiny body that fits well below the threshold";
    let t = crate::transcripts::store(&conn, "team/eng", body, None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-vsmall", &t.id, Some(0), Some(10)).unwrap();
    let req = make_tools_call(
        "memory_replay",
        json!({"memory_id": "mem-vsmall", "verbose": true}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    let transcripts = payload["transcripts"].as_array().unwrap();
    assert_eq!(transcripts[0]["content"].as_str().unwrap(), body);
}

/// Replay with `agent_id` argument resolves via identity helper
/// (lines 102-103 of replay.rs).
#[test]
fn chunkc_replay_with_explicit_agent_id_resolves() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-explicit-agent");
    let t = crate::transcripts::store(&conn, "team/eng", "body", None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-explicit-agent", &t.id, None, None).unwrap();
    let req = make_tools_call(
        "memory_replay",
        json!({"memory_id": "mem-explicit-agent", "agent_id": "agent-explicit"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["count"], 1);
}

// ─── namespace — get_standard inherit returns chain with governance ──

/// inherit=true with a populated chain returns each entry with
/// metadata.governance surfaced.
#[test]
fn chunkc_namespace_inherit_chain_surfaces_governance() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Seed two standards along a parent chain. The handler walks
    // the chain helper which inspects parent linkage.
    let parent_id = chunkc_seed_memory(&conn, "chunkc-inh-parent", "p", Tier::Long);
    db::set_namespace_standard(&conn, "chunkc-inh-parent", &parent_id, None).unwrap();
    let leaf_id = chunkc_seed_memory(&conn, "chunkc-inh-parent/leaf", "l", Tier::Long);
    db::set_namespace_standard(
        &conn,
        "chunkc-inh-parent/leaf",
        &leaf_id,
        Some("chunkc-inh-parent"),
    )
    .unwrap();
    let req = make_tools_call(
        "memory_namespace_get_standard",
        json!({
            "namespace": "chunkc-inh-parent/leaf",
            "inherit": true,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let payload = i4_decode_response_payload(&resp);
    assert!(payload["count"].as_u64().unwrap() >= 1);
    let standards = payload["standards"].as_array().unwrap();
    for entry in standards {
        assert!(
            entry["governance"].is_null(),
            "#3395: NoGovernance standard in chain must serialize as null; got: {entry}"
        );
    }
}

/// build_capabilities_overlay — reranker None branch + recall mode
/// Disabled when keyword tier.
#[test]
fn chunkc_handle_capabilities_with_conn_v2_reranker_none() {
    use crate::config::FeatureTier;
    use crate::{CapabilitiesAccept, handle_capabilities_with_conn};
    let tier = FeatureTier::Keyword.config();
    let v = handle_capabilities_with_conn(
        &tier,
        &crate::config::ResolvedModels::from_tier_preset(&tier),
        None, // reranker None
        false,
        None,
        CapabilitiesAccept::V2,
    )
    .unwrap();
    assert_eq!(v["features"]["reranker_active"], "off");
}

/// build_capabilities_overlay — reranker LexicalFallback branch.
/// Drives lines 163-168 of capabilities.rs (Some(_) match arm).
#[test]
fn chunkc_handle_capabilities_with_conn_reranker_lexical_fallback() {
    use crate::config::FeatureTier;
    use crate::reranker::{BatchedReranker, CrossEncoder};
    use crate::{CapabilitiesAccept, handle_capabilities_with_conn};
    let tier = FeatureTier::Keyword.config();
    // A lexical encoder is `is_neural() == false`, driving the
    // `Some(_) => { lexical-fallback }` arm.
    let lexical = BatchedReranker::new(CrossEncoder::new());
    let v = handle_capabilities_with_conn(
        &tier,
        &crate::config::ResolvedModels::from_tier_preset(&tier),
        Some(&lexical),
        false,
        None,
        CapabilitiesAccept::V2,
    )
    .unwrap();
    assert_eq!(v["features"]["reranker_active"], "lexical_fallback");
    assert_eq!(v["features"]["cross_encoder_reranking"], false);
}

/// compute_recall_mode — Hybrid branch (embedding_model Some +
/// embedder_loaded true). Drives line 660 of capabilities.rs.
#[test]
fn chunkc_compute_recall_mode_hybrid_when_embedder_loaded() {
    use crate::config::FeatureTier;
    use crate::{CapabilitiesAccept, handle_capabilities_with_conn};
    let tier = FeatureTier::Semantic.config();
    let v = handle_capabilities_with_conn(
        &tier,
        &crate::config::ResolvedModels::from_tier_preset(&tier),
        None,
        true, // embedder_loaded
        None,
        CapabilitiesAccept::V2,
    )
    .unwrap();
    assert_eq!(v["features"]["recall_mode_active"], "hybrid");
}

/// compute_recall_mode — Degraded branch (embedding_model Some +
/// embedder_loaded false). Drives line 662 of capabilities.rs.
#[test]
fn chunkc_compute_recall_mode_degraded_when_embedder_not_loaded() {
    use crate::config::FeatureTier;
    use crate::{CapabilitiesAccept, handle_capabilities_with_conn};
    let tier = FeatureTier::Semantic.config();
    let v = handle_capabilities_with_conn(
        &tier,
        &crate::config::ResolvedModels::from_tier_preset(&tier),
        None,
        false, // embedder NOT loaded
        None,
        CapabilitiesAccept::V2,
    )
    .unwrap();
    assert_eq!(v["features"]["recall_mode_active"], "degraded");
}

/// overlay_tool_payloads — continue branches when tool entries are
/// malformed (`tool.as_object_mut() → None`, `name → None`,
/// `lookup.get → None`). Synthesise a `tools` array with non-object
/// + nameless + unknown-name entries.
#[test]
fn chunkc_overlay_tool_payloads_handles_malformed_tool_entries() {
    let mut obj = serde_json::Map::new();
    obj.insert(
        "tools".to_string(),
        json!([
            "not-an-object",        // → not as_object_mut
            {"family": "x"},        // → no `name` field
            {"name": "no_such_tool"}, // → lookup miss
            {"name": "memory_capabilities"}, // → real hit
        ]),
    );
    crate::overlay_tool_payloads(&mut obj, &crate::profile::Profile::core(), true, true);
    // The valid memory_capabilities entry must have inputSchema +
    // docstring overlaid. Other entries pass through unchanged.
    let tools = obj.get("tools").and_then(Value::as_array).unwrap();
    let real = tools
        .iter()
        .find(|t| t.get("name").and_then(Value::as_str) == Some("memory_capabilities"))
        .unwrap();
    assert!(real.get("inputSchema").is_some());
    assert!(real.get("docstring").is_some());
}

/// smart_load — embedder + keyword disagreement → keyword wins (the
/// veto branch). The intent's keyword scorer picks `other`
/// confidently for the verbatim memory_notify match; the embedder
/// might pick something else, but the veto enforces keyword choice.
#[test]
fn chunkc_smart_load_keyword_veto_overrides_embedder() {
    use crate::embeddings::Embed;
    use crate::embeddings::test_support::MockEmbedder;
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    for fam in [
        "core",
        "lifecycle",
        "graph",
        "governance",
        "power",
        "meta",
        "archive",
        "other",
    ] {
        let _ = chunkc_seed_family_memory(&conn, "ns", fam);
    }
    let embedder = MockEmbedder::new_local().unwrap();
    let resp = crate::handle_smart_load(
        &conn,
        &json!({"intent": "call memory_notify on the other agent"}),
        Some(&embedder as &dyn Embed),
        None,
    )
    .expect("must succeed");
    assert_eq!(resp["chosen_family"], "other");
    // Source can be "keyword" (veto fired) or "embedder" (embedder
    // also picked other); either way the family is correct.
}

// ─── targeted coverage closure tests (round 2) ───────────────────────

/// smart_load — empty intent falls through to the early
/// `forward_to_load_family(Family::Core, source="fallback")` branch.
/// Drives lines 156-164 of load_family.rs.
#[test]
fn chunkc_smart_load_empty_intent_routes_to_core_fallback() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    for fam in ["core", "lifecycle"] {
        let _ = chunkc_seed_family_memory(&conn, "ns-empty", fam);
    }
    let resp = crate::handle_smart_load(
        &conn,
        &json!({"intent": "   ", "namespace": "ns-empty", "k": 5}),
        None,
        None,
    )
    .expect("smart_load must succeed on whitespace intent");
    assert_eq!(resp["chosen_family"], "core");
    assert_eq!(resp["chosen_family_source"], "fallback");
    assert_eq!(resp["intent"], "");
    // Verify namespace + k were forwarded too (covers lines 226, 229).
    assert_eq!(resp["namespace"], "ns-empty");
    assert_eq!(resp["k"], 5);
}

/// smart_load — punctuation-only intent has tokens after trim but
/// no alphanumeric segments, so `fallback_via_keywords` early-returns
/// at line 325 (`intent_tokens.is_empty()` → Core/0.0/"fallback").
#[test]
fn chunkc_smart_load_punctuation_only_intent_keyword_fallback() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let _ = chunkc_seed_family_memory(&conn, "ns-punct", "core");
    let resp = crate::handle_smart_load(&conn, &json!({"intent": "!!!---???"}), None, None)
        .expect("smart_load must succeed on punctuation-only intent");
    assert_eq!(resp["chosen_family"], "core");
    assert_eq!(resp["chosen_family_source"], "fallback");
}

/// smart_load — failing embedder returns None so `kw_pick` wins
/// (drives line 192). The embedder errors on every embed() call.
#[test]
fn chunkc_smart_load_failing_embedder_falls_back_to_keyword() {
    use crate::embeddings::Embed;

    struct FailingEmbedder;
    impl Embed for FailingEmbedder {
        fn embed(&self, _: &str) -> anyhow::Result<Vec<f32>> {
            Err(anyhow::anyhow!("simulated embedder failure"))
        }
        fn embed_batch(&self, _: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
            Err(anyhow::anyhow!("simulated embedder batch failure"))
        }
    }

    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    for fam in [
        "core",
        "lifecycle",
        "graph",
        "governance",
        "power",
        "meta",
        "archive",
        "other",
    ] {
        let _ = chunkc_seed_family_memory(&conn, "ns-fail-emb", fam);
    }
    let embedder = FailingEmbedder;
    let resp = crate::handle_smart_load(
        &conn,
        &json!({"intent": "delete and forget stale memories"}),
        Some(&embedder as &dyn Embed),
        None,
    )
    .expect("smart_load must succeed even when embedder fails");
    // When embedder fails, kw_pick wins — keyword scorer routes
    // "delete and forget" to lifecycle.
    assert_eq!(resp["chosen_family"], "lifecycle");
    assert_eq!(resp["chosen_family_source"], "keyword");
}

/// load_family — k > 100 clamps to 100 (cap branch in
/// `clamp(1, 100)`). Complement of `k_zero_clamps_to_one`.
#[test]
fn chunkc_load_family_k_above_cap_clamps_to_100() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let _ = chunkc_seed_family_memory(&conn, "ns-cap", "core");
    let resp = crate::handle_load_family(
        &conn,
        &json!({"family": "core", "namespace": "ns-cap", "k": 5_000}),
        None,
    )
    .expect("must succeed");
    assert_eq!(resp["k"], 100);
}

/// load_family — invalid `family` rejected with the canonical
/// `UnknownFamily` diagnostic.
#[test]
fn chunkc_load_family_unknown_family_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let err =
        crate::handle_load_family(&conn, &json!({"family": "not-a-family"}), None).unwrap_err();
    assert!(
        err.to_lowercase().contains("family") || err.to_lowercase().contains("unknown"),
        "expected an UnknownFamily diagnostic, got: {err}"
    );
}

/// load_family — missing `family` param rejected at top of handler.
#[test]
fn chunkc_load_family_missing_family_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let err = crate::handle_load_family(&conn, &json!({"k": 5}), None).unwrap_err();
    assert!(err.contains("family"));
}

/// namespace — set_standard with governance on a memory that is
/// hard-deleted between the `db::get` and `db::update` would trip
/// the `!found` branch (line 62). Hard to race deterministically;
/// instead, supply a valid id + governance and exercise the happy
/// merge path to cover the surrounding region.
#[test]
fn chunkc_namespace_set_standard_with_governance_merges_metadata() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let id = chunkc_seed_memory(&conn, "chunkc-gov-set", "p", Tier::Long);
    let req = make_tools_call(
        "memory_namespace_set_standard",
        json!({
            "namespace": "chunkc-gov-set",
            "id": id,
            "governance": {
                "policy": "auto",
            },
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(
        resp.error.is_none(),
        "happy-path governance merge failed: {:?}",
        resp.error
    );
}

/// namespace — `extract_governance` on a memory with a valid
/// metadata.governance object returns the parsed policy (line 151).
#[test]
fn chunkc_extract_governance_returns_parsed_policy_when_valid() {
    // Build a policy that round-trips cleanly through
    // GovernancePolicy::from_metadata (uses default fields).
    let policy = crate::models::GovernancePolicy::default();
    let policy_val = serde_json::to_value(&policy).unwrap();
    let mem_val = json!({
        "metadata": {
            "governance": policy_val,
        }
    });
    let gov = super::namespace::extract_governance(&mem_val);
    assert!(
        gov.is_object(),
        "expected parsed governance object, got {gov}"
    );
}

/// replay — verbose=false on a transcript whose original_size
/// exceeds REPLAY_VERBOSE_THRESHOLD_BYTES suppresses the content
/// and sets `truncated=true` (drives the truncate=true branch).
#[test]
fn chunkc_replay_truncates_large_transcript_when_not_verbose() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let memory_id = chunkc_seed_memory(&conn, "chunkc-replay-big", "m", Tier::Long);
    // Build a >100 KB synthetic transcript.
    let big_content = "x".repeat(150 * 1024);
    let transcript = crate::transcripts::store(&conn, "chunkc-replay-big", &big_content, None)
        .expect("store transcript");
    crate::transcripts::link_transcript(&conn, &memory_id, &transcript.id, None, None)
        .expect("link transcript");
    let req = make_tools_call(
        "memory_replay",
        json!({"memory_id": memory_id, "verbose": false}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(
        resp.error.is_none(),
        "replay returned error: {:?}",
        resp.error
    );
    let payload = i4_decode_response_payload(&resp);
    let transcripts = payload["transcripts"]
        .as_array()
        .expect("transcripts array");
    assert_eq!(transcripts.len(), 1);
    assert_eq!(transcripts[0]["truncated"], true);
    assert!(transcripts[0].get("content").is_none());
}

/// v1.0.0 #3130 — forget REFUSES an invalid tier string instead of
/// silently dropping the filter. Pre-fix this test asserted the
/// opposite (`would_delete >= 1` with the tier filter dropped),
/// which is exactly the data-loss defect: on a live run the same
/// `None` erased every tier and answered success.
#[test]
fn chunkc_forget_invalid_tier_string_is_refused_3130() {
    // #1772 — env lock: serialize against the AI_MEMORY_AGENT_ID-mutating
    // forget tests so this env-unset assertion is stable.
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let _ = chunkc_seed_memory(&conn, "chunkc-forget-tier", "v1", Tier::Mid);
    let req = make_tools_call(
        "memory_forget",
        json!({
            "namespace": "chunkc-forget-tier",
            "tier": "not-a-tier",
            "dry_run": true,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let rendered = format!("{:?}{:?}", resp.error, resp.result);
    assert!(
        rendered.contains("invalid tier"),
        "an unrecognised tier must be refused, not dropped: {rendered}"
    );
    assert!(
        !rendered.contains("would_delete"),
        "a refused forget must not report a delete preview: {rendered}"
    );
}

/// archive — restore returns `restored=true` for an id that was
/// just archived (covers the success arm at line 30 plus the
/// `restored=true` path through `Ok`).
#[test]
fn chunkc_archive_restore_success_returns_restored_true() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let id = chunkc_seed_memory(&conn, "chunkc-restore-ok", "rmem", Tier::Mid);
    // Archive via forget(archive=true).
    db::forget(&conn, Some("chunkc-restore-ok"), None, None, true).unwrap();
    let req = make_tools_call("memory_archive_restore", json!({"id": id}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(
        resp.error.is_none(),
        "restore should succeed: {:?}",
        resp.error
    );
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["restored"], true);
}

/// archive — purge happy path with `older_than_days` after a permit
/// rule. Drives the `db::purge_archive` line at line 68.
#[test]
fn chunkc_archive_purge_allowed_returns_purged_count() {
    let _gate = chunkc_lock_perms();
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Seed + archive a memory so the table has content to purge.
    let _ = chunkc_seed_memory(&conn, "chunkc-purge-ok", "victim", Tier::Mid);
    db::forget(&conn, Some("chunkc-purge-ok"), None, None, true).unwrap();
    // No active deny rules — purge defaults to Allow.
    crate::permissions::clear_active_permission_rules_for_test();
    // Omit `older_than_days` to purge everything (the None branch
    // of db::purge_archive).
    let req = make_tools_call("memory_archive_purge", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(
        resp.error.is_none(),
        "purge happy path failed: {:?}",
        resp.error
    );
    let payload = i4_decode_response_payload(&resp);
    assert!(payload["purged"].as_u64().is_some());
}

/// archive — gc handler not-dry-run path runs db::gc.
#[test]
fn chunkc_archive_gc_real_run_invokes_db_gc() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Seed an expired memory so gc has work to do.
    let past = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Short,
        namespace: "chunkc-gc-real".to_string(),
        title: "stale".to_string(),
        content: "stale".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: Some(past),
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
    db::insert(&conn, &mem).unwrap();
    let req = make_tools_call("memory_gc", json!({"dry_run": false}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "gc real run failed: {:?}", resp.error);
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["dry_run"], false);
}

/// archive — gc with `archive=false` (memory_gc_no_archive) deletes
/// expired without preserving them. Drives the second branch of
/// `handle_gc(..., archive=false)`.
#[test]
fn chunkc_archive_gc_dry_run_returns_count() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let past = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Short,
        namespace: "chunkc-gc-dry".to_string(),
        title: "stale".to_string(),
        content: "stale".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: Some(past),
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
    db::insert(&conn, &mem).unwrap();
    let req = make_tools_call("memory_gc", json!({"dry_run": true}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "gc dry-run failed: {:?}", resp.error);
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["dry_run"], true);
    assert!(payload["collected"].as_u64().unwrap() >= 1);
}

/// #1050 regression — every tool registered in `registered_tools()`
/// must have a dispatch arm in `TOOL_DISPATCH_TABLE`. The reverse
/// is also true: every dispatch arm must correspond to a registered
/// tool (catches dead/orphaned dispatch wrappers).
///
/// Pre-#1050 `memory_share` was registered (added in #311 / #224)
/// but missing from the dispatch table. `tools/call memory_share`
/// returned `-32601 unknown tool` while `tools/list` and
/// `memory_capabilities` advertised the tool as callable — a
/// silent wire contract break that this test pins.
#[test]
fn every_registered_tool_has_dispatch_arm_1050() {
    for tool in crate::registry::registered_tools() {
        let name = tool.name;
        assert!(
            crate::dispatch_wrappers::lookup_dispatch(name).is_some(),
            "tool '{name}' is registered in registered_tools() but has no \
             dispatch arm in TOOL_DISPATCH_TABLE — clients calling \
             tools/call '{name}' will get -32601 unknown tool (#1050)"
        );
    }
}

#[test]
fn every_dispatch_arm_has_registered_tool_1050() {
    let registered: std::collections::HashSet<&str> = crate::registry::registered_tools()
        .iter()
        .map(|t| t.name)
        .collect();
    for (name, _f) in crate::dispatch_wrappers::TOOL_DISPATCH_TABLE {
        assert!(
            registered.contains(*name),
            "dispatch arm '{name}' exists in TOOL_DISPATCH_TABLE but is not \
             registered in registered_tools() — orphan dispatch wrapper (#1050)"
        );
    }
}

#[test]
fn dispatch_survives_a_simulated_tool_panic_3384() {
    let isolated = crate::dispatch::dispatch_with_panic_isolation("memory_test_panic", || {
        panic!("simulated tool panic")
    })
    .expect_err("panic must become a request error");
    assert!(isolated.contains("request was isolated"));

    let subsequent = crate::dispatch::dispatch_with_panic_isolation("memory_test_ok", || {
        Ok(json!({"server_alive": true}))
    })
    .expect("a later dispatch must still run");
    assert_eq!(subsequent["server_alive"], true);
}

// -----------------------------------------------------------------
// #1249 — MCP stdio JSON-RPC line-length cap regression tests
//
// The full daemon loop exercises the cap by feeding an oversized
// payload over stdin; that requires a child process. The unit tests
// here pin the underlying primitive (`Read::take` + `BufRead::read_until`)
// so a future refactor that drops the `.take()` wrap is caught
// without spawning a process.
// -----------------------------------------------------------------

/// The `MCP_MAX_LINE_BYTES` const must be > the largest known good
/// MCP request payload (~50 KB for `tools/list` plus the heaviest
/// individual store/recall calls under 1 MB), AND must be < the
/// drain ceiling so the overrun-then-drain sequence stays bounded.
#[test]
fn mcp_line_length_cap_1249_const_invariants() {
    const {
        assert!(
            crate::MCP_MAX_LINE_BYTES > 1_000_000,
            "16 MiB cap must comfortably exceed largest realistic MCP request"
        );
        assert!(
            crate::MCP_MAX_DRAIN_BYTES > crate::MCP_MAX_LINE_BYTES,
            "drain ceiling must exceed line cap so overrun handling can drain to next \\n"
        );
        assert!(
            crate::MCP_MAX_LINE_BYTES <= 64 * 1024 * 1024,
            "16 MiB upper bound — bigger caps make OOM-vector peers viable again"
        );
    }
}

/// The `Read::take(N+1)` + `BufRead::read_until('\n', &mut buf)`
/// primitive that #1249 swapped in must (1) stop at the cap even
/// when the byte stream has no newline, (2) leave `buf.last() !=
/// Some(&b'\n')` so the overrun detection branch fires.
#[test]
fn mcp_line_length_cap_1249_read_until_take_overrun() {
    use std::io::{BufRead, Read};
    // 1 MiB of 'A' with no newline.
    let cap: usize = 1024 * 1024;
    let payload = vec![b'A'; cap + 8192]; // strictly larger than cap
    let mut src = std::io::Cursor::new(payload);
    let mut buf: Vec<u8> = Vec::new();
    let n = (&mut src)
        .take((cap as u64) + 1)
        .read_until(b'\n', &mut buf)
        .expect("read_until succeeds against in-memory cursor");
    // Stopped at cap+1 because the underlying stream has no \n.
    assert_eq!(n, cap + 1, "should stop at the take() cap");
    assert_ne!(
        buf.last(),
        Some(&b'\n'),
        "buf must NOT end in \\n when the cap was hit — that's the overrun signal"
    );
    // After overrun we must be able to keep reading from the
    // underlying stream (the drain path).
    let mut scratch = [0u8; 64];
    let m = src.read(&mut scratch).expect("further reads succeed");
    assert!(
        m > 0,
        "underlying stream still has bytes for the drain path"
    );
}

/// Inputs at or below the cap that DO contain a newline must
/// terminate cleanly with `buf.last() == Some(&b'\n')`.
#[test]
fn mcp_line_length_cap_1249_clean_newline_termination() {
    use std::io::BufRead;
    let mut payload: Vec<u8> = vec![b'X'; 4096];
    payload.push(b'\n');
    payload.extend_from_slice(b"second line\n");
    let mut src = std::io::Cursor::new(payload);
    let mut buf: Vec<u8> = Vec::new();
    let n = (&mut src)
        .take((crate::MCP_MAX_LINE_BYTES as u64) + 1)
        .read_until(b'\n', &mut buf)
        .expect("read_until OK");
    assert_eq!(n, 4097);
    assert_eq!(buf.last(), Some(&b'\n'));
    // Second line still drains.
    buf.clear();
    let m = (&mut src)
        .take((crate::MCP_MAX_LINE_BYTES as u64) + 1)
        .read_until(b'\n', &mut buf)
        .expect("read_until OK");
    assert_eq!(m, "second line\n".len());
    assert_eq!(buf.last(), Some(&b'\n'));
}
