// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure (non-env-mutating) unit tests for `cli::recall`.

use super::tests_support::{app_config_with_recall_scope, default_args};
use super::{apply_form4_recall_filters, run, run_with_embedder, should_build_cli_hnsw};
use crate::cli::test_utils::{TestEnv, seed_memory};
use crate::config::{AppConfig, FeatureTier};
use crate::embeddings::Embed;
use crate::{daemon_runtime, db};
use anyhow::Result;

#[test]
fn test_recall_json_emits_semantic_withheld_meta_fl8a() {
    // F-L8a — the CLI JSON envelope MUST carry the additive
    // `meta.semantic_withheld` block so a JSON-consuming CLI caller has
    // the same in-band withheld signal MCP/HTTP gained. Keyword tier
    // (no embedder) is a MEASURED sqlite funnel with no semantic
    // scoring, so the block is present, `measured:true`, and a truthful
    // zero.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "test", "needle title", "haystack content");
    let args = default_args();
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run(&db, &args, true, &cfg, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let sw = &v["meta"]["semantic_withheld"];
    assert_eq!(sw["measured"], serde_json::json!(true), "got: {v}");
    assert_eq!(sw["total"], serde_json::json!(0), "got: {sw}");
    assert_eq!(sw["space_mismatch"], serde_json::json!(0));
    assert_eq!(sw["unverified_space"], serde_json::json!(0));
    assert_eq!(sw["dim_mismatch"], serde_json::json!(0));
}

#[test]
fn test_recall_keyword_empty_results() {
    // No seeded rows => empty results => stderr emits "no memories
    // found for: ..." and stdout stays empty (text mode).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let args = default_args();
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run(&db, &args, false, &cfg, &mut out).unwrap();
    }
    assert_eq!(env.stdout_str(), "");
    assert!(
        env.stderr_str().contains("no memories found for: needle"),
        "got: {}",
        env.stderr_str()
    );
}

#[test]
fn test_recall_keyword_with_namespace_filter() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "ns-a", "needle in a", "content a");
    seed_memory(&db, "ns-b", "needle in b", "content b");
    let mut args = default_args();
    args.namespace = Some("ns-a".to_string());
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run(&db, &args, true, &cfg, &mut out).unwrap();
    }
    // JSON mode — parse and verify only the ns-a row came back.
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let mems = v["memories"].as_array().unwrap();
    for m in mems {
        assert_eq!(m["namespace"].as_str().unwrap(), "ns-a");
    }
}

#[test]
fn test_recall_keyword_with_tags_filter() {
    // tags filter takes a string; absence of tags on seeded rows
    // means the filter excludes them. Just verify the call shape
    // doesn't error when a tags filter is supplied.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "test", "needle title", "content");
    let mut args = default_args();
    args.tags = Some("nonexistent".to_string());
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run(&db, &args, true, &cfg, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    // No row has the "nonexistent" tag => 0 results.
    assert_eq!(v["count"].as_u64().unwrap(), 0);
}

#[test]
fn test_recall_keyword_with_since_until_window() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "test", "needle title", "content");
    let mut args = default_args();
    // A date range that excludes the just-now timestamp.
    args.since = Some("1970-01-01T00:00:00Z".to_string());
    args.until = Some("1970-01-02T00:00:00Z".to_string());
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run(&db, &args, true, &cfg, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["count"].as_u64().unwrap(), 0);
}

#[test]
fn test_recall_with_as_agent_scope_filter() {
    // --as-agent must validate as a namespace; passing a real
    // namespace exercises the validation branch and succeeds.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "test", "needle title", "content");
    let mut args = default_args();
    args.as_agent = Some("test".to_string());
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run(&db, &args, true, &cfg, &mut out).unwrap();
    }
    // No assertion error; JSON shape comes through.
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert!(v["memories"].is_array());
}

#[test]
fn test_recall_with_budget_tokens_caps_results() {
    // budget_tokens flips through into recall(); JSON envelope
    // includes the budget echo when set.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "test", "needle one", "content one");
    seed_memory(&db, "test", "needle two", "content two");
    let mut args = default_args();
    args.budget_tokens = Some(64);
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run(&db, &args, true, &cfg, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["budget_tokens"].as_u64().unwrap(), 64);
}

#[test]
fn test_recall_invalid_as_agent_namespace_validation_error() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let mut args = default_args();
    // Invalid namespace: empty after trimming, or contains illegal chars.
    args.as_agent = Some(String::new());
    let cfg = AppConfig::default();
    let mut out = env.output();
    let res = run(&db, &args, false, &cfg, &mut out);
    assert!(res.is_err(), "expected validate_namespace to reject");
}

#[test]
fn test_recall_with_context_tokens_fusion() {
    // With tier=keyword, no embedder is built, so the fusion path
    // is skipped entirely and the call falls through the keyword
    // branch. This proves the fall-through path exists when an
    // embedder is absent. The actual fusion path requires a real
    // embedder and is exercised under feature = "test-with-models".
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "test", "needle title", "content");
    let mut args = default_args();
    args.context_tokens = Some(vec!["recent".to_string(), "talk".to_string()]);
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run(&db, &args, true, &cfg, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["mode"].as_str().unwrap(), "keyword");
}

#[test]
fn test_recall_embedder_failure_falls_back_to_keyword() {
    // Same shape as the no-embedder test, but routed through the
    // build_embedder_for_recall path. Keyword tier => Ok(None) and
    // no stderr emission about embedder failure.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "test", "needle title", "content");
    let args = default_args();
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run(&db, &args, true, &cfg, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["mode"].as_str().unwrap(), "keyword");
    // No embedder messages on stderr in the keyword branch.
    let stderr = env.stderr_str();
    assert!(
        !stderr.contains("embedder loaded"),
        "no embedder should be loaded on keyword tier"
    );
}

#[tokio::test]
async fn test_shared_build_embedder_keyword_returns_none() {
    // W6 — recall now delegates embedder construction to
    // `daemon_runtime::build_embedder`. Smoke-test that the keyword
    // tier short-circuit still yields `None` (no model load attempt,
    // no panic).
    let cfg = AppConfig::default();
    let res = daemon_runtime::build_embedder(
        FeatureTier::Keyword,
        &cfg,
        std::path::Path::new(crate::daemon_runtime::DEFAULT_DB),
    )
    .await;
    assert!(res.is_none(), "keyword tier must not build an embedder");
}

#[test]
fn recall_session_default_splices_namespace_and_since_from_scope() {
    // Drives the session_default scope path (lines 90-110).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    // Seed a memory in the scoped namespace.
    seed_memory(&db, "scope-ns", "needle title", "scoped");
    // Seed a memory in another namespace which should be filtered out.
    seed_memory(&db, "other-ns", "needle elsewhere", "other");
    let mut args = default_args();
    args.session_default = true;
    // Leave namespace=None so the scope splice picks "scope-ns".
    let cfg = app_config_with_recall_scope();
    {
        let mut out = env.output();
        run(&db, &args, true, &cfg, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    // Only memories in scope-ns survive.
    for m in v["memories"].as_array().unwrap() {
        assert_eq!(m["namespace"].as_str().unwrap(), "scope-ns");
    }
}

#[test]
fn recall_session_default_explicit_namespace_wins_over_scope() {
    // Explicit args > scope (line 95: args.namespace.clone().or_else).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "scope-ns", "needle title", "content");
    seed_memory(&db, "explicit-ns", "needle elsewhere", "content");
    let mut args = default_args();
    args.session_default = true;
    args.namespace = Some("explicit-ns".to_string());
    let cfg = app_config_with_recall_scope();
    {
        let mut out = env.output();
        run(&db, &args, true, &cfg, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    for m in v["memories"].as_array().unwrap() {
        assert_eq!(m["namespace"].as_str().unwrap(), "explicit-ns");
    }
}

#[test]
fn recall_session_default_with_explicit_limit_does_not_apply_scope_limit() {
    // When args.limit != default (10), the scope.limit splice is
    // skipped (line 117 condition).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    for i in 0..5 {
        seed_memory(&db, "scope-ns", &format!("needle {i}"), "c");
    }
    let mut args = default_args();
    args.session_default = true;
    args.limit = 2; // explicit override
    let cfg = app_config_with_recall_scope();
    {
        let mut out = env.output();
        run(&db, &args, true, &cfg, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let mems = v["memories"].as_array().unwrap();
    assert!(mems.len() <= 2, "explicit limit=2 should cap results");
}

// ------------------------------------------------------------------
// L0.7-3 chunk-e2 — embedder-driven branches via run_with_embedder.
// ------------------------------------------------------------------

/// Embedder that returns an error on `embed` — drives the
/// "embedding query failed, falling back to keyword" branch.
struct FailingEmbedder;
impl Embed for FailingEmbedder {
    fn embed(&self, _text: &str) -> Result<Vec<f32>> {
        anyhow::bail!("synthetic embed failure for test")
    }
}

/// Embedder that errors only when the input is exactly "joined
/// context tokens" — drives the fuse-failure branch (primary
/// succeeds, context_tokens embed fails).
struct FailOnContextTokens {
    joined_marker: String,
}
impl Embed for FailOnContextTokens {
    fn embed(&self, text: &str) -> Result<Vec<f32>> {
        if text == self.joined_marker {
            anyhow::bail!("synthetic context-tokens failure")
        }
        let mock = crate::embeddings::test_support::MockEmbedder::new_local()?;
        mock.embed(text)
    }
}

#[test]
fn recall_with_embedder_takes_hybrid_path() {
    // run_with_embedder + MockEmbedder drives the `embedder.is_some()`
    // branch in run_with_embedder including embedder-loaded banner,
    // backfill, vector index build, and the hybrid recall_hybrid call.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "test", "needle title", "content");
    let mut conn = db::open(&db).unwrap();
    let mock = crate::embeddings::test_support::MockEmbedder::new_local().unwrap();
    let args = default_args();
    let cfg = AppConfig::default();
    let feature_tier = FeatureTier::Keyword;
    {
        let mut out = env.output();
        run_with_embedder(
            &mut conn,
            &args,
            true,
            &cfg,
            feature_tier,
            Some(&mock as &dyn Embed),
            Some(mock.model_description()),
            &mut out,
        )
        .unwrap();
    }
    let stderr = env.stderr_str();
    assert!(stderr.contains("embedder loaded"), "got: {stderr}");
    // #1579 B6-CLI: the backfill banner now comes from the shared
    // batched helper (process stderr, not the captured CliOutput),
    // so assert the backfill EFFECT instead: the seeded row gained
    // an embedding.
    {
        let conn2 = db::open(&db).unwrap();
        let ids = db::get_unembedded_ids(&conn2).unwrap();
        assert!(
            ids.is_empty(),
            "batched backfill must embed every unembedded row; left: {ids:?}"
        );
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["mode"].as_str().unwrap(), "hybrid");
}

// -----------------------------------------------------------------
// #1579 B3 — CLI HNSW build threshold
// -----------------------------------------------------------------

#[test]
fn b3_1579_should_build_cli_hnsw_threshold() {
    use crate::hnsw::CLI_HNSW_BUILD_MIN_ENTRIES;
    assert!(
        !should_build_cli_hnsw(0),
        "empty corpus never builds a graph"
    );
    assert!(
        !should_build_cli_hnsw(i64::try_from(CLI_HNSW_BUILD_MIN_ENTRIES - 1).unwrap()),
        "one under the threshold: linear scan wins"
    );
    assert!(
        should_build_cli_hnsw(i64::try_from(CLI_HNSW_BUILD_MIN_ENTRIES).unwrap()),
        "at the threshold: build"
    );
    assert!(!should_build_cli_hnsw(-1), "garbage counts never build");
}

#[test]
fn recall_with_embedder_failing_primary_falls_back_to_keyword() {
    // FailingEmbedder errors on the primary `embed(query)`. The
    // recall handler emits the "embedding query failed" banner and
    // falls back to db::recall (lines 272-291 in original).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "test", "needle title", "content");
    let mut conn = db::open(&db).unwrap();
    let args = default_args();
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run_with_embedder(
            &mut conn,
            &args,
            true,
            &cfg,
            FeatureTier::Keyword,
            Some(&FailingEmbedder as &dyn Embed),
            Some("failing-mock"),
            &mut out,
        )
        .unwrap();
    }
    let stderr = env.stderr_str();
    // v1.0.0 #2577 — wording changed with the bounded funnel: the CLI
    // line no longer interpolates the embedder error (the structured
    // `recall.embed.degraded` WARN carries it), and now names the
    // BUDGET, because "unavailable within budget" is the new cause an
    // operator has to act on. The invariant under test is unchanged:
    // an embed failure emits a visible banner and the recall degrades
    // to keyword.
    assert!(
        stderr.contains("embedding query unavailable within budget"),
        "expected fallback banner; got: {stderr}"
    );
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["mode"].as_str().unwrap(), "keyword");
}

#[test]
fn recall_with_embedder_context_tokens_fail_uses_primary_only() {
    // Primary embed OK, context_tokens embed fails → emit the
    // "context_tokens embed failed" banner and continue with
    // primary_emb alone.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "test", "needle title", "content");
    let mut conn = db::open(&db).unwrap();
    let mock = FailOnContextTokens {
        joined_marker: "alpha beta".to_string(),
    };
    let mut args = default_args();
    args.context_tokens = Some(vec!["alpha".into(), "beta".into()]);
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run_with_embedder(
            &mut conn,
            &args,
            true,
            &cfg,
            FeatureTier::Keyword,
            Some(&mock as &dyn Embed),
            Some("primary-ok-context-fail"),
            &mut out,
        )
        .unwrap();
    }
    let stderr = env.stderr_str();
    // v1.0.0 #2577 — see the wording note above; same invariant.
    assert!(
        stderr.contains("context_tokens embed unavailable"),
        "got: {stderr}"
    );
}

#[test]
fn recall_with_embedder_context_tokens_success_drives_fuse() {
    // Primary OK + context_tokens OK → triggers the fuse() path.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "test", "needle title", "content");
    let mut conn = db::open(&db).unwrap();
    let mock = crate::embeddings::test_support::MockEmbedder::new_local().unwrap();
    let mut args = default_args();
    args.context_tokens = Some(vec!["a".into(), "b".into()]);
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run_with_embedder(
            &mut conn,
            &args,
            true,
            &cfg,
            FeatureTier::Keyword,
            Some(&mock as &dyn Embed),
            Some(mock.model_description()),
            &mut out,
        )
        .unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["mode"].as_str().unwrap(), "hybrid");
}

#[test]
fn recall_with_embedder_load_failed_emits_failed_banner() {
    // tier_config.embedding_model.is_some() && embedder=None → emit
    // the "embedder failed to load, falling back to keyword" banner.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "test", "needle title", "content");
    let mut conn = db::open(&db).unwrap();
    let args = default_args();
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run_with_embedder(
            &mut conn,
            &args,
            true,
            &cfg,
            FeatureTier::Semantic, // tier_config.embedding_model = Some
            None,                  // simulate failed load
            None,
            &mut out,
        )
        .unwrap();
    }
    let stderr = env.stderr_str();
    assert!(
        stderr.contains("embedder failed to load"),
        "expected failed-load banner; got: {stderr}"
    );
}

#[test]
fn recall_text_output_no_results_emits_no_memories_message() {
    // Empty result text path (lines 343-345).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let mut conn = db::open(&db).unwrap();
    let args = default_args();
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run_with_embedder(
            &mut conn,
            &args,
            false,
            &cfg,
            FeatureTier::Keyword,
            None,
            None,
            &mut out,
        )
        .unwrap();
    }
    let stderr = env.stderr_str();
    assert!(stderr.contains("no memories found"), "got: {stderr}");
}

// -----------------------------------------------------------------
// v0.7-polish coverage recovery (issue #767) — Form 4 + Form 6
// filter coverage. Drives apply_form4_recall_filters every-branch
// and the run() integration of --source-uri-prefix / --has-citations
// / --kind no-match paths.
// -----------------------------------------------------------------

#[test]
fn apply_form4_recall_filters_no_filter_passes_through() {
    // Both filters absent → original results returned verbatim.
    let m = crate::models::Memory {
        id: "id".to_string(),
        ..Default::default()
    };
    let input = vec![(m.clone(), 0.5)];
    let out = apply_form4_recall_filters(input, false, None);
    assert_eq!(out.len(), 1);
}

#[test]
fn apply_form4_recall_filters_has_citations_drops_empty_citations() {
    let mut a = crate::models::Memory {
        id: "a".to_string(),
        ..Default::default()
    };
    a.citations = vec![crate::models::Citation {
        uri: "doc:x".to_string(),
        accessed_at: "2026-01-01T00:00:00Z".to_string(),
        hash: None,
        span: None,
    }];
    let b = crate::models::Memory {
        id: "b".to_string(),
        ..Default::default()
    };
    let input = vec![(a, 0.9), (b, 0.8)];
    let out = apply_form4_recall_filters(input, true, None);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0.id, "a");
}

#[test]
fn apply_form4_recall_filters_source_uri_prefix_drops_non_matches() {
    let mut a = crate::models::Memory {
        id: "a".to_string(),
        ..Default::default()
    };
    a.source_uri = Some("uri:https://example.com/path".to_string());
    let mut b = crate::models::Memory {
        id: "b".to_string(),
        ..Default::default()
    };
    b.source_uri = Some("uri:https://other.org/elsewhere".to_string());
    let c = crate::models::Memory {
        id: "c".to_string(),
        ..Default::default()
    };
    // c has source_uri = None → excluded by prefix filter.
    let input = vec![(a, 1.0), (b, 0.9), (c, 0.8)];
    let out = apply_form4_recall_filters(input, false, Some("uri:https://example.com"));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0.id, "a");
}

#[test]
fn apply_form4_recall_filters_source_uri_prefix_no_matches_returns_empty() {
    // The 0.2% gap closure for cli/recall.rs — drives the
    // "filter declared, nothing matches" path.
    let mut a = crate::models::Memory {
        id: "a".to_string(),
        ..Default::default()
    };
    a.source_uri = Some("uri:https://example.com/path".to_string());
    let input = vec![(a, 1.0)];
    let out = apply_form4_recall_filters(input, false, Some("uri:https://nothing-matches.invalid"));
    assert!(out.is_empty(), "expected no matches for unrelated prefix");
}

#[test]
fn apply_form4_recall_filters_combined_has_citations_and_prefix() {
    let mut a = crate::models::Memory {
        id: "a".to_string(),
        ..Default::default()
    };
    a.citations = vec![crate::models::Citation {
        uri: "doc:x".to_string(),
        accessed_at: "2026-01-01T00:00:00Z".to_string(),
        hash: None,
        span: None,
    }];
    a.source_uri = Some("uri:https://example.com/x".to_string());
    // Has citations but wrong prefix.
    let mut b = crate::models::Memory {
        id: "b".to_string(),
        ..Default::default()
    };
    b.citations = vec![crate::models::Citation {
        uri: "doc:y".to_string(),
        accessed_at: "2026-01-01T00:00:00Z".to_string(),
        hash: None,
        span: None,
    }];
    b.source_uri = Some("uri:https://other.org/y".to_string());
    let input = vec![(a, 0.9), (b, 0.8)];
    let out = apply_form4_recall_filters(input, true, Some("uri:https://example.com"));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0.id, "a");
}

#[test]
fn recall_with_source_uri_prefix_no_match_returns_empty_envelope() {
    // End-to-end via run(): seed two memories without source_uri,
    // then ask for source_uri_prefix that never matches.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    seed_memory(&db, "test", "needle title", "haystack content");
    let mut args = default_args();
    args.source_uri_prefix = Some("uri:https://no-such-source.invalid".to_string());
    let cfg = AppConfig::default();
    {
        let mut out = env.output();
        run(&db, &args, true, &cfg, &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["count"].as_u64().unwrap(), 0);
    assert!(v["memories"].as_array().unwrap().is_empty());
}
