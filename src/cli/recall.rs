// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `cmd_recall` migration. See `cli::store` for the design pattern.
//!
//! W6 (v0.6.3) — embedder construction was unified into
//! [`crate::daemon_runtime::build_embedder`]. Both `serve()` and this
//! handler now call the same builder, killing the per-call-site
//! duplication that the original W5b note flagged. The TestHelper that
//! used to live here (`build_embedder_for_recall`) is gone.

mod args;
mod filters;
mod render;
mod runtime;

pub use args::{RecallArgs, recall_request_from_cli_args};
// Re-exported to keep the crate::cli::recall::should_build_cli_hnsw API surface
// stable for cfg(test) callers and any external crate-internal consumer.
#[allow(unused_imports)]
pub(crate) use filters::should_build_cli_hnsw;
pub use filters::{apply_form4_recall_filters, apply_min_score_filter};

use crate::cli::CliOutput;
use crate::config::AppConfig;
use crate::embeddings::Embed;
use crate::{db, embeddings, reranker, validate};
use anyhow::Result;
use std::path::Path;

/// `recall` handler. Mirrors `cmd_recall` from the pre-W5b `main.rs`
/// verbatim except every emit routes through `out.stdout` / `out.stderr`
/// instead of `println!` / `eprintln!`. The embedder is built via the
/// shared [`crate::daemon_runtime::build_embedder`] helper so the offline
/// recall path and the HTTP daemon use identical construction logic.
#[allow(clippy::too_many_lines)]
pub fn run(
    db_path: &Path,
    args: &RecallArgs,
    json_out: bool,
    app_config: &AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    runtime::validate_recall_args(args)?;
    let mut conn = db::open(db_path)?;
    // Intentional discard (rust-1.98 ERRORS-19: "Never silently drop a
    // `Result`; handle it, propagate with `?`, or discard with an explicit
    // `let _ =` only when intentional"). A failed opportunistic sweep must not
    // fail the read. `gc_if_needed` already swallows its own expiry-probe error
    // (`unwrap_or(false)`); a missed sweep degrades to "expired rows linger
    // until the next gc tick", never corrupts. Same reasoning as the MCP recall
    // site in `src/mcp/tools/recall.rs`; this is the `gc_if_needed` member of
    // the declared read-path side-effect set (`docs/USER_GUIDE.md` section
    // "Read-path side effects").
    let _ = db::gc_if_needed(&conn, app_config.effective_archive_on_gc());

    // Resolve feature tier
    let feature_tier = app_config.effective_tier(args.tier.as_deref());

    // Initialize embedder if tier supports it. Use the shared builder so
    // recall and the HTTP daemon agree on tier→embedder semantics
    // (embed_url, model selection, error fallback). The shared builder
    // is async; we drive it on a dedicated OS thread that owns a fresh
    // current-thread runtime. Tier=Keyword short-circuits inside the
    // builder before any tokio work happens, so the thread's only cost
    // is the keyword path.
    let embedder = runtime::build_embedder_blocking(feature_tier, app_config, db_path)?;
    // Delegate to the embedder-injected helper so test code can reach
    // every branch downstream without owning a real candle Embedder.
    let embedder_ref: Option<&dyn Embed> = embedder.as_ref().map(|e| e as &dyn Embed);
    // #1598 — model_description now returns an owned String (the
    // remote variant reports its live model id + dim).
    let embedder_model_description = embedder
        .as_ref()
        .map(crate::embeddings::Embedder::model_description);
    run_with_embedder(
        &mut conn,
        args,
        json_out,
        app_config,
        feature_tier,
        embedder_ref,
        embedder_model_description.as_deref(),
        out,
    )
}

/// Test-injectable core of [`run`]. Production callers go through `run`
/// which builds an [`crate::embeddings::Embedder`] via `daemon_runtime::build_embedder` and
/// delegates here. Tests can pass a `MockEmbedder` directly without the
/// candle / HuggingFace dependency chain.
#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_with_embedder(
    conn: &mut rusqlite::Connection,
    args: &RecallArgs,
    json_out: bool,
    app_config: &AppConfig,
    feature_tier: crate::config::FeatureTier,
    embedder: Option<&dyn Embed>,
    embedder_model_description: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    // v1.0.1 #10741 — validate --min-score here too so direct callers of
    // `run_with_embedder` cannot bypass validation.
    if let Some(v) = args.min_score {
        validate::validate_min_score(v)?;
    }
    let tier_config = feature_tier.config();
    // v0.8.0 #1720 A3 — owner-keyed scope=private visibility caller for
    // the `db::recall*` SQL gate. CLI is single-tenant operator-as-
    // actor: `resolve_read_visibility_caller` returns the agent_id when
    // `AI_MEMORY_AGENT_ID` is set + shape-valid, else `None` (trust-all
    // read posture preserved). DISTINCT from `--as-agent` (namespace).
    let vis_caller = crate::identity::resolve_read_visibility_caller();
    let scope = runtime::resolve_scope_and_filters(args, app_config)?;
    runtime::report_embedder_and_backfill(
        conn,
        app_config,
        tier_config.embedding_model.is_some(),
        embedder,
        embedder_model_description,
        out,
    )?;
    let (cli_active_space, vector_index) = runtime::build_cli_vector_index(conn, embedder);
    let reranker = if tier_config.cross_encoder {
        Some(reranker::BatchedReranker::new(
            reranker::CrossEncoder::new_neural(),
        ))
    } else {
        None
    };

    let resolved_ttl = app_config.effective_ttl();
    let resolved_scoring = app_config.effective_scoring();

    let ctx = runtime::RecallQueryCtx {
        args,
        scope: &scope,
        resolved_ttl,
        resolved_scoring,
        vis_caller: vis_caller.as_deref(),
    };

    // Perform recall: retracted_only if requested (#10839), hybrid if embedder
    // available, keyword otherwise.
    let (results, outcome, mode, telemetry, hit_time_budget) = if args.retracted_only {
        let rows = db::recall_retracted_or_superseded(
            conn,
            &args.context,
            scope.effective_namespace.as_deref(),
            scope.effective_limit_usize.min(50),
            args.tags.as_deref(),
            args.since.as_deref(),
            args.until.as_deref(),
            args.as_agent.as_deref(),
            vis_caller.as_deref(),
        )?;
        let (rows, outcome) = db::apply_token_budget(rows, args.budget_tokens);
        (
            rows,
            outcome,
            crate::models::RECALL_MODE_RETRACTED_ONLY,
            crate::models::RecallTelemetry::default(),
            false,
        )
    } else if let Some(emb) = embedder {
        // v1.0.0 #2577 — bounded funnel (cache -> wall-clock budget ->
        // degrade-to-keyword), shared with the HTTP + MCP recall surfaces.
        match crate::embeddings::recall_query_embedding_shared(emb, &args.context) {
            Some(primary_emb) => {
                let query_emb: std::borrow::Cow<'_, [f32]> = match args.context_tokens.as_deref() {
                    Some(tokens) if !tokens.is_empty() => {
                        let joined = tokens.join(" ");
                        match crate::embeddings::recall_query_embedding_shared(emb, &joined) {
                            Some(ctx_emb) => std::borrow::Cow::Owned(embeddings::Embedder::fuse(
                                &primary_emb,
                                &ctx_emb,
                                crate::RECALL_PRIMARY_CTX_BLEND,
                            )),
                            None => {
                                writeln!(
                                    out.stderr,
                                    "ai-memory: context_tokens embed unavailable, using primary only"
                                )?;
                                std::borrow::Cow::Borrowed(primary_emb.as_ref())
                            }
                        }
                    }
                    _ => std::borrow::Cow::Borrowed(primary_emb.as_ref()),
                };
                let (r, o, m, t) = runtime::execute_hybrid_recall(
                    conn,
                    &ctx,
                    &query_emb,
                    vector_index.as_ref(),
                    cli_active_space.as_deref(),
                    reranker.as_ref(),
                )?;
                (r, o, m, t, false)
            }
            None => {
                // v1.0.0 #2577 — the structured WARN + counter are emitted
                // by `recall_query_embedding`; this line keeps the
                // human-facing CLI message operators already parse.
                writeln!(
                    out.stderr,
                    "ai-memory: embedding query unavailable within budget, falling back to keyword"
                )?;
                let (r, o, m, t) = runtime::execute_keyword_recall(conn, &ctx)?;
                (r, o, m, t, true)
            }
        }
    } else {
        let (r, o, m, t) = runtime::execute_keyword_recall(conn, &ctx)?;
        (r, o, m, t, false)
    };

    let fetched_visible = results.len();
    let results = filters::apply_recall_post_filters(
        results,
        args,
        scope.kinds_filter.as_deref(),
        vis_caller.as_deref(),
    );
    let post_filter_dropped = fetched_visible.saturating_sub(results.len());
    if !args.retracted_only {
        runtime::record_recall_observations(
            conn,
            &results,
            mode,
            vis_caller.as_deref(),
            scope.effective_namespace.as_deref(),
            out,
        )?;
    }

    // #10839 — batch-load active `superseded_by` / `contradicted_by` correction
    // annotations for CLI recall parity with MCP and HTTP.
    let result_ids: Vec<&str> = results.iter().map(|(m, _)| m.id.as_str()).collect();
    let annotations = db::batch_recall_correction_annotations(
        conn,
        &result_ids,
        vis_caller.as_deref(),
        scope.effective_namespace.as_deref(),
        args.as_agent.as_deref(),
    )
    .unwrap_or_default();

    // #3005 — `--format {human,json,toon}` now SELECTS the renderer. Pre-fix
    // `args.format` was declared (with a `value_parser`), marshalled into the
    // `RecallRequest` DTO and pinned by a parity test — but nothing in this
    // handler ever read it, so all three values rendered byte-identical HUMAN
    // output: `--format json` silently LIED and TOON was unreachable from the
    // CLI even though the MCP + HTTP surfaces have honoured it since v0.6.x.
    //
    // Precedence: the GLOBAL `--json` still wins, so every existing
    // `--json`-driven script keeps its exact envelope regardless of `--format`.
    // Otherwise the value chosen on `--format` decides.
    let want_toon = !json_out && args.format == crate::toon::FORMAT_TOON;
    let want_json = json_out || args.format == crate::toon::FORMAT_JSON;
    if want_json || want_toon {
        let body = render::build_recall_envelope(
            &results,
            mode,
            &outcome,
            args.budget_tokens,
            &telemetry,
            &annotations,
            scope.effective_limit_usize.min(50),
            fetched_visible,
            post_filter_dropped,
            hit_time_budget,
        );
        if want_toon {
            // Non-compact TOON: the full column set, via the SAME encoder the
            // MCP + HTTP surfaces use (`crate::toon`), fed the identical
            // envelope the JSON arm emits — so a `--format toon` reader and a
            // `--json` reader can never disagree about the result set.
            writeln!(
                out.stdout,
                "{}",
                crate::toon::memories_to_toon_for(&body, false, vis_caller.as_deref())
            )?;
        } else {
            writeln!(out.stdout, "{}", serde_json::to_string(&body)?)?;
        }
        return Ok(());
    }
    // F-L8a — human-readable path: a concise stderr note when rows were
    // withheld from semantic scoring this query, so an operator running
    // `ai-memory recall` sees the same in-band degrade signal the JSON
    // caller gets (no `/metrics` on a one-shot CLI).
    render::write_semantic_withheld_note(&telemetry, out)?;
    render::render_human_results(&results, &annotations, &args.context, mode, out)
}

#[cfg(test)]
mod tests_pure;
#[cfg(test)]
mod tests_support;

#[cfg(test)]
mod tests {
    use super::tests_support::{app_config_with_recall_scope, default_args};
    use super::*;
    use crate::cli::test_utils::{TestEnv, seed_memory};
    use crate::config::FeatureTier;

    #[test]
    fn test_recall_keyword_tier_no_embedder() {
        // Keyword tier => no embedder; the keyword branch must run
        // happily and find the seeded title.
        // #3092 isolation — pin AI_MEMORY_AGENT_ID UNSET (trust-all read)
        // so a concurrent `recall_cli_drops_cross_agent_private_row_2990`
        // set-var window can't hide the owner-keyed seeded row.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed_memory(&db, "test", "needle title", "haystack content");
        let args = default_args();
        let cfg = AppConfig::default();
        {
            let mut out = env.output();
            run(&db, &args, false, &cfg, &mut out).unwrap();
        }
        let stdout = env.stdout_str();
        assert!(stdout.contains("needle title"), "got: {stdout}");
        assert!(stdout.contains("[keyword]"), "got: {stdout}");
    }

    // ---- #3005 — `--format {human,json,toon}` selects the renderer -------

    /// Pre-#3005 all three `--format` values rendered byte-identical HUMAN
    /// output. The three assertions below are exactly the measurement the
    /// issue reported (identical bytes for all three) inverted into a pin.
    #[test]
    fn recall_format_selects_the_renderer_3005() {
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let cfg = AppConfig::default();

        // OWNERSHIP-12 — return the captured bytes by value; `env` is local to
        // the closure, so handing back its `&str` view would dangle (E0515).
        let render = |format: &str| -> String {
            let mut env = TestEnv::fresh();
            let db = env.db_path.clone();
            seed_memory(&db, "test", "needle title", "haystack content");
            let mut args = default_args();
            args.format = format.to_string();
            {
                let mut out = env.output();
                run(&db, &args, false, &cfg, &mut out).unwrap();
            }
            env.stdout_str().to_string()
        };

        let human = render("human");
        let json = render(crate::toon::FORMAT_JSON);
        let toon = render(crate::toon::FORMAT_TOON);

        // human — the v0.6.x pretty renderer, unchanged.
        assert!(human.contains("needle title"), "got: {human}");
        assert!(human.contains("memory(ies) recalled"), "got: {human}");

        // json — parses as the same envelope `--json` produces.
        let v: serde_json::Value =
            serde_json::from_str(json.trim()).unwrap_or_else(|e| panic!("{e}: {json}"));
        assert_eq!(v["count"], serde_json::json!(1), "got: {v}");
        assert_eq!(v["memories"][0]["title"], serde_json::json!("needle title"));

        // toon — the TOON encoder's header+rows shape, NOT JSON, NOT human.
        assert!(toon.contains("memories["), "got: {toon}");
        assert!(toon.contains("needle title"), "got: {toon}");
        assert!(
            serde_json::from_str::<serde_json::Value>(toon.trim()).is_err(),
            "toon output must not be JSON: {toon}"
        );

        // The defect was that these were byte-identical.
        assert_ne!(human, json);
        assert_ne!(human, toon);
        assert_ne!(json, toon);
    }

    /// The GLOBAL `--json` keeps precedence over `--format`, so every
    /// pre-#3005 `--json` script keeps its exact envelope.
    #[test]
    fn recall_global_json_flag_wins_over_format_toon_3005() {
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed_memory(&db, "test", "needle title", "haystack content");
        let mut args = default_args();
        args.format = crate::toon::FORMAT_TOON.to_string();
        let cfg = AppConfig::default();
        {
            let mut out = env.output();
            run(&db, &args, true, &cfg, &mut out).unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
        assert_eq!(v["count"], serde_json::json!(1), "got: {v}");
    }

    /// v1.0.0 #2990 — seed a memory with an explicit `scope` + owner
    /// `agent_id` (the two `metadata` keys the visibility predicate reads),
    /// so the cross-agent private-visibility regression can assert on real
    /// scoped rows. Mirrors `seed_memory` field-for-field except for the two
    /// injected keys.
    fn seed_scoped(
        db_path: &Path,
        namespace: &str,
        title: &str,
        content: &str,
        scope: &str,
        owner: &str,
    ) -> String {
        use crate::models::{self, ConfidenceSource};
        let conn = db::open(db_path).expect("db::open");
        let now = chrono::Utc::now().to_rfc3339();
        let mut metadata = models::default_metadata();
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert(
                crate::META_KEY_AGENT_ID.to_string(),
                serde_json::Value::String(owner.to_string()),
            );
            obj.insert(
                crate::META_KEY_SCOPE.to_string(),
                serde_json::Value::String(scope.to_string()),
            );
        }
        let mem = models::Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: models::Tier::Mid,
            namespace: namespace.to_string(),
            title: title.to_string(),
            content: content.to_string(),
            priority: 5,
            confidence: 1.0,
            source: "import".to_string(),
            created_at: now.clone(),
            updated_at: now,
            metadata,
            memory_kind: models::MemoryKind::Observation,
            confidence_source: ConfidenceSource::CallerProvided,
            version: 1,
            lifecycle_state: models::LifecycleState::Open,
            ..Default::default()
        };
        db::insert(&conn, &mem).expect("db::insert")
    }

    #[test]
    fn recall_cli_drops_cross_agent_private_row_2990() {
        // v1.0.0 #2990 (GA Wave-1) — the shell-to-CLI recall path MUST apply
        // the same per-row ownership post-filter the MCP/HTTP recall paths
        // apply. Without `--as-agent`, the `db::recall*` SQL visibility gate
        // short-circuits to "all visible" (`?8`/private-prefix binds NULL),
        // so a cross-agent `scope=private` row would reach the CLI wire. The
        // `is_visible_to_caller` post-filter keyed on `AI_MEMORY_AGENT_ID`
        // closes the leak: agent A must NOT see agent B's private row, owner
        // B must, and a `collective` row is visible to both.
        //
        // Serialize on the crate-wide agent-id env lock (#1772) since this
        // test mutates `AI_MEMORY_AGENT_ID` process-wide.
        let _envg = crate::identity::agent_id_env_test_lock();
        let prev = std::env::var_os("AI_MEMORY_AGENT_ID");

        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        // Agent B's private row and a world-readable collective row, both
        // keyword-matching "needle". No `--as-agent` on the recall (the
        // common CLI shape that leaves the SQL gate inert).
        seed_scoped(
            &db,
            "test",
            "needle private",
            "bob secret",
            "private",
            "ai:bob",
        );
        seed_scoped(
            &db,
            "test",
            "needle collective",
            "shared body",
            "collective",
            "ai:bob",
        );

        let titles_for = |agent: &str, env: &mut TestEnv, db: &Path| -> Vec<String> {
            // SAFETY: process-global env mutation serialized on the
            // crate-wide agent-id test lock held for this test's body.
            unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", agent) };
            let args = default_args();
            let cfg = AppConfig::default();
            {
                let mut out = env.output();
                run(db, &args, true, &cfg, &mut out).unwrap();
            }
            let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
            let titles = v["memories"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["title"].as_str().unwrap().to_string())
                .collect::<Vec<_>>();
            env.stdout.clear();
            env.stderr.clear();
            titles
        };

        // Agent A (ai:alice) — private row owned by ai:bob is HIDDEN; the
        // collective row is visible.
        let alice = titles_for("ai:alice", &mut env, &db);
        assert!(
            !alice.iter().any(|t| t == "needle private"),
            "CONFIDENTIALITY LEAK: agent A saw agent B's private row: {alice:?}"
        );
        assert!(
            alice.iter().any(|t| t == "needle collective"),
            "collective row must be visible to agent A: {alice:?}"
        );

        // Owner B (ai:bob) — sees its own private row AND the collective row.
        let bob = titles_for("ai:bob", &mut env, &db);
        assert!(
            bob.iter().any(|t| t == "needle private"),
            "owner B must see its own private row: {bob:?}"
        );
        assert!(
            bob.iter().any(|t| t == "needle collective"),
            "collective row must be visible to owner B: {bob:?}"
        );

        // Restore the pre-test env (still holding the lock).
        // SAFETY: serialized on the crate-wide agent-id test lock.
        match prev {
            Some(v) => unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", v) },
            None => unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") },
        }
    }

    /// #2988 — the recall ledger MUST bind the RECALLING agent's identity
    /// (the `resolve_read_visibility_caller` value the MCP/HTTP surface
    /// stamps), NEVER the `--as-agent` NAMESPACE. Pre-fix the CLI wrote
    /// `--as-agent` into the `agent_id` column, making the #1705 cross-agent
    /// replay guard (`mark_consumed_guarded`: `agent_id IS NULL OR
    /// agent_id = ?`) inert — a namespace can't gate an identity, and a
    /// WRONG identity is worse than NULL. This pins the caller-identity bind.
    #[test]
    fn recall_ledger_binds_caller_identity_not_as_agent_2988() {
        // Serialize on the crate-wide agent-id env lock (#1772) since this
        // test mutates `AI_MEMORY_AGENT_ID` process-wide.
        let _envg = crate::identity::agent_id_env_test_lock();
        let prev = std::env::var_os("AI_MEMORY_AGENT_ID");

        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        // Seed a COLLECTIVE row so the #2990 per-row ownership post-filter does
        // not hide it from the non-owner caller (else there would be no ledger
        // row to inspect).
        seed_scoped(
            &db,
            "proj/a",
            "needle ledger title",
            "content",
            "collective",
            "ai:owner",
        );

        let mut args = default_args();
        args.namespace = Some("proj/a".to_string());
        // A NAMESPACE, deliberately equal-shaped to a slash-scoped id so the
        // pre-fix "namespace in the identity column" bug would go unnoticed by
        // a shape check alone.
        args.as_agent = Some("proj/a".to_string());
        let cfg = AppConfig::default();

        // SAFETY: process-global env mutation serialized on the crate-wide
        // agent-id test lock held for this test's body.
        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:cert-fed-proxy") };
        {
            let mut out = env.output();
            let _ = run(&db, &args, true, &cfg, &mut out);
        }
        // Restore BEFORE asserting so a failure never leaks the var.
        // SAFETY: serialized on the crate-wide agent-id test lock.
        match prev {
            Some(v) => unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", v) },
            None => unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") },
        }

        let conn = db::open(&db).unwrap();
        let ids: Vec<Option<String>> = conn
            .prepare("SELECT DISTINCT agent_id FROM recall_observations")
            .unwrap()
            .query_map([], |r| r.get::<_, Option<String>>(0))
            .unwrap()
            .map(std::result::Result::unwrap)
            .collect();
        assert!(
            ids.iter()
                .any(|id| id.as_deref() == Some("ai:cert-fed-proxy")),
            "recall ledger must bind the caller identity (#2988); got {ids:?}"
        );
        assert!(
            !ids.iter().any(|id| id.as_deref() == Some("proj/a")),
            "the --as-agent NAMESPACE must NOT land in the agent_id column (#2988); got {ids:?}"
        );
    }

    #[test]
    fn test_recall_json_output_includes_score_mode_tokens() {
        // #3092 isolation — see note on `test_recall_keyword_tier_no_embedder`:
        // this test asserts the seeded row is PRESENT, so it must run with
        // AI_MEMORY_AGENT_ID unset (serialized against the #2990 mutator).
        let _agent_env = crate::identity::agent_id_env_unset_guard();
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
        assert_eq!(v["mode"].as_str().unwrap(), "keyword");
        assert!(v["tokens_used"].is_number());
        let mems = v["memories"].as_array().unwrap();
        assert!(!mems.is_empty(), "expected at least one match");
        for m in mems {
            assert!(m["score"].is_number());
        }
    }

    #[test]
    fn test_recall_text_output_formats_correctly() {
        // #3092 isolation — asserts the seeded row is PRESENT in stdout;
        // pin AI_MEMORY_AGENT_ID unset (serialized against the #2990 mutator).
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed_memory(&db, "test-ns", "needle title", "haystack content");
        let args = default_args();
        let cfg = AppConfig::default();
        {
            let mut out = env.output();
            run(&db, &args, false, &cfg, &mut out).unwrap();
        }
        let stdout = env.stdout_str();
        // Header line: tier/short-id, title, score, namespace.
        assert!(stdout.contains("needle title"));
        assert!(stdout.contains("ns="));
        assert!(stdout.contains("score="));
        assert!(stdout.contains("memory(ies) recalled"));
    }

    /// Coverage lift (per-module floor): pins the text-mode
    /// `conf=NN%` suffix arm. Rows with `confidence < 1.0` must render
    /// their confidence percentage in the header line; the seeded
    /// default (1.0) never exercises that arm, so this seeds a 0.5-
    /// confidence row directly via `db::insert`.
    #[test]
    fn test_recall_text_output_shows_confidence_below_full() {
        // #3092 isolation — asserts the inserted row renders `conf=50%`, i.e.
        // it must be PRESENT; pin AI_MEMORY_AGENT_ID unset (serialized against
        // the #2990 mutator). The row's owner ("") never equals a leaked agent.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        {
            let conn = crate::db::open(&db).unwrap();
            let now = chrono::Utc::now().to_rfc3339();
            let mem = crate::models::Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: uuid::Uuid::new_v4().to_string(),
                tier: crate::models::Tier::Mid,
                namespace: "test".to_string(),
                title: "needle low-confidence".to_string(),
                content: "uncertain content".to_string(),
                tags: vec![],
                priority: 5,
                confidence: 0.5,
                source: "import".to_string(),
                access_count: 0,
                created_at: now.clone(),
                updated_at: now,
                last_accessed_at: None,
                expires_at: None,
                metadata: crate::models::default_metadata(),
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
            crate::db::insert(&conn, &mem).unwrap();
        }
        let args = default_args();
        let cfg = AppConfig::default();
        {
            let mut out = env.output();
            run(&db, &args, false, &cfg, &mut out).unwrap();
        }
        let stdout = env.stdout_str();
        assert!(
            stdout.contains("conf=50%"),
            "confidence < 1.0 must render the conf= suffix; got: {stdout}"
        );
    }

    /// Coverage lift (per-module floor): pins the
    /// `Handle::try_current()` → `block_in_place` bridge arm. When
    /// `run()` is invoked from inside an existing multi-threaded tokio
    /// runtime (the `daemon_runtime::run` path), it must NOT build a
    /// nested runtime — it drives `build_embedder` on the ambient
    /// handle via `block_in_place`. Keyword tier keeps the embedder
    /// build a no-op so the test stays model-free and offline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_recall_inside_runtime_uses_block_in_place_bridge() {
        // #3092 isolation — asserts `count >= 1` (seeded row PRESENT); pin
        // AI_MEMORY_AGENT_ID unset (serialized against the #2990 mutator).
        // The guard is !Send but is held across no await in this body.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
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
        assert_eq!(v["mode"].as_str().unwrap(), "keyword");
        assert!(v["count"].as_u64().unwrap() >= 1, "seeded row must match");
    }

    #[test]
    fn b3_1579_small_corpus_recall_skips_hnsw_and_still_answers_semantically() {
        // Below CLI_HNSW_BUILD_MIN_ENTRIES the vector_index is None and
        // the recall pipeline's linear-scan fallback serves the
        // semantic phase — results must still come back in hybrid mode.
        // #3092 isolation — asserts the seeded row is PRESENT; pin
        // AI_MEMORY_AGENT_ID unset (serialized against the #2990 mutator).
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed_memory(&db, "test", "needle title", "needle content body");
        let mut conn = db::open(&db).unwrap();
        let mock = crate::embeddings::test_support::MockEmbedder::new_local().unwrap();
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
                Some(&mock as &dyn Embed),
                Some(mock.model_description()),
                &mut out,
            )
            .unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
        assert_eq!(
            v["mode"].as_str().unwrap(),
            "hybrid",
            "semantic phase must still answer via the linear-scan fallback"
        );
        assert!(
            v["memories"].as_array().is_some_and(|r| !r.is_empty()),
            "seeded row must be recalled without an HNSW graph; got: {v}"
        );
    }

    #[test]
    fn recall_text_output_no_embedder_with_low_confidence_emits_conf_pct() {
        // Drives the `confidence < 1.0` branch in the text output loop
        // (line 350) which formats " conf=XX%". Use a custom inserted
        // memory with confidence below 1.0.
        // #3092 isolation — asserts the inserted row renders `conf=42%`
        // (PRESENT); pin AI_MEMORY_AGENT_ID unset (serialized against the
        // #2990 mutator). The row's owner "t" never equals a leaked agent.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        // Insert a low-confidence memory directly.
        let mut conn = db::open(&db).unwrap();
        let mut mem = crate::models::Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: crate::models::Tier::Mid,
            namespace: "test".to_string(),
            title: "needle low".to_string(),
            content: "low confidence content".to_string(),
            tags: vec![],
            priority: 5,
            confidence: 0.42,
            source: "import".to_string(),
            access_count: 0,
            created_at: chrono::Utc::now().to_rfc3339(),
            updated_at: chrono::Utc::now().to_rfc3339(),
            last_accessed_at: None,
            expires_at: None,
            metadata: crate::models::default_metadata(),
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
        if let Some(obj) = mem.metadata.as_object_mut() {
            obj.insert("agent_id".to_string(), serde_json::json!("t"));
        }
        db::insert(&conn, &mem).unwrap();
        let args = default_args();
        let cfg = AppConfig::default();
        {
            let mut out = env.output();
            // text mode (json_out=false) — drives the text-rendering loop.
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
        let stdout = env.stdout_str();
        assert!(stdout.contains("conf=42%"), "got: {stdout}");
        assert!(stdout.contains("memory(ies) recalled"), "got: {stdout}");
    }

    #[test]
    fn recall_session_default_off_does_not_splice_scope() {
        // session_default=false short-circuits the scope branch to None
        // (line 92), so the configured scope is invisible.
        // #3092 isolation — asserts both seeded namespaces are PRESENT
        // (`nses.len() >= 2 || contains("other-ns")`); pin AI_MEMORY_AGENT_ID
        // unset (serialized against the #2990 mutator). This is the exact
        // assertion observed flaking in CI.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed_memory(&db, "scope-ns", "needle title", "content");
        seed_memory(&db, "other-ns", "needle elsewhere", "content");
        let mut args = default_args();
        args.session_default = false;
        let cfg = app_config_with_recall_scope();
        {
            let mut out = env.output();
            run(&db, &args, true, &cfg, &mut out).unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
        // Both namespaces should be visible — no scope splice.
        let nses: std::collections::HashSet<String> = v["memories"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["namespace"].as_str().unwrap().to_string())
            .collect();
        assert!(nses.len() >= 2 || nses.contains("other-ns"));
    }

    #[test]
    fn recall_with_kind_filter_all_keyword_is_noop() {
        // --kind=all parses to None → no filter applied.
        // #3092 isolation — asserts `count >= 1` (seeded row PRESENT); pin
        // AI_MEMORY_AGENT_ID unset (serialized against the #2990 mutator).
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        seed_memory(&db, "test", "needle title", "haystack content");
        let mut args = default_args();
        args.kind = Some("ALL".to_string());
        let cfg = AppConfig::default();
        {
            let mut out = env.output();
            run(&db, &args, true, &cfg, &mut out).unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
        // The "all" sentinel passes through every memory (no kind filter).
        assert!(
            v["count"].as_u64().unwrap() >= 1,
            "expected at least one match under --kind=all"
        );
    }
}
