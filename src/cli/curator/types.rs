// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Argument types and configuration/LLM builders for `ai-memory curator`.

#![cfg_attr(not(feature = "sal"), allow(dead_code, unused_imports))]

use crate::{config, curator, llm};
use clap::Args;

#[derive(Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct CuratorArgs {
    /// Run exactly one sweep and exit. Mutually exclusive with --daemon.
    #[arg(long, conflicts_with = "daemon")]
    pub once: bool,
    /// Loop forever, sleeping --interval-secs between sweeps. SIGINT /
    /// SIGTERM trigger a clean shutdown between cycles.
    #[arg(long)]
    pub daemon: bool,
    /// Seconds between daemon sweeps. Clamped to [60, 86400].
    #[arg(long, default_value_t = crate::SECS_PER_HOUR as u64)]
    pub interval_secs: u64,
    /// Hard cap on LLM-invoking operations per cycle.
    #[arg(long, default_value_t = 100)]
    pub max_ops: usize,
    /// Emit the report without persisting any metadata changes.
    #[arg(long)]
    pub dry_run: bool,
    /// Only curate memories in these namespaces. Repeat flag for multiple.
    #[arg(long = "include-namespace")]
    pub include_namespaces: Vec<String>,
    /// Exclude these namespaces from curation. Repeat flag for multiple.
    #[arg(long = "exclude-namespace")]
    pub exclude_namespaces: Vec<String>,
    /// Print the report as JSON rather than a human-readable summary.
    #[arg(long)]
    pub json: bool,
    /// v1.0.0 #3345 — collapse the historical `_curator/reports` backlog: fold
    /// each affected UTC day into one daily summary, then stamp the retention
    /// the per-sweep rows should have carried. DRY RUN unless `--apply` is
    /// also given; never deletes (reaping stays with the audited GC path).
    #[arg(long, conflicts_with_all = ["once", "daemon", "reflect", "rollback", "rollback_last"])]
    pub prune_reports: bool,
    /// Apply the `--prune-reports` collapse. Without it the command only
    /// reports the counts a real run would act on.
    #[arg(long, requires = "prune_reports")]
    pub apply: bool,
    /// Reverse rollback-log entries instead of running a sweep. Accepts
    /// a specific rollback-memory id, or `--last N` for the most recent.
    /// Mutually exclusive with `--once` and `--daemon`.
    #[arg(long, conflicts_with_all = ["once", "daemon"])]
    pub rollback: Option<String>,
    /// With `--rollback`, reverse the N most recent rollback-log entries
    /// instead of a single id.
    #[arg(long)]
    pub rollback_last: Option<usize>,
    /// v0.7.0 L2-1 — Run the reflection-pass curator mode. Clusters
    /// co-recalled Observations and synthesises typed Reflection
    /// memories with `reflects_on` provenance. Mutually exclusive with
    /// the sweep / rollback modes. Requires either `--namespace` or
    /// `--all-namespaces`.
    #[arg(long, conflicts_with_all = ["once", "daemon", "rollback", "rollback_last"])]
    pub reflect: bool,
    /// Scope the reflection pass to a single namespace. Pairs with
    /// `--reflect`; ignored otherwise.
    #[arg(long)]
    pub namespace: Option<String>,
    /// Curator-side reflection-depth ceiling. The substrate's per-
    /// namespace `max_reflection_depth` policy is still enforced on
    /// top — this flag refuses to *propose* reflections that would
    /// exceed the operator-supplied cap so the curator never burns an
    /// LLM round-trip on a doomed write.
    #[arg(long)]
    pub max_depth: Option<u32>,
    /// Run the reflection pass over every observable namespace rather
    /// than a single one. Per-namespace `reflection_pass.enabled`
    /// flags still gate participation. Pairs with `--reflect`.
    #[arg(long)]
    pub all_namespaces: bool,
    /// v0.7.0 #1548 — full SAL store URL. When set, the curator binds
    /// its [`crate::store::MemoryStore`] handle to the URL-resolved
    /// adapter instead of the SQLite path derived from `--db`, so the
    /// reflection / consolidation passes run against a **Postgres**
    /// (or SQLite) federated store. Mirrors `serve --store-url`.
    ///
    /// Accepted shapes:
    ///
    /// - `sqlite:///absolute/path/to/file.db` — SQLite adapter (same
    ///   semantics as `--db`).
    /// - `postgres://user:pass@host:port/dbname` — Postgres adapter.
    /// - `postgresql://...` — alias for the Postgres scheme.
    ///
    /// `--db` and `--store-url` are mutually exclusive: passing both is
    /// rejected at startup with a clear error (mirrors `serve`).
    ///
    /// Postgres-backed curators require `--features sal,sal-postgres`
    /// at build time; otherwise the URL is rejected at startup.
    #[cfg(feature = "sal")]
    #[arg(long, value_name = "URL")]
    pub store_url: Option<String>,
}

/// #1143: honor `AI_MEMORY_LLM_BACKEND` env so the `ai-memory curator`
/// CLI (sweep / reflect / daemon modes) reaches xAI / OpenAI /
/// Anthropic / Gemini / etc. The legacy arm preserves v0.6.x behavior
/// (tier-default Ollama at the default URL). Returns `None` for the
/// keyword tier (no curator LLM configured) and on env / construction
/// failure — the curator falls through to keyword-only behavior so
/// the daemon never hard-fails on an unreachable provider.
pub(super) fn build_curator_llm(
    tier: config::FeatureTier,
    db_path: &std::path::Path,
) -> Option<llm::OllamaClient> {
    // v0.7.x (#1146) — route through the canonical resolver. Two
    // short-circuits preserve pre-#1146 semantics:
    //   1. Tiers with no `llm_model` preset (Keyword, Semantic) AND
    //      no operator intent (env / config / legacy field absent —
    //      resolver `source == CompiledDefault`) return None without
    //      attempting client construction. Avoids paying a blocking
    //      reqwest call to a (likely-absent) Ollama under tokio test
    //      contexts and matches pre-#1146 v0.6.x behaviour.
    //   2. With operator intent, the resolver folds CLI / env /
    //      config / legacy / compiled through the uniform precedence
    //      ladder.
    let app_config = config::AppConfig::load();
    let resolved = app_config.resolve_llm(None, None, None);
    if matches!(resolved.source, config::ConfigSource::CompiledDefault)
        && tier.config().llm_model.is_none()
    {
        return None;
    }
    // N7 (#2388) — inference-plane egress gate. When the operator selected
    // AI_MEMORY_INFERENCE_EGRESS=deny (or loopback-only against an external
    // vendor), refuse to construct the outbound curator LLM client so no
    // memory content can be POSTed to the vendor, and emit a best-effort
    // signed refusal. Default `allow` → no-op (byte-identical legacy).
    // ENFORCED here (no client → no egress); mirrors the precedent at
    // `daemon_runtime::build_llm_client` + `reload::resolve_and_build_mcp_llm`.
    // #3822 (A2) — resolve-then-pin.
    let egress_pin = {
        use crate::egress::{
            EgressClass, EgressDecision, InferenceEgressMode, admit_inference_target,
        };
        match admit_inference_target(
            InferenceEgressMode::resolve(),
            EgressClass::InferenceLlm,
            &resolved.base_url,
        ) {
            Ok(pin) => pin,
            Err(EgressDecision::Refuse {
                class,
                target,
                reason,
            }) => {
                tracing::warn!(
                    "curator LLM client DISABLED by inference-plane egress gate \
                     (target={target}); {reason} (#2388/#3822)"
                );
                // #1991 — audit against the operator-resolved `db_path`.
                crate::storage::egress_audit::refuse_inference_egress_audited(
                    db_path, class, &target, &reason,
                );
                return None;
            }
            Err(EgressDecision::Allow) => None,
        }
    };
    llm::OllamaClient::build_from_resolved_pinned(&resolved, egress_pin.as_ref())
        .ok()
        .flatten()
}

/// v0.9.0 §25.3 S1 (D3-012, #1870) — record a `loader_observed`
/// model-family attestation for the substrate's resolved LLM client, if
/// its model normalizes to a known family. Best-effort + TOFU
/// (write-once): a `None` client, an unknown family, or a SQLite error
/// is a silent no-op — attestation must never block a curator cycle.
///
/// This is a PROCESS-LIFETIME trusted-substrate self-report (the daemon
/// observed which model IT was configured to call), NOT per-write
/// cryptographic provenance. Externally authored reflections never reach
/// this boundary, so loader coverage hard-caps ~40% (ROADMAP.md:1229).
pub(super) fn capture_loader_attestation(
    conn: &rusqlite::Connection,
    llm: Option<&llm::OllamaClient>,
) {
    let Some(client) = llm else {
        return;
    };
    let provider = client.provider_label();
    let model_ref = client.model_name();
    let Some(family) = crate::identity::model_family::family_of(provider, model_ref) else {
        return; // unknown model — never guessed (fail-safe: stays CLAIMED)
    };
    if let Err(e) =
        crate::storage::model_attest::record_loader_observed(conn, provider, model_ref, &family)
    {
        tracing::debug!("model-attest: loader_observed capture skipped (swallowed): {e:#}");
    }
}

/// v0.8.0 #1749/#1750 — build the curator's [`curator::CompactionConfig`] from
/// operator config. `enabled` (#1749, env > `[curator.compaction]` > false) and
/// `cosine_threshold` (#1750, env > config > 0.75 — threaded into the live
/// clusterer via `ConsolidationPass::with_cosine_threshold`) are
/// operator-reachable; `max_corpus_bytes` stays at its compiled default (size-GC
/// eviction is gated on `enabled` and not yet operator-exposed — when it is, it
/// gets its own `[curator.size_gc]` switch per the #1750 vote `a9b2fe09`).
/// Shared by every production `CuratorConfig` build site so resolution is
/// identical across the sqlite + store-backed paths.
pub(super) fn curator_compaction_config(
    app_config: &config::AppConfig,
) -> curator::CompactionConfig {
    curator::CompactionConfig {
        enabled: app_config.resolve_compaction_enabled(),
        cosine_threshold: app_config.resolve_compaction_cosine_threshold(),
        ..Default::default()
    }
}

/// v0.7.0 #1548 — resolve the operator-supplied `--store-url` flag in
/// a feature-flag-aware way (no env binding — the
/// `AI_MEMORY_STORE_URL` env fallback was deliberately dropped in
/// `1e8ad69b`). Returns `None`
/// on builds without the `sal` feature (where the field does not exist)
/// so the curator falls through to the legacy SQLite path.
#[must_use]
pub(super) fn curator_store_url(args: &CuratorArgs) -> Option<&str> {
    #[cfg(feature = "sal")]
    {
        args.store_url.as_deref()
    }
    #[cfg(not(feature = "sal"))]
    {
        let _ = args;
        None
    }
}
