// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Canonical embedder, LLM client, vector-index, and audit-trail store
//! builders for [`crate::daemon_runtime`]. Leaf module.

use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use rusqlite::Connection;

use crate::cli;
use crate::config::{AppConfig, FeatureTier};
use crate::db;
use crate::embeddings;
use crate::embeddings::Embedder;
use crate::hnsw;
use crate::hnsw::VectorIndex;
use crate::llm;
use crate::store_url::{is_postgres_url, resolve_store_url};
use crate::url_display::db_path_display;

const M_UNHONOURED_MODEL: &str = "#2972: [embeddings].model is not constructible in this binary; substituting the tier preset. daemon/mcp will not honour the configured id (doctor and reembed already surface this; this WARN is the boot-path copy so a silent substitution cannot hide behind those CLIs)";
const M_EC_A: &str = "embedder: using configured model ";
const M_EC_B: &str = " from ";
const M_EC_C: &str = " (tier-preset would have been ";
const M_EF_A: &str = "embedder: configured model ";
const M_EF_B: &str = " (from ";
const M_EF_C: &str = ") is not constructible by the daemon embedder (supported: nomic-embed-text-v1.5, all-MiniLM-L6-v2); falling back to tier-preset ";
const M_ED_A: &str = "embedder disabled — tier=";
const M_ED_B: &str = " keyword-only (FTS5); semantic recall not wired";
const M_B: &str = " backend=";
const M_T: &str = " target=";
const M_M: &str = " mode=";
const M_R: &str = "); ";
const M_MD: &str = " model=";
const M_SR: &str = " source=";
const M_KS: &str = " key_source=";
const M_E1: &str = "embedder DISABLED by inference-plane egress gate (tier=";
const M_E2: &str = " — semantic recall degrades to keyword (#1963/#3822)";
const M_D1: &str = "embedder loaded (";
const M_D2: &str = ", dim=";
const M_D3: &str = ", dim source: ";
const M_D4: &str = ") — tier=";
const M_D5: &str = " semantic recall enabled";
const M_EL_ERR_A: &str = "EMBEDDER LOAD FAILED — tier=";
const M_EL_ERR_B: &str = " requested semantic features, but embedder init errored: ";
const M_EL_ERR_C: &str = ". Semantic recall DEGRADED to keyword (#1593/#1598 fail-closed; the chat LLM client is NEVER reused for embeddings). Semantic recall, sync_push embedding refresh (#322), and HNSW index will be NO-OPS. For local backends check network egress to HuggingFace Hub + available memory for model weights; for API backends check the resolved base URL / API key (`ai-memory doctor`). To force keyword-only explicitly (silences this error), set `tier = \"keyword\"` in config.toml.";
const M_LLM_OFF_A: &str = "L5: llm client disabled — tier=";
const M_LLM_OFF_B: &str = " has no llm_model preset AND no operator LLM config; set AI_MEMORY_LLM_BACKEND or [llm] section to enable";
const M_G1: &str = "L5: LLM client DISABLED by inference-plane egress gate (tier=";
const M_G2: &str = " (#1963/#3822)";
const M_L1: &str = "L5: llm client ready — tier=";
const M_L2: &str =
    " — auto_tag/expand_query/contradiction-detection/reflection hooks armed (#1146 resolver path)";
const M_N1: &str = "L5: llm client disabled — resolver returned no client (tier=";
const M_N2: &str = "); LLM-powered hooks are no-ops";
const M_I1: &str = "L5: llm client init failed (tier=";
const M_I2: &str = "); LLM-powered hooks are no-ops: ";
const M_HNSW_OPEN_ERR: &str =
    "HNSW boot warm-up: could not open DB; semantic index stays cold (#1579 B3)";
const M_HNSW_LOAD_ERR: &str =
    "HNSW boot warm-up: get_all_embeddings failed; semantic index stays cold (#1579 B3)";
const M_HNSW_EMPTY: &str =
    "HNSW boot warm-up: no stored embeddings — index starts empty (#1579 B3)";
const M_HNSW_WARM: &str =
    "HNSW index warm (#1579 B3): async boot build swapped in; semantic recall is now index-backed";

/// v1.0.0 #2972 — the outcome of the boot embedder-model resolution: the
/// model to thread into [`crate::embeddings::Embedder::from_resolved`], plus
/// the raw operator-configured id when one was set and could NOT be honoured.
///
/// Splitting the two out is what lets the CORPUS-REWRITING `ai-memory reembed`
/// verb fail closed on a silent fallback while the daemon keeps its
/// warn-and-degrade boot posture (a daemon that refuses to boot on an
/// unsupported model id would be a far worse failure mode than degrading to
/// the tier preset).
pub(crate) struct BootEmbedderModel {
    /// The tier model argument for `Embedder::from_resolved`.
    pub(crate) model: Option<crate::config::EmbeddingModel>,
    /// `Some(raw)` when `[embeddings].model` (or the legacy flat
    /// `embedding_model`) named a model this binary cannot construct, so the
    /// tier preset was substituted. `None` when the configured model was
    /// honoured, none was configured, or the backend is an API backend (where
    /// the operator's id is wired VERBATIM by `Embedder::from_resolved` and
    /// the tier preset only gates Some-vs-None).
    pub(crate) unhonoured_config_model: Option<String>,
}

/// v1.0.0 #2972 — the SINGLE resolver of the `tier_model` argument threaded
/// into [`crate::embeddings::Embedder::from_resolved`].
///
/// Pre-#2972 this two-branch decision (`tier_config.embedding_model` for API
/// backends, [`resolve_embedder_model_reported`] otherwise) was DUPLICATED in
/// [`build_embedder`] and in `cli::commands::reembed::cmd_reembed`. Two copies
/// of the rule that decides which vector space a write lands in is exactly the
/// drift #322 was: if they ever disagree, `reembed` REPLACES the whole corpus
/// with vectors of a model/dim the daemon will not score. One resolver, one
/// SSOT, structurally un-driftable.
pub(crate) fn resolve_boot_embedder_model(
    tier_config: &crate::config::TierConfig,
    app_config: &AppConfig,
) -> BootEmbedderModel {
    let resolved = app_config.resolve_embeddings();
    if crate::config::is_api_embed_backend(&resolved.backend) {
        // API backends: `Embedder::from_resolved` wires `resolved.model` (and
        // `resolved.embedding_dim`) verbatim and IGNORES this value beyond its
        // Some-vs-None gate, so there is nothing to un-honour here.
        return BootEmbedderModel {
            model: tier_config.embedding_model,
            unhonoured_config_model: None,
        };
    }
    let (model, unhonoured_config_model) = resolve_embedder_model_reported(tier_config, app_config);
    if let Some(ref raw) = unhonoured_config_model {
        tracing::warn!(configured_model = %raw, preset = ?model, "{M_UNHONOURED_MODEL}");
    }
    BootEmbedderModel {
        model,
        unhonoured_config_model,
    }
}

/// #1521 — resolve the daemon embedder model under the canonical
/// precedence ladder, mirroring the [`AppConfig::resolve_embeddings`]
/// layering for the model dimension:
///
///   1. `[embeddings].model` (sectioned v2 config, #1146)
///   2. legacy flat `embedding_model` (deprecated)
///   3. tier-preset `embedding_model`
///   4. `None` (keyword-only / embeddings disabled)
///
/// The model is read from the explicit section/flat fields rather than
/// `ResolvedEmbeddings.model` (which defaults to nomic whenever ANY
/// `[embeddings]` key is present), so a url-only section on the semantic
/// tier still keeps the tier-preset MiniLM model. A configured id the
/// 2-model daemon embedder cannot construct (or an unparseable one)
/// degrades to the tier preset — the operator picked a pin, not
/// keyword-only. Pure: no network I/O, so the precedence is unit-testable
/// without an HF-Hub fetch (`build_embedder` does the construction).
///
/// #2972 — returns the resolved model PLUS the raw operator-configured id
/// it could not honour, so a corpus-rewriting caller can refuse. The
/// boot-facing entry point is [`resolve_boot_embedder_model`], which adds the
/// API-backend branch on top of this precedence ladder.
#[allow(deprecated)]
pub(crate) fn resolve_embedder_model_reported(
    tier_config: &crate::config::TierConfig,
    app_config: &AppConfig,
) -> (Option<crate::config::EmbeddingModel>, Option<String>) {
    let preset = tier_config.embedding_model;
    let preset_label = preset
        .map(|m| m.hf_model_id().to_string())
        .unwrap_or_else(|| "none".to_string());

    let configured = app_config
        .embeddings
        .as_ref()
        .and_then(|section| section.model.clone())
        .filter(|raw| !raw.trim().is_empty())
        .map(|raw| (raw, "[embeddings].model"))
        .or_else(|| {
            app_config
                .embedding_model
                .clone()
                .filter(|raw| !raw.trim().is_empty())
                .map(|raw| (raw, "legacy embedding_model"))
        });

    let Some((raw, origin)) = configured else {
        return (preset, None);
    };
    match crate::config::EmbeddingModel::from_canonical_id(&raw) {
        Some(model) => {
            let model_id = model.hf_model_id();
            tracing::info!("{M_EC_A}{model_id}{M_EC_B}{origin}{M_EC_C}{preset_label})");
            (Some(model), None)
        }
        None => {
            tracing::warn!("{M_EF_A}{raw:?}{M_EF_B}{origin}{M_EF_C}{preset_label}");
            // #2972 — report the un-honoured id so a CORPUS-REWRITING caller
            // can refuse rather than replacing every vector under a model the
            // operator never asked for.
            (preset, Some(raw))
        }
    }
}

/// Construct the [`Embedder`] for a given tier. Returns `None` for the
/// keyword tier (no embedder requested) and on load failure (caller
/// degrades to keyword fallback). On failure the diagnostic is emitted
/// via `tracing::error!` so operators see it in `journalctl`.
///
/// This is the single canonical embedder builder used by both `serve()`
/// (HTTP daemon) and `cli::recall::run` (offline recall). Prior to W6
/// each call site had its own copy, with subtly different fallback
/// shapes — the bug at issue #322 was a direct consequence.
#[allow(deprecated)]
pub async fn build_embedder(
    feature_tier: FeatureTier,
    app_config: &AppConfig,
    db_path: &std::path::Path,
) -> Option<Embedder> {
    let tier_config = feature_tier.config();
    // #1521: consume the canonical embeddings resolver so the sectioned
    // `[embeddings]` block (#1146) drives the daemon embedder, not just
    // the deprecated flat fields.
    //
    // #1598 — construction is delegated to the single shared boot
    // entry `Embedder::from_resolved` (also used by the MCP stdio
    // init). For the local/ollama backend the model is resolved by
    // the pure `resolve_embedder_model_reported` helper (precedence:
    // `[embeddings].model` section > legacy flat `embedding_model` >
    // tier preset); for API backends the operator's `model` id is
    // wired verbatim by the resolver and the tier preset only gates
    // whether embeddings are enabled at all (Some vs None).
    let resolved_embeddings = app_config.resolve_embeddings();
    // #2972 — ONE resolver, shared with `ai-memory reembed`, so the CLI can
    // never land vectors in a different space than this daemon scores.
    let tier_model = resolve_boot_embedder_model(&tier_config, app_config).model;
    let Some(emb_model) = tier_model else {
        tracing::info!("{M_ED_A}{}{M_ED_B}", feature_tier.as_str());
        return None;
    };
    // v1.0.0 #1963 (R68/D14) + #3933 — inference-plane egress gate for EGRESSING
    // embed lanes (every API backend + the ollama+Nomic lane open a socket; the
    // local candle embedder never egresses, NOT gated). Default `allow` → no-op;
    // ENFORCED here (no embedder → keyword recall, #1593); audit best-effort.
    // #3822 resolve-then-pins the egressing lane; #3933 gates transport not name.
    let egress_pin =
        if crate::config::embed_lane_egresses(&resolved_embeddings.backend, Some(emb_model)) {
            use crate::egress::{
                EgressClass, EgressDecision, InferenceEgressMode, admit_inference_target,
            };
            let mode = InferenceEgressMode::resolve();
            match admit_inference_target(
                mode,
                EgressClass::InferenceEmbedding,
                &resolved_embeddings.url,
            ) {
                Ok(pin) => pin,
                Err(EgressDecision::Refuse {
                    class,
                    target,
                    reason,
                }) => {
                    let (ti, bk) = (feature_tier.as_str(), &resolved_embeddings.backend);
                    let (tg, md) = (crate::url_display::url_origin(&target), mode.as_str());
                    tracing::warn!("{M_E1}{ti}{M_B}{bk}{M_T}{tg}{M_M}{md}{M_R}{reason}{M_E2}");
                    // #1991 — audit against the operator-resolved `db_path`.
                    crate::storage::egress_audit::refuse_inference_egress_audited(
                        db_path, class, &target, &reason,
                    );
                    return None;
                }
                Err(EgressDecision::Allow) => None,
            }
        } else {
            None
        };
    // The HF-Hub sync API and candle model-load are blocking CPU work that
    // internally spin their own tokio runtime. Running them directly in this
    // async context panics with "Cannot drop a runtime in a context where
    // blocking is not allowed." Move the whole construction onto the blocking
    // pool so the inner runtime is owned by a dedicated thread.
    let resolved_for_build = resolved_embeddings.clone();
    let build = match tokio::task::spawn_blocking(move || {
        embeddings::Embedder::from_resolved_pinned(
            &resolved_for_build,
            Some(emb_model),
            egress_pin.as_ref(),
        )
    })
    .await
    {
        Ok(b) => b,
        Err(e) => {
            tracing::error!("embedder spawn_blocking join failed: {e}");
            return None;
        }
    };
    match build {
        Ok(Some(emb)) => {
            // v1.0.0 #2626 — the resolved dim AND ITS SOURCE. One model id
            // resolves to two widths depending on the configuration path
            // (compiled table = the model's NATIVE dim; `[embeddings].dim` /
            // AI_MEMORY_EMBED_DIM = the fleet's deliberate pin), and pre-fix
            // both nodes logged an identical successful load. Naming the
            // source makes a fleet divergence visible on one line at boot
            // instead of surfacing later as a stored blob length or a
            // postgres re-type-and-NULL.
            let s = resolved_embeddings.dim_source.as_str();
            let (d, n, t) = (emb.model_description(), emb.dim(), feature_tier.as_str());
            tracing::info!(dim_source = s, "{M_D1}{d}{M_D2}{n}{M_D3}{s}{M_D4}{t}{M_D5}");
            Some(emb)
        }
        // Unreachable with `Some(emb_model)` threaded above; kept
        // explicit so the keyword-tier contract of `from_resolved`
        // stays loud here (#1598).
        Ok(None) => None,
        Err(e) => {
            // v0.6.2 (#327): make embedder load failures loud. The
            // prior WARN level was easy to miss in DO droplet logs,
            // which led to scenario-18 black-holing (semantic recall
            // falling back to keyword-only without the operator
            // noticing). An ERROR-level log with an obvious marker
            // surfaces this immediately in `journalctl -u ai-memory`
            // or tail -f /var/log/ai-memory-serve.log.
            let tier = feature_tier.as_str();
            tracing::error!("{M_EL_ERR_A}{tier}{M_EL_ERR_B}{e:#}{M_EL_ERR_C}");
            None
        }
    }
}

/// v0.7.0 L5 — construct the LLM [`OllamaClient`] for autonomy-hook
/// capable feature tiers (`smart` / `autonomous`). Returns `None` for
/// the `keyword` / `semantic` tiers (no `llm_model` declared in the
/// [`TierConfig`]) and on Ollama unreachability (caller degrades to
/// non-LLM behaviour). On failure the diagnostic is emitted via
/// `tracing::warn!` so operators see it in `journalctl` without
/// killing the daemon — autonomy hooks are best-effort and the
/// store path must keep working when Ollama is offline.
///
/// **FX-D1 (v0.7.0, 2026-05-27).** Pre-FX-D1 this function wrapped
/// the sync [`llm::OllamaClient::build_from_resolved`] in
/// `tokio::task::spawn_blocking`. The sync constructor went through
/// the sync↔async bridge (`block_on_local`, retired in favour of
/// `block_on_local_bounded` by #3140), whose FX-C1 design panicked on the
/// current-thread arm. Production tests that defaulted to `#[tokio::test]`
/// (current-thread) hit the panic — `spawn_blocking`'s blocking-pool
/// thread inherits the outer runtime handle, so `Handle::try_current()`
/// resolved to a `CurrentThread` flavor and tripped the panic. The
/// log line was: `task 294 panicked with message "OllamaClient sync
/// wrapper called from inside a current-thread tokio runtime."`.
///
/// The surgical fix is to call the async constructor
/// [`llm::OllamaClient::build_from_resolved_async`] directly — no
/// `spawn_blocking`, no bridge call, no sync→async bridge — so
/// the construction runs on whichever tokio runtime the caller
/// brought. The defensive fix in the bridge (replace the panic
/// with a fresh-OS-thread bridge) catches every other unknown
/// callsite that might hit the same shape; this surgical fix is the
/// optimal path at this known callsite.
pub async fn build_llm_client(
    feature_tier: FeatureTier,
    app_config: &AppConfig,
    db_path: &std::path::Path,
) -> Option<llm::OllamaClient> {
    // v0.7.x (#1146) — single canonical entry through the resolver.
    // The resolver folds CLI flags (none here — `ai-memory serve`
    // exposes no CLI LLM override), AI_MEMORY_LLM_* env vars, the
    // [llm] config section, the legacy llm_model/ollama_url flat
    // fields, and the compiled tier preset. The provenance fields
    // surface via the tracing log line so RUST_LOG=ai_memory=debug
    // shows which precedence layer won.
    let resolved = app_config.resolve_llm(None, None, None);

    // No-preset-tier short-circuit: when the tier has no compiled
    // `llm_model` preset (Keyword + Semantic at v0.7.0) AND there is
    // no explicit operator intent (resolver `source == CompiledDefault`),
    // the resolver's Ollama-default-fallback should NOT pull a client
    // into existence. This matches pre-#1146 v0.6.x behaviour and
    // avoids paying a blocking reqwest call to a (likely-absent)
    // Ollama under tokio test contexts. Operators who explicitly
    // want an LLM on Keyword/Semantic set AI_MEMORY_LLM_BACKEND or
    // write a [llm] section, which moves `source` off the
    // CompiledDefault arm.
    if feature_tier.config().llm_model.is_none()
        && matches!(
            resolved.source,
            crate::config::ConfigSource::CompiledDefault
        )
    {
        tracing::debug!("{M_LLM_OFF_A}{}{M_LLM_OFF_B}", feature_tier.as_str());
        return None;
    }

    let backend = resolved.backend.clone();
    let model = resolved.model.clone();
    let source = resolved.source.as_str().to_string();
    let key_source = resolved.api_key_source.as_str().to_string();
    let tier_str = feature_tier.as_str().to_string();

    // v1.0.0 #1963 (R68/D14) — inference-plane egress gate. When the
    // operator has selected AI_MEMORY_INFERENCE_EGRESS=deny (or
    // loopback-only against an external vendor), refuse to construct the
    // outbound LLM client so no memory content can be POSTed to the vendor,
    // and emit a best-effort signed refusal. Default `allow` → no-op
    // (byte-identical legacy). ENFORCED here (no client → no egress);
    // the signed-refusal audit is best-effort (opens a fresh conn).
    // #3822 (5-agent vote 4d3ea1c5) — resolve-then-pin. Under `internal-only`
    // the target is resolved and its addresses pinned into the client
    // (`Some(pin)`); other postures return `None` (no pin). A refusal DISABLES
    // the client (the enforcement is the absence of the egress path).
    let egress_pin = {
        use crate::egress::{
            EgressClass, EgressDecision, InferenceEgressMode, admit_inference_target,
        };
        let mode = InferenceEgressMode::resolve();
        match admit_inference_target(mode, EgressClass::InferenceLlm, &resolved.base_url) {
            Ok(pin) => pin,
            Err(EgressDecision::Refuse {
                class,
                target,
                reason,
            }) => {
                let (ti, bk) = (&tier_str, &backend);
                let (tg, md) = (crate::url_display::url_origin(&target), mode.as_str());
                tracing::warn!("{M_G1}{ti}{M_B}{bk}{M_T}{tg}{M_M}{md}{M_R}{reason}{M_G2}");
                // #1991 — audit against the operator-resolved `db_path` threaded
                // from boot (honours `--db` / `AI_MEMORY_DB`).
                crate::storage::egress_audit::refuse_inference_egress_audited(
                    db_path, class, &target, &reason,
                );
                return None;
            }
            Err(EgressDecision::Allow) => None,
        }
    };

    // FX-D1 (2026-05-27): call the async constructor directly. The
    // pre-FX-D1 `spawn_blocking` wrapper drove the sync constructor
    // through the sync↔async bridge, which panicked on the current-thread
    // tokio arm (the default `#[tokio::test]` flavor). The async
    // path skips the sync→async bridge entirely so the construction
    // runs on whichever tokio runtime the caller brought, with no
    // re-entry hazard.
    let build =
        llm::OllamaClient::build_from_resolved_async_pinned(&resolved, egress_pin.as_ref()).await;

    match build {
        Ok(Some(client)) => {
            let (ti, bk, md, sr, ks) = (&tier_str, &backend, &model, &source, &key_source);
            tracing::info!("{M_L1}{ti}{M_B}{bk}{M_MD}{md}{M_SR}{sr}{M_KS}{ks}{M_L2}");
            Some(client)
        }
        Ok(None) => {
            let (ti, bk, sr) = (&tier_str, &backend, &source);
            tracing::warn!("{M_N1}{ti}{M_B}{bk}{M_SR}{sr}{M_N2}");
            None
        }
        Err(e) => {
            let (ti, bk, sr) = (&tier_str, &backend, &source);
            tracing::warn!("{M_I1}{ti}{M_B}{bk}{M_SR}{sr}{M_I2}{e}");
            None
        }
    }
}

/// Build the in-memory [`VectorIndex`] from `conn`. When `embedder_present`
/// is false, returns `None` (the keyword-only path doesn't need an index).
/// When the embedder is present but the DB is empty (or query errors),
/// returns `Some(VectorIndex::empty())` so write paths can populate it
/// in-place.
///
/// v1.0.0 #2167 §3.3 layer 1 — `active_space` is the live embedder's
/// space fingerprint; `None` means no embedder (keyword-only) → no
/// index. `Some(fp)` filters the seed set to the active space in SQL so
/// a foreign-fingerprint vector never enters the ANN graph.
///
/// v1.0.0 #2606 — `active_dim` is the live embedder's vector width. The
/// fingerprint deliberately omits the dim, so the space filter alone admitted
/// two dim populations of the SAME model id (a config-only `dim` change mints
/// them silently); both filters together are what make the claim above true.
/// See [`db::get_all_embeddings`].
#[must_use]
pub fn build_vector_index(
    conn: &Connection,
    active_space: Option<&str>,
    active_dim: usize,
) -> Option<VectorIndex> {
    let active = active_space?;
    match db::get_all_embeddings(conn, active, active_dim) {
        Ok(entries) if !entries.is_empty() => Some(hnsw::VectorIndex::build(entries)),
        _ => Some(hnsw::VectorIndex::empty()),
    }
}

/// #1579 B3 — read the boot warm-up entry set (every stored
/// embedding) over a private connection. Opened fresh so the boot
/// loader thread never touches the request-serving connection;
/// failures degrade to "no warm-up" with a WARN (the daemon keeps
/// serving keyword/FTS recall — the pre-#1579 failure posture).
pub(crate) fn load_boot_index_entries(
    db_path: &Path,
    // v1.0.0 #2167 §3.3 layer 1 — the active embedder fingerprint; the
    // boot seed set is filtered to it in SQL.
    active_space: &str,
    // v1.0.0 #2606 — the active embedder's vector width. The fingerprint
    // omits the dim, so without this a config-only dim change seeds the ANN
    // graph with two dim populations under one fingerprint.
    active_dim: usize,
) -> Option<Vec<(String, Vec<f32>)>> {
    let conn = match db::open(db_path) {
        Ok(c) => c,
        Err(e) => {
            let disp = db_path_display(db_path);
            tracing::warn!(db_path = %disp, err = %e, "{M_HNSW_OPEN_ERR}");
            return None;
        }
    };
    match db::get_all_embeddings(&conn, active_space, active_dim) {
        Ok(entries) => Some(entries),
        Err(e) => {
            tracing::warn!(err = %e, "{M_HNSW_LOAD_ERR}");
            None
        }
    }
}

/// #1579 B3 — async boot HNSW warm-up for `serve`.
///
/// Pre-#1579 the daemon built the HNSW graph SYNCHRONOUSLY at boot
/// (`get_all_embeddings` + `VectorIndex::build` on the startup path):
/// P1 measured spawn→initialize at 40 s for a 10k-vector corpus and
/// >28 min at 100k. This loader moves the whole load+build off the
/// startup path onto a background thread, reusing the #968
/// double-buffer rebuild machinery: the daemon binds and answers
/// immediately with an EMPTY index; semantic recall degrades to its
/// keyword/FTS blend until the warmed graph swaps in (the #519
/// proactive conflict check routes to its bounded-scan fallback for
/// the same window via [`hnsw::VectorIndex::is_fully_searchable`]).
///
/// Locking discipline: the `AppState.vector_index` outer mutex is
/// held only for microsecond-scale steps (seed-extend, schedule,
/// swap) — NEVER across the graph build, which runs detached on the
/// #968 rebuild thread. Request handlers therefore keep making
/// progress throughout the warm-up.
///
/// Emits one INFO line when the swap lands so operators can see
/// time-to-semantic-ready in the daemon log.
pub fn spawn_vector_index_boot_load(
    db_path: std::path::PathBuf,
    // v1.0.0 #2167 §3.3 layer 1 — the active embedder space fingerprint,
    // owned so it can move into the boot thread; filters the seed set.
    active_space: String,
    // v1.0.0 #2606 — the active embedder's vector width; narrows the seed set
    // to ONE dim population (the fingerprint omits the dim).
    active_dim: usize,
    // v0.9 #1005 — the shared seam type: boxed [`crate::hnsw::VectorSearchIndex`]
    // (today always the default HNSW backend) behind the AppState mutex.
    vector_index: Arc<tokio::sync::Mutex<Option<Box<dyn crate::hnsw::VectorSearchIndex>>>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let started = std::time::Instant::now();
        let Some(entries) = load_boot_index_entries(&db_path, &active_space, active_dim) else {
            return;
        };
        if entries.is_empty() {
            tracing::info!("{M_HNSW_EMPTY}");
            return;
        }
        let total = entries.len();
        // Step 1 — seed + schedule the background build under a BRIEF
        // outer lock. The returned handle is detached from the borrow
        // (the rebuild thread captures Arc'd internals, not `&self`),
        // so we can join it after dropping the guard.
        let build_handle = {
            let guard = vector_index.blocking_lock();
            let Some(idx) = guard.as_ref() else {
                return;
            };
            idx.seed_and_rebuild_async(entries)
        };
        let _ = build_handle.join();
        // Step 2 — swap the warmed graph in; loop covers the
        // rebuild-CAS race with any routine 200-overflow rebuild that
        // was scheduled by boot-window writes (see
        // `VectorIndex::warm_boot` for the same contract).
        loop {
            let pending = {
                let guard = vector_index.blocking_lock();
                let Some(idx) = guard.as_ref() else {
                    return;
                };
                if idx.is_fully_searchable() {
                    None
                } else {
                    Some(idx.rebuild_async())
                }
            };
            match pending {
                None => break,
                Some(handle) => {
                    let _ = handle.join();
                    // A no-op handle (rebuild CAS busy) joins
                    // instantly — pace the retry so the loop doesn't
                    // spin while the in-flight build finishes.
                    std::thread::sleep(crate::hnsw::REBUILD_WAIT_POLL_INTERVAL);
                }
            }
        }
        #[allow(clippy::cast_possible_truncation)]
        let elapsed_ms = started.elapsed().as_millis() as u64;
        tracing::info!(entries = total, elapsed_ms, "{M_HNSW_WARM}");
    })
}

/// v1.0.0 pg-parity PR-B — dispatch `verify-audit-trail`, routing the
/// audit-chain verification to the POSTGRES twin
/// ([`crate::store::postgres::PostgresStore::verify_audit_trail`]) when
/// `--store-url` (or the #1927 non-argv `AI_MEMORY_STORE_URL_FILE` /
/// `AI_MEMORY_STORE_URL` channel) resolves to a `postgres://` DSN, else
/// to the local sqlite path ([`crate::cli::verify_audit_trail::run`]).
/// A `sqlite:///path` store-url opens THAT file rather than `--db`; any
/// other scheme is refused — the same URL-scheme dispatch
/// [`build_store_handle`] performs. The exit-code + verdict contract is
/// rendered once via [`crate::cli::verify_audit_trail::render`], so both
/// backends behave identically (GATE K3 parity).
///
/// # Errors
///
/// Propagates a store-url resolution error, a postgres connect / verify
/// error, an unrecognised scheme, or the sqlite open / verify error.
pub(super) async fn run_verify_audit_trail(
    db_path: &Path,
    a: &crate::cli::verify_audit_trail::VerifyAuditTrailArgs,
    app_config: &AppConfig,
    audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
) -> Result<i32> {
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut so = stdout;
    let mut se = stderr;
    let mut out = cli::CliOutput::from_std(&mut so, &mut se);

    // #1927 — prefer the non-argv credential channel over the
    // world-readable `--store-url` argv, exactly as `build_store_handle`
    // does for `serve` / `curator`.
    let resolved = resolve_store_url(a.store_url.as_deref())?;

    match resolved.as_deref() {
        Some(url) if is_postgres_url(url) => {
            verify_audit_trail_postgres(url, a, app_config, audit_pubkey, &mut out).await
        }
        Some(url) => {
            let path = sqlite_store_url_to_path(url).ok_or_else(|| {
                anyhow::anyhow!(
                    "unrecognised --store-url: {} (expected postgres://... or sqlite:///path)",
                    crate::url_display::store_url_display(url)
                )
            })?;
            crate::cli::verify_audit_trail::run(Path::new(path), a, audit_pubkey, &mut out)
        }
        None => crate::cli::verify_audit_trail::run(db_path, a, audit_pubkey, &mut out),
    }
}

/// Mirror [`build_store_handle`]'s `sqlite://` scheme handling so a
/// `--store-url sqlite:///path` on `verify-audit-trail` opens the SAME
/// file the daemon would. Returns `None` for a non-sqlite scheme.
pub(super) fn sqlite_store_url_to_path(url: &str) -> Option<&str> {
    let path = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("SQLITE://"))?;
    Some(
        path.strip_prefix('/')
            .map_or(path, |p| if p.starts_with('/') { p } else { path }),
    )
}

/// Postgres arm of [`run_verify_audit_trail`] — reuses the SAME
/// no-embedder connect precedent [`build_store_handle`] uses (a verify
/// touches only the append-only audit chain, never a vector, so the
/// legacy `DEFAULT_EMBEDDING_DIM` path applies and no auto-migrate is
/// needed), then dispatches to the postgres `verify_audit_trail` twin
/// and renders identically to the sqlite path.
#[cfg(feature = "sal-postgres")]
pub(super) async fn verify_audit_trail_postgres(
    url: &str,
    a: &crate::cli::verify_audit_trail::VerifyAuditTrailArgs,
    app_config: &AppConfig,
    audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
    out: &mut cli::CliOutput<'_>,
) -> Result<i32> {
    let timeout = app_config
        .postgres_statement_timeout_secs
        .unwrap_or(crate::store::postgres::DEFAULT_STATEMENT_TIMEOUT_SECS);
    // #1579 A3 (SECURITY) — never echo the credential.
    let display_url = crate::url_display::store_url_display(url);
    tracing::info!("verify-audit-trail: opening Postgres SAL store at {display_url}");
    let store = crate::store::postgres::PostgresStore::connect_with_dim_and_timeout(
        url,
        crate::store::postgres::DEFAULT_EMBEDDING_DIM,
        timeout,
        app_config.resolve_pg_pool(),
    )
    .await
    .map_err(|e| anyhow::anyhow!("connect postgres adapter for verify-audit-trail: {e}"))?;
    let report = store
        .verify_audit_trail(a.since.as_deref(), audit_pubkey)
        .await
        .map_err(|e| anyhow::anyhow!("verify_audit_trail over postgres signed_events: {e}"))?;
    crate::cli::verify_audit_trail::render(&report, a.json, out)
}

/// Fail-closed stub for a binary built WITHOUT `--features sal-postgres`:
/// the store-url resolved to postgres but this binary cannot open it, so
/// refuse loudly rather than silently verifying the wrong (sqlite) store
/// — mirrors [`crate::store_url::refuse_postgres_store_url_without_feature`].
#[cfg(not(feature = "sal-postgres"))]
#[allow(clippy::unused_async)]
async fn verify_audit_trail_postgres(
    url: &str,
    _a: &crate::cli::verify_audit_trail::VerifyAuditTrailArgs,
    _app_config: &AppConfig,
    _audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
    _out: &mut cli::CliOutput<'_>,
) -> Result<i32> {
    anyhow::bail!(
        "--store-url postgres:// requires the binary to be built with \
         --features sal-postgres; this binary was built without it (verifying {})",
        crate::url_display::store_url_display(url)
    )
}
