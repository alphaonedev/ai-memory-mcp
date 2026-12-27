// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP stdio server bootstrap, config hot-reload, and main request loop (`run_mcp_server`).

#![allow(clippy::too_many_lines)]

use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::sync::Arc;

use serde_json::Value;

use crate::config::{AppConfig, FeatureTier};
use crate::db;
use crate::embeddings::{Embed, Embedder};
use crate::hnsw::VectorSearchIndex;
use crate::llm::OllamaClient;
use crate::reranker::{BatchedReranker, CrossEncoder};

use super::ack_barrier;
use super::atomise;
use super::backfill::{
    BOOT_BACKFILL_BLOCKING_BUDGET, run_embedding_backfill_bounded, spawn_boot_backfill,
};
use super::dispatch::handle_request;
use super::governance_gates::set_pre_event_enforce_gate;
use super::ingest_multistep;
use super::jsonrpc;
use super::protocol::{RpcRequest, err_response};
use super::shutdown;
use super::signal_hooks::{set_post_signal_ack_sink, set_pre_signal_send_gate};
use super::stdio_drain::{self, MCP_MAX_DRAIN_BYTES, MCP_MAX_LINE_BYTES};

/// Effective-tier banner label for the fully-provisioned tier — the
/// `config.rs` `FeatureTier` spellings are vendor-carve-out-frozen, so the
/// banner keeps a file-local spelling (#1558 batch 6).
const EFFECTIVE_TIER_AUTONOMOUS: &str = "autonomous";

/// #4347 (F-4) — write one reply, but only when the stop has not fenced the
/// request: EVERY reply goes through [`shutdown::ShutdownGate::commit_ack`], so
/// "no reply after a stop" is uniform (parse-error and oversize replies carry
/// no write, but the invariant must not depend on that). `false`: the request
/// was fenced, nothing was written and the caller stops serving.
pub(super) fn reply_unless_fenced(
    stdout: &mut io::Stdout,
    reply: &ack_barrier::Reply,
) -> anyhow::Result<bool> {
    if !shutdown::gate().commit_ack() {
        return Ok(false);
    }
    let out = serde_json::to_string(reply.response())?;
    writeln!(stdout, "{out}")?;
    stdout.flush()?;
    Ok(true)
}

/// v0.7 Track H — H2: best-effort load of the active Ed25519 keypair
/// for the MCP daemon. Logs to stderr (the MCP convention — stdout owns
/// JSON-RPC). Missing keypair returns `None` and link writes go in
/// unsigned; operator opts in by running `ai-memory identity generate`.
///
/// # Resolution order
///
/// 1. The keypair file matching the *resolved* `agent_id` for this
///    process (lets an operator who explicitly enrolled a per-NHI key
///    via `ai-memory identity generate <agent-id>` get that key picked
///    up automatically).
/// 2. Fallback to the substrate-managed `daemon` keypair (auto-generated
///    on first `serve`/`mcp` start, persisted under `<keys>/daemon.priv`).
///    This mirrors `daemon_runtime::ensure_and_load_daemon_keypair` so
///    the HTTP and MCP transports converge on the same signing key when
///    no NHI-specific key has been enrolled — closing the v0.7.0 #811
///    regression where MCP saw `host:FROSTYi.local:pid-XXX` from
///    `resolve_agent_id(None, None)`, failed the agent-keyed lookup, and
///    silently fell back to unsigned writes despite the daemon key
///    sitting on disk.
fn load_active_keypair_for_mcp() -> Option<crate::identity::keypair::AgentKeypair> {
    let dir = crate::identity::keypair::default_key_dir().ok()?;
    if !dir.exists() {
        return None;
    }
    let agent_id = crate::identity::resolve_agent_id(None, None).ok();
    load_active_keypair_for_mcp_in(&dir, agent_id.as_deref())
}

/// Inner resolution used by [`load_active_keypair_for_mcp`]; split out so
/// it can be unit-tested without touching the host's real keys dir.
pub(super) fn load_active_keypair_for_mcp_in(
    dir: &std::path::Path,
    agent_id: Option<&str>,
) -> Option<crate::identity::keypair::AgentKeypair> {
    if let Some(agent_id) = agent_id {
        match crate::identity::keypair::load(agent_id, dir) {
            Ok(kp) if kp.can_sign() => return Some(kp),
            Ok(_) => {}
            Err(e) => {
                // v1.0.0 #3051 — one shared not-found predicate with the CLI
                // twin (`cli::link::warn_unless_not_found`); see
                // `identity::keypair::is_key_absent_error`.
                if !crate::identity::keypair::is_key_absent_error(&e) {
                    eprintln!("ai-memory: keypair load failed for {agent_id}: {e:#}");
                }
            }
        }
    }
    // Fallback: substrate-managed daemon keypair (created by the
    // serve/mcp boot path; see daemon_runtime::ensure_and_load_daemon_keypair).
    match crate::identity::keypair::load(crate::identity::keypair::DAEMON_KEYPAIR_LABEL, dir) {
        Ok(kp) if kp.can_sign() => Some(kp),
        Ok(_) => None,
        Err(e) => {
            // v1.0.0 #3051 — shared predicate (see the per-agent rung above).
            if !crate::identity::keypair::is_key_absent_error(&e) {
                eprintln!("ai-memory: daemon keypair load failed: {e:#}");
            }
            None
        }
    }
}

/// v1.0.0 #2172 — build the `memory_atomise` tool handler from the CURRENT
/// resolved `[llm]` client.
///
/// Called at MCP boot AND rebuilt INSIDE the config-mtime reload block so a
/// `[llm]` hot-swap re-points the atomiser — and the signed
/// `atomisation_complete` `curator_model` (#1244) — at the client that
/// ACTUALLY runs, closing the boot-capture where `memory_atomise` silently
/// kept driving the OLD model/provider after a swap (and a disabling reload
/// kept egressing memory content to the old vendor, bypassing the #1963
/// egress re-eval). Returns `None` when no LLM is wired (keyword/semantic
/// tier, egress-refused, or an unreachable backend) — the tier-locked
/// advisory posture.
pub(super) fn build_atomise_handler(
    llm: Option<&Arc<OllamaClient>>,
    tier_config: &crate::config::TierConfig,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
) -> Option<Arc<atomise::AtomiseToolHandler>> {
    let llm_client = llm?;
    let curator: Box<dyn crate::atomisation::curator::Curator> = Box::new(
        crate::atomisation::curator::LlmCurator::new(llm_client.clone()),
    );
    let keypair_arc = active_keypair.map(|kp| Arc::new(kp.clone()));
    // v0.7.0 (#1244) — thread the LIVE model name so the signed
    // `atomisation_complete` payload's `curator_model` reflects the client
    // that actually ran (post-swap: the NEW model, never the boot string).
    let curator_model = llm_client.model_name().to_string();
    let atomiser = Arc::new(
        crate::atomisation::Atomiser::new(
            curator,
            keypair_arc,
            crate::atomisation::AtomiserConfig::default(),
            tier_config.tier,
        )
        .with_curator_model(curator_model),
    );
    Some(Arc::new(atomise::AtomiseToolHandler::new(
        atomiser,
        tier_config.tier,
    )))
}

/// v1.0.0 #2172 — build the `memory_ingest_multistep` handler from the
/// CURRENT resolved `[llm]` client. Rebuilt inside the reload block for the
/// same reason as [`build_atomise_handler`]: without it a post-swap
/// `memory_ingest_multistep` silently runs the OLD model/provider.
pub(super) fn build_ingest_multistep_handler(
    llm: Option<&Arc<OllamaClient>>,
    tier_config: &crate::config::TierConfig,
) -> Option<Arc<ingest_multistep::IngestMultistepHandler>> {
    let llm_client = llm?;
    let dispatch: Arc<dyn crate::multistep_ingest::LlmDispatch> = Arc::new(
        crate::multistep_ingest::executor::OllamaDispatch::new(llm_client.clone()),
    );
    Some(Arc::new(ingest_multistep::IngestMultistepHandler::new(
        dispatch,
        tier_config.tier,
    )))
}

#[allow(clippy::too_many_lines)]
#[allow(deprecated)] // DOC-6: legacy AppConfig.llm_model / embedding_model fallback
pub fn run_mcp_server(
    db_path: &Path,
    tier: FeatureTier,
    app_config: &AppConfig,
    profile: &crate::profile::Profile,
) -> anyhow::Result<()> {
    // Pillar 3 / Stream E — wire `tracing` for the MCP entrypoint so the
    // per-tool spans added in `handle_request` actually surface. The
    // writer is pinned to stderr because stdio JSON-RPC owns stdout;
    // emitting trace lines there would corrupt the protocol. `try_init`
    // is a no-op if a subscriber was already installed by another
    // command in the same process.
    // v1.0.0 #3436 — this call site got the stderr pin right by hand
    // (stdio JSON-RPC owns stdout, so a trace line here corrupts the
    // protocol outright); it now shares the funnel with `serve` and
    // `sync-daemon` so the guarantee is owned in ONE place instead of
    // being rediscovered per verb.
    crate::logging::init_console_tracing(&[]);

    // #3829 - DEFENCE-IN-DEPTH: require POSITIVE evidence that fd 0 is a proven
    // inherited stdio channel (pipe / tty / regular file, or an AF_UNIX
    // socketpair which warns) before the stdio loop opens, and REFUSE otherwise
    // - a socket handed directly as fd 0 (systemd StandardInput=socket, socat
    // ...-LISTEN,nofork), a non-AF_UNIX / unreadable-family socket, or an
    // uninspectable fd (fstat seccomp/LSM-denied, distinct from a closed EBADF).
    // The static check-mcp-transport-isolation.py gate proves src/mcp constructs
    // no socket; this guard covers a socket handed in AS fd 0. A supervisor
    // RELAY (ssh, socat fork/EXEC) leaves fd 0 a genuine pipe and is OUT OF
    // REACH of any fd check - its transport is the relay's (see SECURITY.md
    // #3829). WARN-only on AF_UNIX (the #3827 UDS lane).
    crate::stdio_guard::enforce_stdin_is_inherited_channel()?;

    // #3356: configured-but-invalid identity aborts boot rather than becoming unresolved.
    let session_agent = crate::identity::resolve_mcp_read_visibility_caller()?;
    // #9637: one fail-closed load; an existing hooks file that cannot be honoured refuses boot.
    let startup_hooks = crate::hooks::config::HookConfig::load_for_boot()?;

    let mut conn = db::open(db_path)?;

    // #9926 — install the stdio session signer when
    // AI_MEMORY_MCP_SIGNING_KEY_FILE is set (a no-op when unset). Every
    // refusal (unsafe key file, drift from the bound key, unbound agent)
    // aborts boot before the stdio loop opens, under both REQUIRE settings.
    crate::storage::session_signer::install_from_env(
        &conn,
        session_agent.as_deref(),
        app_config.mcp_federation_forward_url.is_some(),
    )?;

    // #1775 — boot WARN when archive_on_gc is explicitly false (the GC
    // sweep + memory_forget become permanent hard-delete with no archive
    // and no rollback). One-shot via an internal `std::sync::Once`.
    app_config.warn_if_archive_on_gc_disabled();

    // #1720 B3 — boot-time operator self-lockout guard. When the operator
    // has set AI_MEMORY_AGENT_ID (read-path ownership filtering scopes
    // private rows to that caller), warn — or, under
    // AI_MEMORY_REQUIRE_OWNED_ROWS, refuse to boot — if pre-existing
    // private rows are owned by a different / pid-suffixed / unowned id,
    // naming `ai-memory reown` as the fix. No-op when the env id is unset
    // (single-operator trust-all default). The `?` makes the refuse posture
    // abort MCP startup before the stdio loop opens.
    crate::storage::lockout::enforce_owner_lockout_guard(&conn)?;
    // #4285 — boot WARN listing every corrupt governance standard.
    crate::storage::boot_warn_corrupt_governance_standards(&conn);

    // v1.0.0 #3383 — seed the process-wide admin allowlist from the resolved
    // operator configuration. MCP stdio has no `AppState`, so before this the
    // `memory_archive_purge` `as_admin` escalation had NOTHING to check
    // against and was honoured on the caller's say-so. Seeding here (a boot
    // decision, never a per-request flip) gives `crate::identity::is_admin_agent`
    // the same `[admin].agent_ids` + `AI_MEMORY_ADMIN_AGENT_IDS` ladder the
    // HTTP daemon resolves into `AppState.admin_agent_ids`. Default-closed:
    // with nothing configured the allowlist is empty and no caller is admin.
    crate::identity::set_admin_agent_ids(crate::config::admin_ids::resolve_admin_agent_ids(
        app_config.admin.as_ref(),
    ));
    crate::write_events::ensure_store_notify_hooks_installed();

    // #1583 (SEC, MED) — install the substrate `GOVERNANCE_PRE_WRITE`
    // agent-action gate on the MCP write surface. Pre-#1583 the hook
    // was installed ONLY by the HTTP daemon (`bootstrap_serve`), so an
    // operator's `memory_write` agent-action rules were silently
    // bypassed for every MCP-driven `memory_store` / `memory_consolidate`
    // / `memory_reflect` — the primary NHI agent interface. (Namespace
    // CorePolicy standards were always enforced via `db::enforce_governance`
    // on the store path; this closes the SEPARATE agent-action layer.)
    //
    // The hook fires synchronously from inside `storage::insert`, which
    // borrows `conn`, so it needs its OWN consultation connection. When
    // that open fails the hook fails CLOSED (#1455). The deferred-audit
    // drainer chain-logs refusals; its supervisor thread is detached for
    // the lifetime of the MCP process.
    // v0.8.0 PE-4 (#1732) — crash-durable journal variant. The MCP stdio
    // path has NO shutdown drain, so durability + boot recovery is the
    // only thing standing between a SIGKILL and a lost refusal row on the
    // NHI-primary interface. Recovery runs synchronously here, before the
    // governance hooks install below (replay-all-then-go-live).
    let (mcp_governance_queue, _mcp_governance_supervisor) =
        crate::storage::deferred_audit::install_deferred_audit_drainer_with_journal(db_path);
    let mcp_rule_cache = std::sync::Arc::new(crate::governance::rule_cache::RuleCache::new());
    let mcp_hook_conn: Option<std::sync::Arc<std::sync::Mutex<rusqlite::Connection>>> =
        match db::open(db_path) {
            Ok(c) => Some(std::sync::Arc::new(std::sync::Mutex::new(c))),
            Err(e) => {
                eprintln!(
                    "ai-memory: #1583 — failed to open governance consultation connection \
                     ({e}); the pre-write gate will fail CLOSED on every MCP write"
                );
                None
            }
        };
    crate::hooks::governance_install::install_governance_pre_write_hook(
        db_path,
        &mcp_governance_queue,
        &mcp_rule_cache,
        mcp_hook_conn.clone(),
    );
    // #1685 — also install the wire-action egress gate on the MCP surface.
    // Previously ONLY `serve` (HTTP) installed GOVERNANCE_PRE_ACTION, so the
    // skill_export (FilesystemWrite) + LLM (NetworkRequest) egress sinks
    // fail-OPEN under `ai-memory mcp` — the primary NHI interface. Same shared
    // installer + the same long-lived consultation connection.
    crate::hooks::governance_install::install_governance_pre_action_hook(
        db_path,
        &mcp_governance_queue,
        &mcp_rule_cache,
        mcp_hook_conn,
    );

    // #1714 (v0.8.0, P1) — wire the MCP `memory_signal_ack` → `PostSignalAck`
    // hook bridge. The synchronous stdio dispatch can't `.await` a hook chain,
    // so a best-effort observer thread (self-contained runtime) drains acks and
    // fires the chain. INERT BY DEFAULT: load the operator's `[[hook]]` config,
    // build the `PostSignalAck` chain, and install the sink ONLY when that
    // chain is non-empty — a deployment with no such hook configured is
    // byte-identical to pre-#1714. `pre_signal_send` enforcement over MCP needs
    // a synchronous in-dispatch chain and is tracked separately.
    {
        use crate::hooks::{HookChain, HookEvent, spawn_post_event_observer};
        let all_hooks = &startup_hooks;
        let chain = HookChain::for_event(all_hooks, HookEvent::PostSignalAck);
        if !chain.hooks().is_empty() {
            let registry = crate::hooks::ExecutorRegistry::from_hooks(chain.hooks());
            let sink = spawn_post_event_observer(
                std::sync::Arc::new(chain),
                registry,
                HookEvent::PostSignalAck,
            );
            set_post_signal_ack_sink(sink);
            eprintln!(
                "ai-memory: #1714 — MCP PostSignalAck hook bridge installed \
                 ({} post_signal_ack hook(s))",
                all_hooks
                    .iter()
                    .filter(|h| h.event == HookEvent::PostSignalAck)
                    .count()
            );
        }
    }

    // #1752 — MCP PreSignalSend ENFORCEMENT gate. Same inert-by-default load as
    // the #1714 PostSignalAck bridge, but PRE/deny-capable: the dispatch fires
    // the chain synchronously before sign+insert (via `block_on_local_bounded`), so a
    // `Deny` actually refuses the send. Installed only when an operator
    // `pre_signal_send` `[[hook]]` is configured; otherwise byte-identical to
    // pre-#1752. Design: 5-agent vote (memory `4d3ea1c5`).
    {
        use crate::hooks::{HookChain, HookEvent};
        let chain = HookChain::for_event(&startup_hooks, HookEvent::PreSignalSend);
        if !chain.hooks().is_empty() {
            let registry = crate::hooks::ExecutorRegistry::from_hooks(chain.hooks());
            let n = chain.hooks().len();
            set_pre_signal_send_gate(std::sync::Arc::new(chain), registry);
            eprintln!(
                "ai-memory: #1752 — MCP PreSignalSend enforcement gate installed \
                 ({n} pre_signal_send hook(s))"
            );
        }
    }

    // #1885 (critical) — MCP PRE-event mandatory-hook-presence ENFORCEMENT gate.
    // Wire `dispatch_pre_event_enforced` into the real pre-event MCP handlers
    // (memory_store → PreStore, plus delete / promote / link / consolidate /
    // reflect) so `[hooks].enforce_mode = enforce` + a `required_events` entry
    // with NO enabled hook actually DENIES the operation, closing the silent
    // bypass where every write resolved an empty chain that Allowed while the
    // boot banner / doctor only warned "WILL DENY". Installed ONLY when enforce
    // is active AND at least one required event is declared → default (off)
    // deployments are byte-identical to pre-#1885 (gate never installed).
    {
        use crate::hooks::HookEnforceMode;
        let mode = app_config.resolve_hooks_enforce_mode();
        let required = app_config.resolve_required_events();
        if mode != HookEnforceMode::Off && !required.is_empty() {
            let all_hooks = startup_hooks;
            let registry = crate::hooks::ExecutorRegistry::from_hooks(&all_hooks);
            eprintln!(
                "ai-memory: #1885 — MCP pre-event enforcement gate installed \
                 (enforce_mode={}, {} required event(s))",
                mode.as_str(),
                required.len()
            );
            set_pre_event_enforce_gate(all_hooks, mode, required, registry);
        }
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout();

    let mut tier_config = tier.config();
    eprintln!("ai-memory: requested tier = {}", tier.as_str());
    // v0.6.4-001 — log resolved profile so an operator inspecting MCP
    // boot stderr can immediately see which tool surface is active.
    // Family-scoped filtering of tools/list arrives in v0.6.4-002.
    let family_names: Vec<&'static str> = profile.families().iter().map(|f| f.name()).collect();
    eprintln!(
        "ai-memory: profile = {} families ({}); expected tool count = {}",
        profile.families().len(),
        family_names.join(", "),
        profile.expected_tool_count()
    );

    // Apply config.toml overrides — tiers gate features, models are independently configurable.
    // Only override if the tier actually uses an LLM (smart/autonomous). The legacy flat-field
    // `llm_model` is provider/model-agnostic (#1067 / #1146 / #1490): ANY model string is honored
    // here and the concrete backend/model is resolved through `resolve_llm` below (which folds
    // this same flat field through its Legacy arm). This is only a tier-gate carrier — no vendor
    // or model name is hardcoded, and no override is silently dropped.
    if tier_config.llm_model.is_some()
        && let Some(ref llm_override) = app_config.llm_model
    {
        let trimmed = llm_override.trim();
        if trimmed.is_empty() {
            eprintln!("ai-memory: empty llm_model override ignored, using tier default");
        } else {
            tier_config.llm_model = Some(trimmed.to_string());
            eprintln!("ai-memory: llm_model override from config: {trimmed}");
        }
    }

    // Apply embedding model override from config.toml
    if tier_config.embedding_model.is_some()
        && let Some(ref emb_override) = app_config.embedding_model
    {
        match emb_override.as_str() {
            "mini_lm_l6_v2" => {
                tier_config.embedding_model = Some(crate::config::EmbeddingModel::MiniLmL6V2);
                eprintln!("ai-memory: embedding_model override from config: mini_lm_l6_v2 (local)");
            }
            "nomic_embed_v15" => {
                tier_config.embedding_model = Some(crate::config::EmbeddingModel::NomicEmbedV15);
                eprintln!(
                    "ai-memory: embedding_model override from config: nomic_embed_v15 (Ollama)"
                );
            }
            other => {
                eprintln!("ai-memory: unknown embedding_model '{other}', using tier default");
            }
        }
    }

    // --- Initialize LLM (smart tier and above) — before embedder so Ollama
    //     client can be shared with nomic embedder ---
    //
    // #1142 ported the env-aware resolver from
    // `src/daemon_runtime.rs:1746-1798` into MCP stdio. #1143 collapsed
    // the inline env-vs-legacy match into the shared
    // `OllamaClient::build_for_init` helper so every synchronous LLM
    // init site (MCP stdio LLM, MCP embed fallback, CLI `atomise`,
    // CLI `curator`) shares one resolution rule. Behavioural parity
    // with the daemon's async wrapper is pinned by tests in
    // `src/llm.rs::tests::build_for_init_*`.
    // v0.7.x (#1146) — single canonical entry through the resolver.
    // The resolver folds CLI flags (none at MCP boot), AI_MEMORY_LLM_*
    // env vars, the [llm] config section, the legacy
    // `llm_model`/`ollama_url` flat fields, and the compiled tier
    // preset. The provenance fields on `ResolvedLlm` (`source`,
    // `api_key_source`) surface in the startup banner so the operator
    // can see WHICH layer won.
    // v1.0.0 #2166 — resolve + build the `[llm]` client through the shared
    // helper so the MCP boot path and the between-request config-mtime
    // reload path (in the stdio loop below) can never drift. The helper
    // re-runs the #1963 inference-plane egress gate, honours the
    // no-preset-tier short-circuit, and emits the operator-facing boot
    // banners (`verbose_banner = true`). Kept `mut` so a live config.toml
    // `[llm]` change can hot-swap it WITHOUT restarting the MCP process.
    let mut llm: Option<Arc<OllamaClient>> =
        crate::reload::resolve_and_build_mcp_llm(app_config, &tier_config, db_path, true);

    // --- Initialize embedder (semantic tier and above) ---
    //
    // #1598 — single shared boot entry: `Embedder::from_resolved`
    // consumes the canonical `AppConfig::resolve_embeddings()` ladder
    // (AI_MEMORY_EMBED_* env > [embeddings] section > legacy flat >
    // compiled default) and builds either an OpenAI-compatible remote
    // embed client (API backends: OpenRouter, HF TEI, vLLM, …) or the
    // historical dedicated-Ollama embed client. This supersedes the
    // #1143 clone-the-LLM-client heuristic at this site: the embed
    // client is ALWAYS its own client now, never a clone of the chat
    // LLM client.
    //
    // #1593 FAIL-CLOSED: when embedder construction fails, the daemon
    // degrades to keyword recall (embedder = None) with a loud stderr
    // breadcrumb — it NEVER routes embedding requests through the
    // chat LLM client (the pre-#1143 silent-wrong-wire-shape trap).
    let resolved_embeddings = app_config.resolve_embeddings();
    // v1.0.0 #1963 (R68/D14) — inference-plane egress gate for EGRESSING embed
    // lanes (every API backend, plus the ollama+Nomic lane — #3933, which opens
    // a socket to the resolved URL); the local in-process candle embedder never
    // egresses and is NOT gated.
    // #3822 (A2) — resolve-then-pin for the egressing lane; #3933 gates on
    // transport, not backend name.
    let (embed_egress_refused, embed_egress_pin) = if crate::config::embed_lane_egresses(
        &resolved_embeddings.backend,
        tier_config.embedding_model,
    ) {
        match crate::egress::admit_inference_target(
            crate::egress::InferenceEgressMode::resolve(),
            crate::egress::EgressClass::InferenceEmbedding,
            &resolved_embeddings.url,
        ) {
            Ok(pin) => (false, pin),
            Err(crate::egress::EgressDecision::Refuse {
                class,
                target,
                reason,
            }) => {
                eprintln!(
                    "ai-memory: embedder DISABLED by inference-plane egress gate \
                         (target={}); {reason} — semantic recall degrades to keyword (#1963/#3822)",
                    crate::url_display::url_origin(&target)
                );
                // #3429 (sibling of #1991) — audit into the store this MCP
                // process actually opened (`db_path`).
                crate::storage::egress_audit::refuse_inference_egress_audited(
                    db_path, class, &target, &reason,
                );
                (true, None)
            }
            Err(crate::egress::EgressDecision::Allow) => (false, None),
        }
    } else {
        (false, None)
    };
    let embedder = if embed_egress_refused {
        None
    } else {
        match Embedder::from_resolved_pinned(
            &resolved_embeddings,
            tier_config.embedding_model,
            embed_egress_pin.as_ref(),
        ) {
            Ok(Some(emb)) => {
                eprintln!("ai-memory: embedder loaded ({})", emb.model_description());
                // v0.7.0 issue #1260 — batch size from the canonical #1146
                // precedence ladder (AI_MEMORY_EMBED_BACKFILL_BATCH env >
                // [embeddings].backfill_batch config > compiled default 100),
                // via the same resolver output the embedder was built from.
                let embed_batch_size = resolved_embeddings.backfill_batch as usize;

                // v1.0.0 #2167 (S8) — seed the process-wide active-space
                // BEFORE any backfill (foreground or background) so the
                // archive-RESTORE heal and the boot adoption below classify
                // rows against this process's live model.
                crate::embeddings::set_active_embedding_space(Some(emb.space_fingerprint()));
                // v1.0.0 #2167 §5+§6 — adopt legacy NULL-space rows + emit the
                // census WARN. Runs on the quiescent boot corpus, before the
                // #3329 backfill dispatch: adoption stamps EXISTING-embedded
                // NULL-space rows (a set disjoint from the UNEMBEDDED rows the
                // backfill creates), so their order is correctness-independent,
                // and running it first avoids write contention with a
                // background drain that opens its own connection.
                db::embedding_space_boot_maintenance(&conn, &emb.space_fingerprint(), emb.dim());

                // #3329 — WHEN the boot embedding backfill runs relative to the
                // MCP `initialize` handshake. Pre-#3329 the sweep ran
                // SYNCHRONOUSLY HERE, before the stdio loop opened, so a DB
                // with an embedding backlog (or a concurrent `reembed`) timed
                // out the client's 30 s handshake and the server came up
                // advertising 0 tools. DATA INTEGRITY is unaffected in every
                // mode: the durable memory TEXT is the source of truth and is
                // never touched here — only the derived vector is deferred, and
                // not-yet-embedded rows stay keyword-recallable, so recall
                // degrades (fewer semantically-scored rows) rather than ever
                // returning a wrong result (the same already-supported
                // partial-embed state as a federation import / partial reembed;
                // the #1579 B3 HNSW warm build below already serves keyword/FTS
                // until vectors and the index catch up).
                match app_config.resolve_embed_backfill_on_boot() {
                    crate::config::BackfillOnBoot::Off => {
                        eprintln!(
                            "ai-memory: [embeddings] backfill_on_boot=off — skipping the boot \
                             embedding backfill; unembedded rows stay keyword-recallable. Run \
                             `ai-memory reembed` to fill vectors (#3329)"
                        );
                    }
                    crate::config::BackfillOnBoot::Blocking => {
                        eprintln!(
                            "ai-memory: [embeddings] backfill_on_boot=blocking — draining the \
                             embedding backlog BEFORE completing the MCP initialize handshake; \
                             bounded to {}s, then the remainder drains in the background. Prefer \
                             the default `background`, or pre-drain with `ai-memory reembed` (#3329)",
                            BOOT_BACKFILL_BLOCKING_BUDGET.as_secs()
                        );
                        let deadline = std::time::Instant::now() + BOOT_BACKFILL_BLOCKING_BUDGET;
                        match run_embedding_backfill_bounded(
                            &mut conn,
                            &emb,
                            embed_batch_size,
                            Some(deadline),
                        ) {
                            Ok(progress) if progress.deadline_hit => {
                                tracing::warn!(
                                    "boot embedding backfill hit the {}s startup budget with a \
                                     backlog remaining ({} filled so far) — draining the \
                                     remainder in the background so the handshake is not blocked \
                                     (#3329)",
                                    BOOT_BACKFILL_BLOCKING_BUDGET.as_secs(),
                                    progress.ok
                                );
                                spawn_boot_backfill(db_path, emb.clone(), embed_batch_size);
                            }
                            Ok(_) => {}
                            Err(e) => eprintln!("ai-memory: backfill failed: {e}"),
                        }
                    }
                    crate::config::BackfillOnBoot::Background => {
                        eprintln!(
                            "ai-memory: [embeddings] backfill_on_boot=background — MCP tools are \
                             available immediately; the embedding backlog drains in the \
                             background and semantic recall degrades to keyword until vectors \
                             exist (#3329)"
                        );
                        spawn_boot_backfill(db_path, emb.clone(), embed_batch_size);
                    }
                }
                Some(emb)
            }
            Ok(None) => None,
            Err(e) => {
                eprintln!(
                    "ai-memory: embedder init failed (backend={}, model={}, url={}, \
                 source={}): {e:#} — semantic recall DEGRADED to keyword \
                 (#1143, #1593, #1598)",
                    resolved_embeddings.backend,
                    resolved_embeddings.model,
                    resolved_embeddings.url,
                    resolved_embeddings.source.as_str(),
                );
                None
            }
        }
    };

    // --- Build HNSW vector index (semantic tier and above) ---
    //
    // #1579 B3 — async boot. Pre-#1579 this site ran
    // `get_all_embeddings` + `VectorIndex::build` SYNCHRONOUSLY before
    // the stdio loop started (P1 audit: 40 s to `initialize` at 10k
    // vectors, >28 min at 100k). The server now answers immediately
    // with an EMPTY index while a background thread loads the stored
    // embeddings over its own connection and warms the graph through
    // the #968 double-buffer rebuild (`VectorIndex::warm_boot`).
    // Until the swap lands, semantic recall serves the keyword/FTS
    // blend and the #519 proactive conflict check uses its
    // bounded-scan fallback (`is_fully_searchable` gating). The
    // `Arc` exists solely so the warm thread can share the index with
    // the single-threaded stdio loop; handlers still receive
    // `Option<&dyn VectorSearchIndex>` via `as_deref()`.
    // v0.9 #1005 — the index is held as the seam trait object
    // (`Arc<dyn VectorSearchIndex>`) and constructed with the
    // operator-resolved `[limits].vector_index_capacity` +
    // hard-fail-at-cap knobs (G2). Defaults preserve the legacy
    // 100k-evict-oldest behavior byte-identically.
    let vector_index: Option<std::sync::Arc<dyn VectorSearchIndex>> = if embedder.is_some() {
        let index_limits = app_config.resolve_limits();
        // v1.0.0 #1860 — resolved through the backend-selecting funnel
        // (default backend unless the opt-in `vectorlite` feature + env
        // knob select the extension backend; fails closed to default).
        let idx: std::sync::Arc<dyn VectorSearchIndex> = crate::hnsw::arc_configured_index(
            index_limits.vector_index_capacity,
            index_limits.vector_index_hard_fail_at_cap,
        );
        eprintln!(
            "ai-memory: HNSW index warming in background; semantic recall \
             serves keyword/FTS results until the swap lands (#1579 B3)"
        );
        let warm_idx = std::sync::Arc::clone(&idx);
        let warm_db_path = db_path.to_path_buf();
        // v1.0.0 #2167 §3.3 layer 1 — the active embedder fingerprint,
        // owned so it moves into the boot thread; filters the seed set.
        let warm_active_space = embedder.as_ref().map_or_else(
            || crate::embeddings::embedding_space_fingerprint("mock-embedder"),
            |e| e.space_fingerprint(),
        );
        // v1.0.0 #2606 — the fingerprint omits the vector dim, so the seed set
        // is narrowed by the live embedder's WIDTH as well; without it a
        // config-only `dim` change seeds this graph with two dim populations
        // under one stamp and the ANN phase compares prefix-truncated vectors.
        // `None` (an embedder that reports no width) SKIPS the warm build
        // entirely: recall then linear-scans with the fail-closed full-dim
        // rescoring — slower, always correct — rather than seeding a graph at
        // a guessed width.
        let warm_active_dim = embedder.as_ref().and_then(|e| e.embedding_dim());
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let Some(active_dim) = warm_active_dim else {
                eprintln!(
                    "ai-memory: embedder reports no vector dimension; skipping the HNSW \
                     warm build and using linear scan (#2606)"
                );
                return;
            };
            let Some(entries) = crate::background::hnsw_boot::load_boot_index_entries(
                &warm_db_path,
                &warm_active_space,
                active_dim,
            ) else {
                return;
            };
            if entries.is_empty() {
                eprintln!("ai-memory: no embeddings for HNSW index, using linear scan");
                return;
            }
            let total = entries.len();
            warm_idx.warm_boot(entries);
            eprintln!(
                "ai-memory: HNSW index ready ({total} entries, warmed in {:.1}s)",
                started.elapsed().as_secs_f64()
            );
        });
        Some(idx)
    } else {
        None
    };

    // --- Initialize cross-encoder reranker (autonomous tier) ---
    //
    // v0.7 G9 — wrap the encoder in a `BatchedReranker` so concurrent
    // recall requests coalesce into a single tokenize+forward pass on
    // the BERT model, instead of serializing through the per-candidate
    // `Arc<Mutex<BertModel>>`.
    // v1.0.0 #2576 — ALSO gate on a live embedder, mirroring the `serve`
    // build site. The MCP recall path only reaches the rerank stage when a
    // query embedding was produced; with no embedder every recall returns
    // `mode:keyword` and the cross-encoder is UNREACHABLE. Pre-#2576 the
    // tier alone decided, so an `AI_MEMORY_INFERENCE_EGRESS=deny` (env
    // #131) or #1593-degraded deployment paid the model load and resident
    // memory for a stage that could never run — and on MCP stdio it also
    // paid that load before the server could answer `initialize`.
    let reranker = if crate::reranker::should_build_cross_encoder(
        tier_config.cross_encoder,
        embedder.is_some(),
    ) {
        eprintln!("ai-memory: loading neural cross-encoder (ms-marco-MiniLM-L-6-v2)...");
        let ce = CrossEncoder::new_neural();
        if ce.is_neural() {
            eprintln!("ai-memory: neural cross-encoder ready (batched)");
        } else {
            eprintln!("ai-memory: using lexical cross-encoder fallback");
        }
        // #1691/n14 — apply the operator-configured score floor
        // (env > [reranker].score_floor > Off) instead of the hardcoded
        // Off the bare `new` constructor used; this is what makes the
        // with_score_floor capability reachable on the MCP recall path.
        let batched =
            BatchedReranker::with_score_floor(ce, app_config.resolve_reranker_score_floor());
        // v1.0.0 #2576 — warm the forward path on a DETACHED background
        // thread. The stdio loop is single-threaded by protocol design, so
        // an inline warm-up would delay `initialize` by seconds; a detached
        // warm-up overlaps with the client's own start-up instead.
        let warm = batched.encoder_arc();
        std::thread::spawn(move || warm.warm_up());
        Some(batched)
    } else {
        if tier_config.cross_encoder {
            eprintln!(
                "ai-memory: tier enables the cross-encoder but no embedder is available — \
                 skipping cross-encoder load (#2576); recall degrades to keyword so the \
                 rerank stage is unreachable"
            );
        }
        None
    };

    // Report effective tier
    let effective_tier = if llm.is_some() && embedder.is_some() && reranker.is_some() {
        EFFECTIVE_TIER_AUTONOMOUS
    } else if llm.is_some() && embedder.is_some() {
        "smart"
    } else if embedder.is_some() {
        "semantic"
    } else {
        "keyword"
    };
    eprintln!("ai-memory MCP server started (stdio, tier={effective_tier})");

    // v0.7 Track H — H2 outbound link signing. Best-effort load of the
    // active agent's Ed25519 keypair from the default key dir. Missing
    // keypair = unsigned link writes (preserves v0.6.4 behaviour);
    // operator opts in by running `ai-memory identity generate`.
    // #10012 — an installed session signer wins: its key is the bound key.
    let active_keypair: Option<crate::identity::keypair::AgentKeypair> =
        crate::identity::session_signer::session_keypair().or_else(load_active_keypair_for_mcp);
    if active_keypair.is_some() {
        eprintln!("ai-memory: link signing enabled (Ed25519)");
    }

    // v0.7.0 WT-1-C — `memory_atomise` MCP tool wiring. The atomiser
    // is built ONLY when an LLM is available (curator-pass tools
    // require the smart/autonomous tier). On the keyword and semantic
    // tiers (no LLM), the handler is wired as `None` and the dispatch
    // path returns the tier-locked advisory envelope.
    // v1.0.0 #2172 — built via the shared `build_atomise_handler` helper so
    // the config-mtime reload block can REBUILD it from the freshly-resolved
    // client at the same race-free single-threaded swap point as `llm`. Kept
    // `mut` for exactly that reload rebuild.
    let mut atomise_handler =
        build_atomise_handler(llm.as_ref(), &tier_config, active_keypair.as_ref());
    if atomise_handler.is_some() {
        eprintln!("ai-memory: atomisation engine ready (curator=LlmCurator)");
    }

    // v1.0.0 #2986 — the bounded, single-consumer auto-atomise worker.
    //
    // The DEFERRED atomise path used to `std::thread::spawn` one
    // unbounded detached thread per over-threshold store; this replaces
    // it with a bounded queue drained by exactly one consumer, so a
    // write burst can never convert into thread / connection / vendor-QPS
    // exhaustion.
    //
    // The worker resolves the atomiser at DRAIN time through this cell,
    // which the `[llm]` hot-reload block below re-seeds in lockstep with
    // `atomise_handler` (#2172). A boot-pinned `Arc<Atomiser>` would keep
    // egressing to a REVOKED vendor after a reload and would sign
    // `atomisation_complete` payloads naming a model that never ran.
    let atomise_cell: Arc<std::sync::Mutex<Option<Arc<crate::atomisation::Atomiser>>>> = Arc::new(
        std::sync::Mutex::new(atomise_handler.as_ref().map(|h| Arc::clone(&h.atomiser))),
    );
    let atomise_queue = {
        let cell = Arc::clone(&atomise_cell);
        crate::background::atomise_worker::spawn(Arc::new(move || {
            cell.lock().ok().and_then(|g| g.clone())
        }))
    };

    // #2985 — a bound namespace standard that REQUESTS auto_atomise on a
    // curator-less daemon is a silent dead knob. Name it at boot (the
    // `ai-memory doctor` section carries the same diagnosis). Deliberately
    // NOT a 19th `enterprise_federation_posture` check: that count is
    // pinned at 18 and a FAIL-capable addition would flip certified
    // deployments to exit 2 — an unintended re-cert event.
    if atomise_handler.is_none() {
        let requesting = crate::hooks::pre_store::namespaces_requesting_auto_atomise(&conn);
        if !requesting.is_empty() {
            let msg = format!(
                "ai-memory: WARNING — {} namespace standard(s) request auto_atomise but NO \
                 curator is wired on this daemon (no [llm] backend, or inference egress \
                 refused). Batman atomisation CANNOT run: {}. Wire an [llm] backend — a \
                 loopback Ollama satisfies the certified loopback-only egress posture — or \
                 clear auto_atomise on those standards. See `ai-memory doctor`.",
                requesting.len(),
                requesting.join(", ")
            );
            tracing::warn!(target: "pre_store.auto_atomise", "{msg}");
            eprintln!("{msg}");
        }
    }

    // v0.7.0 Form 3 (issue #756) — `memory_ingest_multistep` MCP tool
    // wiring. The handler is built only when an LLM is available
    // (Form 3 LLM stages require the smart/autonomous tier). On
    // keyword/semantic tiers the handler is wired as `None` and the
    // dispatch returns the tier-locked advisory envelope.
    // v1.0.0 #2172 — `mut` + shared helper so the reload block rebuilds it
    // from the swapped client in lockstep with the atomise handler.
    let mut ingest_multistep_handler = build_ingest_multistep_handler(llm.as_ref(), &tier_config);
    if ingest_multistep_handler.is_some() {
        eprintln!("ai-memory: multi-step ingest orchestrator ready (Form 3)");
    }

    // v0.7.x (issue #1168) — resolve the operator-configured LLM /
    // embeddings / reranker triple once. The triple is process-stable
    // (config is loaded at boot and never mutated) so we compute it
    // outside the per-request stdio loop and thread an immutable
    // borrow to every `handle_request` call. Threaded into the MCP
    // `dispatch_memory_capabilities` so `memory_capabilities.models.*`
    // reports the same backend / model the boot banner emits and the
    // live LLM client was built from.
    // Kept `mut` so the between-request config-mtime reload (#2166) can
    // refresh the `[llm]` slice in lockstep with a client hot-swap, so
    // `memory_capabilities.models.llm` never lies about the active model.
    let mut resolved_models = app_config.resolve_models();

    // Captured from the MCP `initialize` handshake's `clientInfo.name`.
    // Used by `crate::identity` to synthesize an `ai:<client>@<host>:pid-<pid>`
    // agent_id when the caller doesn't supply one explicitly.
    let mut mcp_client_name: Option<String> = None;

    // v0.7.0 B4 — Harness detected from `clientInfo.name` at handshake
    // time. Stays `None` until we observe an `initialize` so the
    // capabilities-v3 response omits
    // `your_harness_supports_deferred_registration` (presence is
    // itself meaningful — absence means "we don't know").
    let mut detected_harness: Option<crate::harness::Harness> = None;

    // v0.7.0 #1389 / #1398 L1 — capture-nag watcher for this stdio
    // session. One stdio connection == one `run_mcp_server` invocation,
    // so we mint a stable session id once and key the per-(agent_id,
    // session_id) streak counter on it for the process lifetime. The
    // watcher is dropped when this function returns (process exit), so
    // no explicit `drop_session` is needed on the stdio path. Thresholds
    // come from `AI_MEMORY_CAPTURE_NAG_THRESHOLD` /
    // `AI_MEMORY_CAPTURE_NAG_ESCALATE_THRESHOLD` (set either to 0 to
    // disable that tier).
    let nag_watcher = crate::recover::nag::CaptureNagWatcher::new_from_env();
    let nag_session_id = format!("mcp-{}", uuid::Uuid::new_v4());

    // #1249 — DoS guard on the stdio JSON-RPC parser. The pre-#1249 loop
    // (`for line in stdin.lock().lines()`) had no per-line cap; a peer
    // that streamed an unbounded sequence of non-newline bytes drove
    // `BufRead::Lines` to grow its internal `String` allocation without
    // limit, OOM-killing the daemon. The replacement is a manual
    // `read_until('\n', &mut buf)` loop that enforces
    // [`MCP_MAX_LINE_BYTES`]: on overrun we emit a `-32700` parse error,
    // drain the rest of the offending line so the next request lines up
    // on a fresh boundary, and continue the loop.
    // v1.0.0 #2166 — lazy config-mtime reload state for the `[llm]`
    // hot-swap. Between JSON-RPC requests (the stdio loop is single-
    // threaded, so the swap point is race-free by construction) we stat
    // config.toml; when its mtime changes we validate-then-swap the
    // `[llm]` client. SIGHUP is not a reload on the stdio child: since
    // #4347 it is a graceful STOP (with SIGTERM / SIGINT). Disabled under
    // `AI_MEMORY_NO_CONFIG` so tests stay hermetic.
    let reload_config_path: Option<std::path::PathBuf> = if crate::config::skip_config() {
        None
    } else {
        crate::config::AppConfig::config_path()
    };
    let mut last_config_mtime: Option<std::time::SystemTime> = reload_config_path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok())
        .and_then(|m| m.modified().ok());

    let mut stdin_locked = stdin.lock();
    let mut line_buf: Vec<u8> = Vec::with_capacity(8192);
    loop {
        // #4347 — a stop signal was claimed: return so the exit drain runs.
        if shutdown::gate().is_stopping() {
            break;
        }
        line_buf.clear();
        // Take a per-line slice of stdin sized to MCP_MAX_LINE_BYTES + 1
        // so we can detect overrun (read_until returns the byte count
        // including the delimiter; when the cap is hit BEFORE we see a
        // newline `read_until` returns the cap bytes and we know to
        // drain the rest).
        let n = (&mut stdin_locked)
            .take((MCP_MAX_LINE_BYTES as u64) + 1)
            .read_until(b'\n', &mut line_buf)?;
        if n == 0 {
            // Clean EOF.
            break;
        }
        // #4347 — held until the end of this iteration (every `continue`
        // included). A stop claimed while a request is in flight lets it
        // finish; a line read after the claim is not processed.
        let Some(_request_guard) = shutdown::gate().begin_request() else {
            break;
        };
        let overrun = line_buf.last() != Some(&b'\n') && n > MCP_MAX_LINE_BYTES;
        if overrun {
            // Drain the rest of this line so the next iteration starts on a
            // clean boundary. #4064 — `drain_oversize_line` consumes through
            // the offending line's newline ONLY (`fill_buf`/`consume`), so a
            // request pipelined behind it in the same buffered chunk is
            // served, not discarded. The drain is capped so a never-ending
            // stream of non-newline bytes cannot spin here forever.
            if stdio_drain::drain_oversize_line(&mut stdin_locked, MCP_MAX_DRAIN_BYTES)?
                == stdio_drain::DrainOutcome::CeilingHit
            {
                // Hard ceiling on drain — close the loop rather than
                // serve an infinitely-streaming peer.
                let resp = err_response(
                    Value::Null,
                    jsonrpc::PARSE_ERROR,
                    format!(
                        "parse error: line exceeded {MCP_MAX_LINE_BYTES} bytes \
                         and drain ceiling {MCP_MAX_DRAIN_BYTES} hit; closing stream"
                    ),
                );
                if !reply_unless_fenced(&mut stdout, &ack_barrier::Reply::error(resp))? {
                    break;
                }
                let _ = db::checkpoint(&conn);
                eprintln!("ai-memory MCP server stopped (drain ceiling exceeded)");
                return Ok(());
            }
            let resp = err_response(
                Value::Null,
                jsonrpc::PARSE_ERROR,
                format!("parse error: line exceeded {MCP_MAX_LINE_BYTES} bytes"),
            );
            if !reply_unless_fenced(&mut stdout, &ack_barrier::Reply::error(resp))? {
                break;
            }
            continue;
        }
        // Trim trailing newline (and optional \r) before decoding.
        if line_buf.last() == Some(&b'\n') {
            line_buf.pop();
        }
        if line_buf.last() == Some(&b'\r') {
            line_buf.pop();
        }
        let line = match std::str::from_utf8(&line_buf) {
            Ok(s) => s,
            Err(e) => {
                let resp = err_response(
                    Value::Null,
                    jsonrpc::PARSE_ERROR,
                    format!("parse error: invalid UTF-8: {e}"),
                );
                if !reply_unless_fenced(&mut stdout, &ack_barrier::Reply::error(resp))? {
                    break;
                }
                continue;
            }
        };
        if line.trim().is_empty() {
            continue;
        }

        let req: RpcRequest = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => {
                let resp = err_response(
                    Value::Null,
                    jsonrpc::PARSE_ERROR,
                    format!("parse error: {e}"),
                );
                if !reply_unless_fenced(&mut stdout, &ack_barrier::Reply::error(resp))? {
                    break;
                }
                continue;
            }
        };

        // Capture clientInfo.name on initialize (even if id is Null / notification-style).
        if req.method == jsonrpc::METHOD_INITIALIZE
            && let Some(name) = req.params["clientInfo"]["name"].as_str()
            && !name.is_empty()
        {
            mcp_client_name = Some(name.to_string());
            // v0.7.0 B4 — detect the harness so capabilities-v3 +
            // future B1/B2 loaders can shape responses based on
            // whether the harness supports deferred-tool registration.
            detected_harness = Some(crate::harness::Harness::detect(name));
        }

        // Notifications have no id — no response expected per JSON-RPC spec
        if req.id.is_none() || req.id == Some(Value::Null) {
            continue;
        }

        // v1.0.0 #2166 — lazy `[llm]` hot-swap. Between requests, when
        // config.toml's mtime changed, validate-then-swap the `[llm]`
        // client + refresh the `models.llm` capability surface. On a
        // parse/validate failure the CURRENT client is KEPT (a typo'd
        // config never swaps in the compiled-default model). Single-
        // threaded stdio makes this rebuild race-free by construction.
        if let Some(cfg_path) = reload_config_path.as_ref() {
            // #2173 — snapshot `(mtime, len)` BEFORE the read so a torn read
            // of a non-atomically-written config can be detected below.
            let pre_stat = std::fs::metadata(cfg_path)
                .ok()
                .and_then(|m| m.modified().ok().map(|t| (t, m.len())));
            let current_mtime = pre_stat.map(|(t, _)| t);
            if current_mtime.is_some() && current_mtime != last_config_mtime {
                match crate::config::AppConfig::try_load_from(cfg_path) {
                    Ok(new_cfg) => {
                        // #2173 — re-stat AFTER the read. A truncate-then-write
                        // writer can expose a valid-but-INCOMPLETE TOML window
                        // (an empty file, or a config truncated after a
                        // complete table with `[llm]` missing) that parses `Ok`
                        // and would transiently DOWNGRADE the model. If
                        // `(mtime, len)` moved during the load the file was
                        // still being written: DEFER this cycle (do NOT advance
                        // `last_config_mtime`) so the next request retries
                        // against the settled file. Self-heals; degrade, never
                        // corrupt.
                        let post_stat = std::fs::metadata(cfg_path)
                            .ok()
                            .and_then(|m| m.modified().ok().map(|t| (t, m.len())));
                        if post_stat != pre_stat {
                            tracing::warn!(
                                "MCP config.toml changed mid-read — deferring [llm] reload to \
                                 the next request (#2173)"
                            );
                        } else {
                            last_config_mtime = current_mtime;
                            llm = crate::reload::resolve_and_build_mcp_llm(
                                &new_cfg,
                                &tier_config,
                                db_path,
                                false,
                            );
                            resolved_models = crate::reload::refresh_llm_model_surface(
                                &resolved_models,
                                &new_cfg,
                            );
                            // v1.0.0 #2172 — rebuild BOTH per-op LLM handlers
                            // from the freshly-resolved client at the SAME
                            // race-free single-threaded swap point as `llm`, so
                            // `memory_atomise` / `memory_ingest_multistep`
                            // resolve the CURRENT model (and the signed
                            // `atomisation_complete` `curator_model` attests the
                            // client that actually ran — never the boot string).
                            // A disabling reload (`llm` → `None`) also disables
                            // both handlers, so the #1963 egress refusal is
                            // honored on these funnels instead of leaving them
                            // egressing to the old vendor.
                            atomise_handler = build_atomise_handler(
                                llm.as_ref(),
                                &tier_config,
                                active_keypair.as_ref(),
                            );
                            ingest_multistep_handler =
                                build_ingest_multistep_handler(llm.as_ref(), &tier_config);
                            // #2986 — re-seed the worker's drain-time
                            // atomiser source at the SAME swap point, so a
                            // queued-but-not-yet-drained job runs under the
                            // NEW client (or is refused outright when the
                            // reload disabled the LLM).
                            if let Ok(mut cell) = atomise_cell.lock() {
                                *cell = atomise_handler.as_ref().map(|h| Arc::clone(&h.atomiser));
                            }
                            tracing::info!(
                                "MCP config.toml changed — [llm] client + atomise/ingest \
                                 handlers hot-swapped (#2166/#2172)"
                            );
                        }
                    }
                    Err(e) => {
                        // A persistent parse/validate error: advance the mtime
                        // so the same broken file is not re-attempted (and
                        // re-logged) on every subsequent request. The current
                        // working client is KEPT (validate-before-swap).
                        last_config_mtime = current_mtime;
                        tracing::warn!(
                            "MCP config.toml changed but parse/validate FAILED — keeping current \
                             [llm] client (#2166): {e:#}"
                        );
                    }
                }
            }
        }

        let resolved_ttl = app_config.effective_ttl();
        let resolved_scoring = app_config.effective_scoring();
        let archive_on_gc = app_config.effective_archive_on_gc();
        let autonomous_hooks = app_config.effective_autonomous_hooks();
        let resolved_recall_scope = app_config.effective_recall_scope();
        let pending_ack = ack_barrier::begin(&req);
        let resp = handle_request(
            &conn,
            db_path,
            &req,
            embedder.as_ref().map(|e| e as &dyn Embed),
            llm.as_deref(),
            reranker.as_ref(),
            &tier_config,
            &resolved_models,
            vector_index.as_deref(),
            &resolved_ttl,
            &resolved_scoring,
            archive_on_gc,
            autonomous_hooks,
            mcp_client_name.as_deref(),
            profile,
            app_config.mcp.as_ref(),
            active_keypair.as_ref(),
            detected_harness.as_ref(),
            app_config.mcp_federation_forward_url.as_deref(),
            resolved_recall_scope,
            atomise_handler.as_deref(),
            atomise_queue.as_ref(),
            ingest_multistep_handler.as_deref(),
            Some(&nag_watcher),
            &nag_session_id,
        );
        // #4347 — test seam: hold the finished request before its ack.
        shutdown::hold_before_ack_for_test(req.id.as_ref());
        // #9864 — wait until this request's forensic rows are durable (or
        // answer with the named refusal), then commit to acknowledging it
        // BEFORE the stop path can start its drain (#4347); a fenced request
        // is never acknowledged, so no acknowledged request lacks its row.
        let reply = ack_barrier::settle(pending_ack, resp);
        if !reply_unless_fenced(&mut stdout, &reply)? {
            break;
        }
    }

    let _ = db::checkpoint(&conn);
    eprintln!("ai-memory MCP server stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppConfig, FeatureTier, LlmSection};

    fn scratch_dir() -> tempfile::TempDir {
        let base = std::env::var_os("TMPDIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        tempfile::tempdir_in(base).expect("disk-backed tempdir")
    }

    #[test]
    fn load_active_keypair_for_mcp_in_covers_agent_daemon_corrupt_and_missing_paths() {
        let dir = scratch_dir();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }

        // Empty directory -> None
        assert!(load_active_keypair_for_mcp_in(dir.path(), Some("ai:missing")).is_none());
        assert!(load_active_keypair_for_mcp_in(dir.path(), None).is_none());

        // Corrupt agent key + corrupt daemon key -> logs and returns None
        let corrupt_agent_priv =
            crate::identity::keypair::agent_priv_path(dir.path(), "ai:corrupt");
        let corrupt_agent_pub = crate::identity::keypair::agent_pub_path(dir.path(), "ai:corrupt");
        if let Some(p) = corrupt_agent_priv.parent() {
            std::fs::create_dir_all(p).expect("mkdir");
        }
        std::fs::write(&corrupt_agent_priv, b"bad").expect("write bad priv");
        std::fs::write(&corrupt_agent_pub, b"bad").expect("write bad pub");
        let corrupt_daemon_priv = crate::identity::keypair::agent_priv_path(
            dir.path(),
            crate::identity::keypair::DAEMON_KEYPAIR_LABEL,
        );
        let corrupt_daemon_pub = crate::identity::keypair::agent_pub_path(
            dir.path(),
            crate::identity::keypair::DAEMON_KEYPAIR_LABEL,
        );
        std::fs::write(&corrupt_daemon_priv, b"bad").expect("write bad daemon priv");
        std::fs::write(&corrupt_daemon_pub, b"bad").expect("write bad daemon pub");
        assert!(load_active_keypair_for_mcp_in(dir.path(), Some("ai:corrupt")).is_none());

        // Valid daemon key fallback when agent key is absent
        let _ = std::fs::remove_file(&corrupt_daemon_priv);
        let _ = std::fs::remove_file(&corrupt_daemon_pub);
        let daemon_kp =
            crate::identity::keypair::generate(crate::identity::keypair::DAEMON_KEYPAIR_LABEL)
                .expect("gen daemon");
        crate::identity::keypair::save(&daemon_kp, dir.path()).expect("save daemon");
        let loaded_daemon =
            load_active_keypair_for_mcp_in(dir.path(), Some("ai:absent")).expect("daemon fallback");
        assert_eq!(loaded_daemon.public, daemon_kp.public);

        // Agent-specific key takes precedence over daemon key
        let alice_kp = crate::identity::keypair::generate("ai:alice").expect("gen alice");
        crate::identity::keypair::save(&alice_kp, dir.path()).expect("save alice");
        let loaded_alice =
            load_active_keypair_for_mcp_in(dir.path(), Some("ai:alice")).expect("agent key wins");
        assert_eq!(loaded_alice.public, alice_kp.public);
    }

    #[test]
    fn build_atomise_and_ingest_multistep_handlers_cover_none_and_some() {
        let tier_cfg = FeatureTier::Smart.config();
        assert!(build_atomise_handler(None, &tier_cfg, None).is_none());
        assert!(build_ingest_multistep_handler(None, &tier_cfg).is_none());

        let dir = scratch_dir();
        let key_file = dir.path().join("mcp_llm.key");
        std::fs::write(&key_file, "test-api-key\n").expect("write key file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600");
        }
        let cfg = AppConfig {
            llm: Some(LlmSection {
                backend: Some("openai-compatible".to_string()),
                base_url: Some("http://127.0.0.1:9/v1".to_string()),
                model: Some("test-model".to_string()),
                api_key_file: Some(key_file.to_string_lossy().into_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let resolved = cfg.resolve_llm(None, None, None);
        let client = Arc::new(
            OllamaClient::build_from_resolved_pinned(&resolved, None)
                .expect("build")
                .expect("some client"),
        );
        let kp = crate::identity::keypair::generate("ai:atomise-test").expect("kp");
        assert!(build_atomise_handler(Some(&client), &tier_cfg, Some(&kp)).is_some());
        assert!(build_ingest_multistep_handler(Some(&client), &tier_cfg).is_some());
    }
}
