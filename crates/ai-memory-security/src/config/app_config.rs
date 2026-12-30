// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

use super::agent_sections::{
    A2aConfig, AgentsConfig, ConfidenceConfig, HooksConfig, RecallScope, SubscriptionsConfig,
    VerifyConfig, WakeHubConfig,
};
use super::compliance_identity::{
    AuditConfig, BootConfig, IdentityConfig, LoggingConfig, McpConfig,
};
use super::config_keys;
use super::permissions_state::{CapabilitiesConfig, PermissionsConfig};
use super::resolve_runtime;
use super::resolved_storage_limits::SecurityConfig;
use super::runtime_modes::PermissionsMode;
use super::sections::{
    AdminConfig, CuratorSection, EmbeddingsSection, EncryptionSection, GovernanceConfig,
    LimitsSection, LlmSection, RerankerSection, StorageSection, TlsSection,
};
use super::shape::DeploymentSection;
use super::ttl_scoring::{RecallScoringConfig, TranscriptsConfig, TtlConfig};

/// Persistent configuration loaded from `~/.config/ai-memory/config.toml`.
///
/// All fields are optional — CLI flags override file values, which override
/// compiled defaults.
#[derive(Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AppConfig {
    /// Feature tier: keyword, semantic, smart, autonomous
    pub tier: Option<String>,
    /// Path to the `SQLite` database file
    pub db: Option<String>,
    /// Ollama base URL for LLM generation (default: <http://localhost:11434>)
    ///
    /// DOC-6 (FX-C4-batch2, 2026-05-26): legacy flat field, slated
    /// for removal in v0.8.0. Use the sectioned `[llm].base_url` /
    /// `[embeddings].url` shape from #1146 instead. Run
    /// `ai-memory config migrate` to rewrite legacy configs.
    #[deprecated(
        since = "0.7.0",
        note = "use the sectioned `[llm].base_url` / `[embeddings].url` (#1146); slated for removal in v0.8.0"
    )]
    pub ollama_url: Option<String>,
    /// Separate URL for embedding model (defaults to `ollama_url` if unset)
    ///
    /// DOC-6: legacy; use `[embeddings].url`.
    #[deprecated(
        since = "0.7.0",
        note = "use `[embeddings].url` (#1146); slated for removal in v0.8.0"
    )]
    pub embed_url: Option<String>,
    /// Embedding model override: `mini_lm_l6_v2` or `nomic_embed_v15`
    ///
    /// DOC-6: legacy; use `[embeddings].model`.
    #[deprecated(
        since = "0.7.0",
        note = "use `[embeddings].model` (#1146); slated for removal in v0.8.0"
    )]
    pub embedding_model: Option<String>,
    /// LLM model override (Ollama tag, e.g. "gemma4:e2b")
    ///
    /// DOC-6: legacy; use `[llm].model`.
    #[deprecated(
        since = "0.7.0",
        note = "use `[llm].model` (#1146); slated for removal in v0.8.0"
    )]
    pub llm_model: Option<String>,
    /// Dedicated model for auto_tag (and other short-structured LLM calls).
    /// Defaults to `gemma3:4b` (fast, deterministic, ~0.7s p50 vs 15s for
    /// thinking-mode Gemma 4). Falls back to `llm_model` if unset.
    /// See L15 patch (2026-05-11) for rationale.
    ///
    /// DOC-6: legacy; use `[llm.auto_tag].model`.
    #[deprecated(
        since = "0.7.0",
        note = "use `[llm.auto_tag].model` (#1146); slated for removal in v0.8.0"
    )]
    pub auto_tag_model: Option<String>,
    /// Enable cross-encoder reranking (true/false)
    ///
    /// DOC-6: legacy; use `[reranker].enabled`.
    #[deprecated(
        since = "0.7.0",
        note = "use `[reranker].enabled` (#1146); slated for removal in v0.8.0"
    )]
    pub cross_encoder: Option<bool>,
    /// Default namespace for new memories
    ///
    /// DOC-6: legacy; use `[storage].default_namespace`.
    #[deprecated(
        since = "0.7.0",
        note = "use `[storage].default_namespace` (#1146); slated for removal in v0.8.0"
    )]
    pub default_namespace: Option<String>,
    /// Maximum memory budget in MB (used for auto tier selection)
    ///
    /// DOC-6: legacy; the auto-tier path now resolves via the
    /// sectioned `[storage]` block.
    #[deprecated(
        since = "0.7.0",
        note = "auto-tier resolution now resolves via the sectioned `[storage]` block (#1146); slated for removal in v0.8.0"
    )]
    pub max_memory_mb: Option<usize>,
    /// Per-tier TTL overrides
    pub ttl: Option<TtlConfig>,
    /// Archive memories before GC deletion (default: true)
    ///
    /// DOC-6: legacy; use `[storage].archive_on_gc`.
    #[deprecated(
        since = "0.7.0",
        note = "use `[storage].archive_on_gc` (#1146); slated for removal in v0.8.0"
    )]
    pub archive_on_gc: Option<bool>,
    /// Optional API key for HTTP API authentication.
    ///
    /// #1262 — `skip_serializing` prevents the secret from being
    /// echoed back through any `serde_json::to_string(&AppConfig)`
    /// path (capabilities overlays, debug dumps, audit traces).
    /// #1454 — the manual `Debug` impl on `AppConfig` (just below the
    /// struct) renders this field as `<redacted>`, so a `{:?}` of the
    /// config never leaks the secret either (`skip_serializing` only
    /// guards the serde JSON path, not `Debug`).
    /// #1258 — [`AppConfig::zeroize_secrets`] (a free helper method,
    /// NOT a blanket `Drop` impl) zeroizes this buffer; callers invoke
    /// it immediately before scope-exit. A blanket `Drop` is
    /// deliberately avoided so the `..AppConfig::default()`
    /// struct-update spread used across ~20 test sites still compiles.
    #[serde(default, skip_serializing)]
    pub api_key: Option<String>,
    /// Maximum archive age in days for automatic purge during GC (default: disabled)
    ///
    /// DOC-6: legacy; the archive purge knob resolves via the
    /// sectioned `[storage]` block at v0.7.x.
    #[deprecated(
        since = "0.7.0",
        note = "archive purge resolution moves under the sectioned `[storage]` block (#1146); slated for removal in v0.8.0"
    )]
    pub archive_max_days: Option<i64>,
    /// Identity-resolution overrides (Task 1.2 follow-up #198).
    pub identity: Option<IdentityConfig>,
    /// Recall scoring — per-tier half-life for time-decay, and `legacy_scoring`
    /// kill switch (v0.6.0.0).
    pub scoring: Option<RecallScoringConfig>,
    /// v0.6.0.0: when true, fire LLM autonomy hooks (`auto_tag` +
    /// `detect_contradiction`) synchronously on every successful
    /// `memory_store`. Off by default — the hook blocks store latency
    /// behind an Ollama round-trip. `AI_MEMORY_AUTONOMOUS_HOOKS=1`
    /// env var overrides the config file.
    pub autonomous_hooks: Option<bool>,
    /// v0.6.3.1 (PR-5 / issue #487) — operational logging facility.
    /// Default-OFF for privacy; opt-in turns on the rolling file
    /// appender that captures every `tracing::*` call site to disk.
    pub logging: Option<LoggingConfig>,
    /// v0.6.3.1 (PR-5 / issue #487) — security audit trail. Default-OFF
    /// for privacy; opt-in emits a hash-chained, tamper-evident JSON
    /// log of every memory mutation suitable for SIEM ingestion and
    /// SOC2 / HIPAA / GDPR / FedRAMP compliance evidence.
    pub audit: Option<AuditConfig>,
    /// v0.6.3.1 (PR-9h / issue #487 PR #497 req #73) — boot privacy
    /// kill-switch. Default-ON (existing users see no behavior change);
    /// `[boot] enabled = false` silences boot entirely (empty stdout +
    /// empty stderr, exit 0) for privacy-sensitive hosts where memory
    /// titles must not enter CI logs. `[boot] redact_titles = true`
    /// keeps the manifest header but replaces row titles with
    /// `<redacted>` for compliance contexts that need the audit-trail
    /// signal of "boot ran with N memories" without exposing subjects.
    pub boot: Option<BootConfig>,
    /// v0.6.4 — MCP server tunables. Today this only carries `profile`
    /// (the named tool surface). Future v0.6.4 phases add the
    /// `[mcp.allowlist]` per-agent capability table (Track D —
    /// v0.6.4-008).
    pub mcp: Option<McpConfig>,
    /// #10646 G-01 — `[swarm_guard]` automated swarm circuit breaker &
    /// LLM-free anomaly sensors (write burst, token burn, recall fanout /
    /// monoculture convergence, contradiction storm).
    pub swarm_guard: Option<crate::swarm_guard::SwarmGuardConfig>,
    /// v0.7.0 K3 — `[permissions]` block. Drives the gate's enforcement
    /// posture (`enforce` / `advisory` / `off`). When unset, the
    /// compiled default in [`PermissionsConfig::default`] applies
    /// (`advisory` — preserves the v0.6.x honest-disclosure posture
    /// where governance metadata was recorded but not blocked at the
    /// gate). New installs that want the strict gate set
    /// `[permissions] mode = "enforce"` explicitly.
    pub permissions: Option<PermissionsConfig>,
    /// v0.9.0 G10.1 (#1827) — `[capabilities]` block. Macaroon
    /// capability-token layer: master `enabled` switch (compiled default
    /// FALSE — the GA posture is inert/byte-identical-legacy) plus the
    /// CLOSED per-issuer allowlist (`[capabilities.issuers."<id>"]` with
    /// a required `max_op` ceiling and optional `namespace_prefix`).
    /// Env override: `AI_MEMORY_CAPABILITIES=on|off` (see
    /// [`crate::governance::capability::ENV_CAPABILITIES`]). Resolved
    /// into the process-wide [`crate::config::active_capability_config`] at boot by
    /// [`AppConfig::load_capability_config`].
    pub capabilities: Option<CapabilitiesConfig>,
    /// v0.7.0 I3 — `[transcripts]` block. Per-namespace TTL and
    /// archive-grace overrides for the transcript lifecycle sweeper.
    /// Unset → compiled defaults apply globally
    /// ([`crate::config::DEFAULT_TRANSCRIPT_TTL_SECS`] / [`crate::config::DEFAULT_TRANSCRIPT_ARCHIVE_GRACE_SECS`]).
    pub transcripts: Option<TranscriptsConfig>,
    /// v0.7.0 K7 — `[hooks]` block. Currently carries the
    /// `[hooks.subscription] hmac_secret` server-wide override that
    /// signs every outgoing webhook payload regardless of whether the
    /// individual subscription supplied a per-subscription secret.
    /// When unset, only per-subscription secrets are used (legacy
    /// pre-K7 behaviour).
    pub hooks: Option<HooksConfig>,
    /// v0.8.1 W1 (#1821 / gap G29) + #10836 — `[security]` block. Carries the
    /// `secret_screen_mode` knob (`off` / `redact` / `refuse`, env override
    /// `AI_MEMORY_SECRET_SCREEN_MODE`) and `require_agent_attestation`
    /// (`bool`, env override `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` / `asi-hard`
    /// pin, default surface-scoped: `true` on `HttpDirect`, `false` on
    /// `Mcp`/`Cli`).
    pub security: Option<SecurityConfig>,
    /// v0.7.0 H11 (#628 blocker) — `[subscriptions]` block. Carries
    /// the `allow_loopback_webhooks` opt-in that re-enables loopback
    /// webhook URLs (`127.0.0.1`, `localhost`, `[::1]`). Default-OFF
    /// closes an authenticated SSRF gadget against local services
    /// (Postgres on 5432, the hooks daemon, etc.). Operators who need
    /// loopback for testing must set this explicitly.
    pub subscriptions: Option<SubscriptionsConfig>,
    /// v0.7.0 H5 (round-2) — `[verify]` block. Today exposes one
    /// knob: `require_nonce` (default `false`). When `true`, every
    /// `POST /api/v1/links/verify` request MUST include a
    /// `verification_nonce` (UUID v4 expected); missing or replayed
    /// nonces are rejected with 409 Conflict. Default-OFF preserves
    /// the v0.6.x verify-anytime semantics for unmigrated clients.
    pub verify: Option<VerifyConfig>,
    /// v1.0.0 #3467 (EPIC #3466) — `[wake_hub]` block. Operator knobs for the
    /// `ai-memory wake-hub` same-host wake plane. Absent (the default) means
    /// the compiled defaults from [`crate::wake_hub::limits`] apply; the
    /// subcommand is opt-in and nothing here starts anything on its own.
    pub wake_hub: Option<WakeHubConfig>,
    /// v1.1.0 #10813 (CV-A4 Option B) — `[a2a]` block. Carries
    /// `public_agent_card` (default `true`; set `false` to opt out of exposing
    /// the signed leak-free public `GET /.well-known/agent-card.json` route).
    pub a2a: Option<A2aConfig>,
    /// v0.7.0 M4 — connection-level `statement_timeout` (in seconds)
    /// applied via an `after_connect` hook to every postgres
    /// connection in the pool. Bounds runaway queries — a pathological
    /// `pg_sleep(60)` or an unbounded scan can otherwise wedge a
    /// connection forever. Defaults to 30s when unset; set to 0 to
    /// disable the limit (matches the postgres `SET` semantics).
    /// Operators only need to touch this when the workload requires
    /// long-running maintenance queries from the daemon itself.
    pub postgres_statement_timeout_secs: Option<u64>,
    /// v0.7.0 (a) — connection-pool ceiling (sqlx `max_connections`)
    /// for the postgres backend. `None` selects the compiled
    /// `DEFAULT_MAX_CONNECTIONS`. Operators tune this per module/daemon
    /// without a recompile via `AI_MEMORY_PG_POOL_MAX`. Resolved by
    /// `AppConfig::resolve_pg_pool`; non-positive values fall through
    /// to the default.
    pub postgres_pool_max_connections: Option<u32>,
    /// v0.7.0 (a) — connection-pool floor of always-open warm
    /// connections (sqlx `min_connections`). `None` selects the
    /// compiled `DEFAULT_MIN_CONNECTIONS`. Operator knob:
    /// `AI_MEMORY_PG_POOL_MIN`. Resolved by
    /// `AppConfig::resolve_pg_pool`; non-positive values fall through
    /// to the default.
    pub postgres_pool_min_connections: Option<u32>,
    /// v0.7.0 (a) — how long a pool `acquire()` waits for a free
    /// connection before erroring (sqlx `acquire_timeout`), in whole
    /// seconds. `None` selects the compiled default derived from
    /// `DEFAULT_ACQUIRE_TIMEOUT`. Operator knob:
    /// `AI_MEMORY_PG_ACQUIRE_TIMEOUT_SECS`. Resolved by
    /// `AppConfig::resolve_pg_pool`; non-positive values fall through
    /// to the default.
    pub postgres_acquire_timeout_secs: Option<u64>,
    /// v0.7.0 H7 (round-2) — per-HTTP-request wall-clock timeout in
    /// seconds. Applied as a middleware to every axum route in
    /// [`crate::build_router`] so a slow-POST (slowloris-style)
    /// attacker cannot keep a handler scope alive indefinitely.
    /// `None` selects the compiled default of 60 seconds; operators
    /// who need a different ceiling set
    /// `request_timeout_secs = <secs>` in `config.toml`.
    pub request_timeout_secs: Option<u64>,
    /// v0.7.0 H8 (round-2) — per-LLM-call wall-clock timeout in
    /// seconds. Wraps every `spawn_blocking` invocation of an Ollama
    /// call (`auto_tag`, `expand_query`, `summarize_memories`, ...)
    /// in `tokio::time::timeout`. `None` selects the compiled
    /// default of 30 seconds; on timeout the call falls back to the
    /// LLM-absent path (already exercised by L5/L7).
    pub llm_call_timeout_secs: Option<u64>,
    /// v0.7.0 (issue #318) — when set, the MCP stdio server forwards
    /// every write tool (`memory_store`, `memory_link`, `memory_delete`)
    /// to this HTTP endpoint (typically the local `ai-memory serve`
    /// daemon at `http://localhost:9077`) instead of writing to SQLite
    /// directly. The HTTP daemon then runs the existing
    /// `broadcast_store_quorum` / `broadcast_link_quorum` / etc. fanout,
    /// closing the gap surfaced by a2a-gate v0.6.0 r6 where MCP-stdio
    /// writes replicated locally but never reached the federation mesh.
    ///
    /// Unset (the default) keeps the legacy direct-SQLite path so
    /// single-node MCP deployments without a federation daemon behave
    /// exactly as before. The forwarder uses `reqwest::blocking` and
    /// surfaces HTTP errors as MCP error strings; on transport failure
    /// the response carries the underlying error so operators can
    /// distinguish "fanout daemon not running" from "quorum not met".
    pub mcp_federation_forward_url: Option<String>,
    /// v0.7.0 (issue #518) — `[agents.defaults]` block. Carries the
    /// `recall_scope` defaults spliced into `memory_recall` /
    /// `GET /api/v1/recall` / `ai-memory recall` requests that pass
    /// `session_default=true` (or `--session-default` on the CLI) and
    /// omit one or more filter fields. Closes the OpenClaw v0.6.3.1
    /// "what were you working on?" recovery gap — agents picking up a
    /// new session no longer need to remember to splice the canonical
    /// namespace + recency filters on every cross-session recall.
    ///
    /// `None` (the default) preserves single-tenant deployments and
    /// existing recall semantics exactly as-is. The splice happens in
    /// the handler before the storage call; explicit args always win
    /// over the defaults.
    pub agents: Option<AgentsConfig>,
    /// v0.7.0 SEC-2 (Cluster D, issue #767) — `[governance]` block.
    /// Today exposes one knob: `require_operator_pubkey` (default
    /// `false`). When `true`, daemon `serve` startup REFUSES to boot
    /// if the `governance_rules` table contains any `enabled = 1`
    /// rows AND no operator pubkey is resolved (env var or
    /// `~/.config/ai-memory/operator.key.pub`). Closes the
    /// fail-OPEN gap where a SQL-write gadget could install
    /// `enabled = 1` rules that the pre-L1-6 loader would honour
    /// without signature check. Default `false` preserves the
    /// pre-cluster-D contract for the install-script deploy where
    /// no operator pubkey is yet on disk.
    pub governance: Option<GovernanceConfig>,
    /// v0.7.0 Cluster G (#767) — `[confidence]` block. Carries the
    /// retention window for `confidence_shadow_observations` consumed
    /// by the periodic GC sweep (`shadow_retention_days`, default 30).
    /// Unset → the compiled default applies. Closes PERF-4: the v0.7.0
    /// Form 5 closeout (#758) shipped the shadow-mode table but did
    /// NOT ship retention, so a long-running shadow-enabled deployment
    /// would see unbounded growth.
    pub confidence: Option<ConfidenceConfig>,
    /// v0.7.0 SHIP cluster (#946 / #957 / #960 / #961, 2026-05-20) —
    /// `[admin]` top-level block. Carries the operator-configured
    /// allowlist of `agent_ids` whose authenticated HTTP requests
    /// are treated as admin-class callers (full cross-tenant
    /// visibility for endpoints that must observe corpus-scale
    /// metadata: `GET /api/v1/export`, `GET /api/v1/agents`,
    /// `GET /api/v1/stats`, the `POST /api/v1/quota/status` list
    /// path). `None` (the default) closes those endpoints to all
    /// non-admin callers — the safe-by-default posture per CLAUDE.md
    /// `pm-v3`. See [`AdminConfig`] for the full role-gate semantics.
    pub admin: Option<AdminConfig>,

    /// Health-only scope assignments for ordinary enrolled identities (#3646).
    pub monitoring: Option<crate::models::config_section_types::MonitoringConfig>,

    // ------------------------------------------------------------------
    // v0.7.x enterprise configuration sections (issue #1146).
    //
    // These four sectioned blocks (`[llm]` / `[embeddings]` /
    // `[reranker]` / `[storage]`) consolidate the previously-flat
    // LLM / embedder / reranker / storage knobs into named tables with
    // a uniform canonical resolver. Legacy flat fields above
    // (`llm_model`, `ollama_url`, `embed_url`, `embedding_model`,
    // `cross_encoder`, `default_namespace`, `archive_on_gc`,
    // `archive_max_days`, `max_memory_mb`) continue to parse and feed
    // the resolver's legacy arm with a one-shot deprecation WARN until
    // v0.8.0 removes them.
    //
    // The `schema_version` field carries the explicit shape version.
    // Absent / `1` selects the legacy parse path; `>= 2` selects the
    // sectioned parse path and warns when legacy fields are also
    // present (so an operator who hand-edited the file knows the
    // legacy fields are dead weight).
    // ------------------------------------------------------------------
    /// v0.7.x (#1146) — explicit configuration schema version. `None`
    /// or `1` selects the v0.6.x flat-field parse path; `2` selects
    /// the sectioned parse path (`[llm]`, `[embeddings]`, `[reranker]`,
    /// `[storage]`) and emits a WARN if any legacy flat field is also
    /// present. Future bumps (`3`, `4`, …) introduce additional schema
    /// transitions and are gated through `ai-memory config migrate`.
    pub schema_version: Option<u32>,

    /// v0.7.x (#1146) — `[llm]` sectioned LLM configuration. Carries
    /// the canonical backend / model / base_url / api_key references
    /// consumed by every LLM-init surface (MCP stdio, HTTP daemon,
    /// `ai-memory atomise`, `ai-memory curator`, embed-client
    /// disambiguator, the boot banner). Resolved via
    /// [`AppConfig::resolve_llm`]; the resolver applies the uniform
    /// precedence ladder (CLI flag > `AI_MEMORY_LLM_*` env > `[llm]`
    /// section > legacy flat fields > compiled default).
    ///
    /// Includes an optional `[llm.auto_tag]` sub-table for the fast
    /// structured-output sibling that handles `auto_tag`, query
    /// expansion, and contradiction detection — see [`LlmSection`].
    pub llm: Option<LlmSection>,

    /// #3806 / #10646 (G-07) — `[decision]` calibrated decision-provider slot
    /// (`heuristic` [default, offline] | `ollama` | `http`) with fail-closed
    /// abstention threshold.
    #[serde(default)]
    pub decision: Option<crate::models::config_section_types::DecisionSection>,

    /// v0.7.x (#1146) — `[embeddings]` sectioned embedding-model
    /// configuration. Consumed by the embedder bootstrap in
    /// `daemon_runtime` and the MCP embed-client fallback path.
    /// Resolved via [`AppConfig::resolve_embeddings`].
    pub embeddings: Option<EmbeddingsSection>,

    /// v0.7.x (#1146) — `[reranker]` sectioned cross-encoder
    /// configuration. Folds the legacy `cross_encoder = bool` knob
    /// into a `{ enabled, model }` table with explicit model
    /// selection. Resolved via [`AppConfig::resolve_reranker`].
    pub reranker: Option<RerankerSection>,

    /// #1671/n15 (v0.7.1) — `[curator]` per-namespace curator config.
    /// Carries the per-namespace `reflection_pass.enabled` gate that
    /// `curator --reflect --all-namespaces` consults (#1671 — without it
    /// `--all-namespaces` reflected nothing) and the per-namespace
    /// `confidence_decay_half_life_days` override the confidence-decay
    /// sweep consults (n15). Resolved via
    /// [`AppConfig::reflection_namespace_enabled`] and
    /// [`AppConfig::confidence_decay_half_life_for`].
    pub curator: Option<CuratorSection>,

    /// v0.7.x (#1146) — `[storage]` sectioned storage configuration.
    /// Carries `default_namespace`, `archive_on_gc`, `archive_max_days`,
    /// `max_memory_mb` (folded from the previously-flat top-level
    /// fields). The `db` path stays top-level per the I4 carve-out in
    /// #1146 (path expansion semantics pinned by #507).
    pub storage: Option<StorageSection>,

    /// v0.7.x — `[limits]` sectioned operator-tunable capacity limits.
    /// Carries the per-(agent, namespace) daily memory-write quota, the
    /// lifetime storage cap, the daily link-creation quota, and the
    /// list/bulk request page-size cap. Resolved via
    /// [`AppConfig::resolve_limits`]; the resolver applies the uniform
    /// precedence ladder (`AI_MEMORY_MAX_*` env > `[limits]` section >
    /// compiled default). Defaults are deliberately generous so the
    /// substrate is invisible to small-scale operators; operators with
    /// high event-rate workloads raise them per-deployment without
    /// recompiling. See [`LimitsSection`].
    pub limits: Option<LimitsSection>,

    /// Wave-2 B3 — `[encryption]` section. Operator opt-in for app-level
    /// ChaCha20-Poly1305 content encryption (NOT SQLCipher whole-DB).
    /// Either `at_rest = true` here or `AI_MEMORY_ENCRYPT_AT_REST=1`
    /// engages [`crate::encryption::encryption_enabled`]. Default off.
    /// Seeded at boot via [`crate::encryption::set_config_at_rest`].
    pub encryption: Option<EncryptionSection>,
    /// #3714 — `[deployment]` block: the shape this node is deployed in,
    /// the primary input from which posture / transit / at-rest / storage
    /// requirements derive (see [`crate::config::DeploymentShape::derive`]). Absent =
    /// `singleton`; an upgrade never promotes a node to a stricter shape.
    #[serde(default)]
    pub deployment: Option<DeploymentSection>,
    /// `#10646` `G-03b` — `[corroboration]` multi-writer corroboration gate
    /// and non-operator write caps (confidence/priority/tier).
    #[serde(default)]
    pub corroboration: Option<crate::models::config_section_types::CorroborationConfig>,
    /// `#10521` Phase 1 — `[tls]` cryptographic profile (`interop` | `cnsa2` |
    /// `classical`). Overridden by `AI_MEMORY_TLS_PROFILE`.
    #[serde(default)]
    pub tls: Option<TlsSection>,
}

// #1454 (SEC, LOW) — manual `Debug` so the `api_key` secret renders as
// `<redacted>` instead of leaking through a `{:?}` of the whole config
// (mirrors the `ResolvedLlm` redaction model further down this file).
// Every other field is rendered verbatim. KEEP IN SYNC: a new field on
// `AppConfig` must be mirrored here or it silently drops from Debug.
#[allow(deprecated)] // legacy flat fields are deprecated but still debugged
impl std::fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppConfig")
            .field("tier", &self.tier)
            .field("db", &self.db)
            .field(config_keys::OLLAMA_URL, &self.ollama_url)
            .field("embed_url", &self.embed_url)
            .field(config_keys::EMBEDDING_MODEL, &self.embedding_model)
            .field("llm_model", &self.llm_model)
            .field(config_keys::AUTO_TAG_MODEL, &self.auto_tag_model)
            .field(config_keys::CROSS_ENCODER, &self.cross_encoder)
            .field(config_keys::DEFAULT_NAMESPACE, &self.default_namespace)
            .field(config_keys::MAX_MEMORY_MB, &self.max_memory_mb)
            .field("ttl", &self.ttl)
            .field(config_keys::ARCHIVE_ON_GC, &self.archive_on_gc)
            .field(
                "api_key",
                &self.api_key.as_ref().map(|_| crate::REDACTED_PLACEHOLDER),
            )
            .field(config_keys::ARCHIVE_MAX_DAYS, &self.archive_max_days)
            .field("identity", &self.identity)
            .field("scoring", &self.scoring)
            .field("autonomous_hooks", &self.autonomous_hooks)
            .field("logging", &self.logging)
            .field("audit", &self.audit)
            .field("boot", &self.boot)
            .field("mcp", &self.mcp)
            .field("a2a", &self.a2a)
            .field("permissions", &self.permissions)
            .field(crate::models::field_names::CAPABILITIES, &self.capabilities)
            .field("transcripts", &self.transcripts)
            .field("hooks", &self.hooks)
            .field("subscriptions", &self.subscriptions)
            .field("verify", &self.verify)
            .field("wake_hub", &self.wake_hub)
            .field(
                "postgres_statement_timeout_secs",
                &self.postgres_statement_timeout_secs,
            )
            .field(
                "postgres_pool_max_connections",
                &self.postgres_pool_max_connections,
            )
            .field(
                "postgres_pool_min_connections",
                &self.postgres_pool_min_connections,
            )
            .field(
                "postgres_acquire_timeout_secs",
                &self.postgres_acquire_timeout_secs,
            )
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("llm_call_timeout_secs", &self.llm_call_timeout_secs)
            .field(
                "mcp_federation_forward_url",
                &self.mcp_federation_forward_url,
            )
            .field("agents", &self.agents)
            .field("governance", &self.governance)
            .field("confidence", &self.confidence)
            .field("admin", &self.admin)
            .field("monitoring", &self.monitoring)
            .field("schema_version", &self.schema_version)
            .field("llm", &self.llm)
            .field("decision", &self.decision)
            .field(config_keys::SECTION_EMBEDDINGS, &self.embeddings)
            .field("reranker", &self.reranker)
            .field("storage", &self.storage)
            .field("limits", &self.limits)
            .field("encryption", &self.encryption)
            .field("deployment", &self.deployment)
            .field(
                crate::models::config_section_types::CORROBORATION_METADATA_KEY,
                &self.corroboration,
            )
            .field("tls", &self.tls)
            .finish()
    }
}

impl AppConfig {
    /// #1258 — manually zeroize the `api_key` buffer. Callers that hold
    /// the only owner of an `AppConfig` and are about to drop it
    /// invoke this immediately before scope-exit so the secret bytes
    /// do not linger on the heap. The free-standing helper (instead of
    /// a blanket `Drop` impl on `AppConfig`) preserves the
    /// `..AppConfig::default()` struct-update syntax used by ~20
    /// existing test sites; adding a blanket `Drop` would forbid the
    /// move-by-spread pattern Rust requires for `Drop` types.
    pub fn zeroize_secrets(&mut self) {
        use zeroize::Zeroize;
        if let Some(key) = self.api_key.as_mut() {
            key.zeroize();
        }
    }

    /// v0.7.0 K7 — resolved server-wide webhook HMAC secret. `None`
    /// means no server-wide override (per-subscription secrets still
    /// apply via the legacy code path).
    #[must_use]
    pub fn effective_hooks_hmac_secret(&self) -> Option<String> {
        self.hooks
            .as_ref()
            .and_then(|h| h.subscription.as_ref())
            .and_then(|s| s.hmac_secret.clone())
    }

    /// v0.7.0 (issue #518) — resolved `[agents.defaults.recall_scope]`
    /// block. Returns `Some(&scope)` when configured, `None` otherwise.
    /// Consumed by the recall handlers (sqlite + postgres SAL branches,
    /// MCP `handle_recall`, CLI `cmd_recall`) to splice defaults into
    /// requests that pass `session_default=true` and omit one or more
    /// filter fields.
    #[must_use]
    pub fn effective_recall_scope(&self) -> Option<&RecallScope> {
        self.agents
            .as_ref()
            .and_then(|a| a.defaults.as_ref())
            .and_then(|d| d.recall_scope.as_ref())
    }

    /// v0.7.0 H11 (#628 blocker) — resolved loopback-webhook opt-in
    /// flag. Defaults to `false` (loopback rejected — closes the
    /// authenticated SSRF gadget against local services). Operators
    /// who need loopback for testing set
    /// `[subscriptions] allow_loopback_webhooks = true`.
    ///
    /// Resolution order (mirrors `effective_permissions_mode`):
    /// 1. `AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS` env var (`1` / `true` —
    ///    case-insensitive). Lets the integration suite — which
    ///    sets `AI_MEMORY_NO_CONFIG=1` and therefore cannot use
    ///    `[subscriptions]` from `config.toml` — bind wiremock at
    ///    `127.0.0.1:0` and drive webhooks through it without
    ///    touching the production default.
    /// 2. `[subscriptions].allow_loopback_webhooks` from `config.toml`.
    /// 3. Compiled default (`false` — loopback rejected).
    #[must_use]
    pub fn effective_allow_loopback_webhooks(&self) -> bool {
        resolve_runtime::effective_allow_loopback_webhooks_inner(self.subscriptions.as_ref())
    }

    /// v1.0.0 §5.3 cutline ruling — hoisted to a named const (was a bare
    /// literal at this single production `std::env::var` call site);
    /// `crate::enterprise_federation_posture::evaluate` reuses this const
    /// rather than re-declaring the env-var-name string (pm-v3.1
    /// hardcoded-literal-duplication gate).
    pub const ENV_PERMISSIONS_MODE: &str = "AI_MEMORY_PERMISSIONS_MODE";

    /// Value-level half of [`Self::effective_permissions_mode`]'s env arm.
    /// Lowercases WITHOUT trimming (the live reader never trims), then
    /// exact-matches `enforce` / `advisory` / `off`. Shared with the
    /// `asi-hard` KNOBS `meets_floor` (#3168) so a token the live reader
    /// would not resolve as Enforce cannot pass the floor (NB1).
    pub(crate) fn permissions_mode_from_env_token(raw: &str) -> Option<PermissionsMode> {
        resolve_runtime::permissions_mode_from_env_token_inner(raw)
    }

    /// v1.1.0 #10813 (CV-A4 Option B) — whether the signed, leak-free public
    /// `GET /.well-known/agent-card.json` surface is enabled.
    /// Defaults to `true` when `[a2a]` or `public_agent_card` is omitted;
    /// operators set `[a2a] public_agent_card = false` to opt out.
    #[must_use]
    pub fn effective_public_agent_card(&self) -> bool {
        self.a2a.as_ref().is_none_or(|c| c.public_agent_card)
    }

    /// v1.1.0 #10813 — optional `host:port` bind address for the Tier 2 A2A
    /// gRPC mTLS listener (`AI_MEMORY_A2A_GRPC_BIND` overrides `[a2a].grpc_bind`).
    #[must_use]
    pub fn effective_a2a_grpc_bind(&self) -> Option<String> {
        if let Ok(raw) = std::env::var("AI_MEMORY_A2A_GRPC_BIND") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        self.a2a
            .as_ref()
            .and_then(|c| c.grpc_bind.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    }

    /// v1.1.0 #10813 — optional PEM CA bundle path for verifying gRPC mTLS
    /// client certificates (`AI_MEMORY_A2A_GRPC_CLIENT_CA` overrides `[a2a].grpc_client_ca`).
    #[must_use]
    pub fn effective_a2a_grpc_client_ca(&self) -> Option<std::path::PathBuf> {
        if let Ok(raw) = std::env::var("AI_MEMORY_A2A_GRPC_CLIENT_CA") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(std::path::PathBuf::from(trimmed));
            }
        }
        self.a2a.as_ref().and_then(|c| c.grpc_client_ca.clone())
    }
}
