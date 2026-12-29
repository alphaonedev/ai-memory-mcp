// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

/// `#10521` Phase 1 — `[tls]` top-level block selecting the TLS cryptographic
/// profile (`interop`, `cnsa2`, or `classical`). Env override:
/// `AI_MEMORY_TLS_PROFILE`.
///
/// Wire format:
/// ```toml
/// [tls]
/// profile = "interop" # interop | cnsa2 | classical
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct TlsSection {
    /// Named TLS security profile: `"interop"` (default, `X25519MLKEM768`
    /// offered first), `"cnsa2"` (strict TLS 1.3 + `MLKEM1024` +
    /// `TLS_AES_256_GCM_SHA384` only, fail-closed), or `"classical"`.
    #[serde(default)]
    pub profile: Option<String>,
}

/// Wave-2 B3 — `[encryption]` top-level block. App-level ChaCha20-Poly1305
/// content encryption opt-in (NOT SQLCipher whole-DB). Either this flag
/// or `AI_MEMORY_ENCRYPT_AT_REST=1` engages
/// [`crate::encryption::encryption_enabled`].
///
/// Wire format:
/// ```toml
/// [encryption]
/// at_rest = true
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct EncryptionSection {
    /// When `true`, seal memory `content` at rest under ChaCha20-Poly1305.
    /// Whole-DB SQLCipher still requires `--features sqlcipher` + a passphrase.
    #[serde(default)]
    pub at_rest: Option<bool>,
}

/// v0.7.0 SEC-2 (Cluster D, issue #767) — `[governance]` top-level
/// block. Today exposes a single fail-closed knob; future governance
/// knobs (e.g., signature-rotation policy timestamps, per-rule
/// override timeouts) can stack here.
///
/// Wire format:
/// ```toml
/// [governance]
/// require_operator_pubkey = true
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct GovernanceConfig {
    /// SEC-2 fail-closed switch. When `true`, the daemon refuses to
    /// start if the `governance_rules` table contains any
    /// `enabled = 1` row AND no operator pubkey is resolved. Default
    /// `false` preserves the pre-cluster-D contract that the
    /// substrate stays in pre-L1-6 mode (every enabled rule passes
    /// through) until the operator activates L1-6 by placing the
    /// pubkey on disk or setting `AI_MEMORY_OPERATOR_PUBKEY`.
    ///
    /// Operators running the install-script default deploy who want
    /// strict enforcement BEFORE the operator pubkey lands set this
    /// to `true` — the daemon will then surface a clear error
    /// message naming the missing pubkey path.
    #[serde(default)]
    pub require_operator_pubkey: bool,
}

/// v0.7.0 SHIP cluster (#946 / #957 / #960 / #961, 2026-05-20) —
/// `[admin]` top-level block. The operator-configured allowlist of
/// `agent_ids` whose authenticated HTTP requests are treated as
/// admin-class callers, granting full cross-tenant visibility on
/// endpoints whose payloads necessarily expose corpus-scale
/// metadata (`GET /api/v1/export`, `GET /api/v1/agents`,
/// `GET /api/v1/stats`, the `POST /api/v1/quota/status` list path).
///
/// Wire format:
/// ```toml
/// [admin]
/// agent_ids = ["ops:admin", "ai:claude@workstation"]
/// ```
///
/// **Default-closed.** When the block is absent, the allowlist is
/// empty and every admin-class endpoint returns `403 Forbidden` for
/// every caller. Operators MUST set `[admin].agent_ids = [...]`
/// explicitly to grant any caller admin privileges. This closes
/// the v0.7.0 SHIP-blocking cross-tenant exfiltration defects
/// (#946 / #957 / #960) where admin endpoints landed open by default
/// because the legacy `api_key_auth` middleware passes through when
/// no API key is configured.
///
/// **Caller resolution** uses the same primitive other handlers do
/// (`identity::resolve_http_agent_id` against `X-Agent-Id`). The
/// allowlist matches against the resolved caller string verbatim;
/// there is no glob / prefix support today (planned under #961 when
/// the operator surface grows beyond a static list).
///
/// **Not a substitute for authentication.** The role gate runs
/// AFTER `api_key_auth`. Deployments serving sensitive corpora
/// MUST set `api_key` so the bare-network surface requires the key
/// AND the role gate runs on top of it. The two layers compose:
/// `api_key_auth` answers "is the request authenticated?" and the
/// admin gate answers "is the authenticated caller an admin?".
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct AdminConfig {
    /// Explicit list of `agent_id` strings whose authenticated
    /// requests are treated as admin-class. Default `vec![]`
    /// (empty) means no caller is an admin — every admin-class
    /// endpoint returns 403.
    ///
    /// Each entry MUST match a caller's resolved `agent_id`
    /// verbatim. Validation: the SAL accepts the same NHI
    /// `agent_id` charset that
    /// [`crate::validate::validate_agent_id`] enforces (see the
    /// "Agent Identity (NHI)" section of `docs/reference/ARCHITECTURE_REFERENCE.md`). Entries that
    /// fail validation at boot are logged at `warn` and dropped
    /// from the in-memory allowlist; the daemon still starts so
    /// a single typo does not lock the operator out.
    #[serde(default)]
    pub agent_ids: Vec<String>,
}

impl AdminConfig {
    /// Returns the validated subset of `agent_ids` — entries that
    /// pass [`crate::validate::validate_agent_id`]. Entries that
    /// fail validation are dropped (with a `warn` log) so a single
    /// typo in `config.toml` cannot lock the operator out.
    #[must_use]
    pub fn validated_agent_ids(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.agent_ids.len());
        for id in &self.agent_ids {
            match crate::validate::validate_agent_id(id) {
                Ok(()) => out.push(id.clone()),
                Err(e) => {
                    tracing::warn!("[admin] dropping invalid agent_id '{id}' from allowlist: {e}");
                }
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// v0.7.x enterprise configuration sections (issue #1146)
//
// `[llm]` / `[embeddings]` / `[reranker]` / `[storage]` consolidate
// previously-flat LLM / embedder / reranker / storage knobs into a
// uniform sectioned shape consumed by the canonical resolvers in
// `impl AppConfig`. See the issue for the full design rationale,
// migration plan, and acceptance criteria.
// ---------------------------------------------------------------------------

/// v0.7.x (#1146) — `[llm]` sectioned LLM configuration.
///
/// Wire format:
/// ```toml
/// [llm]
/// backend     = "xai"          # ollama | openai | xai | anthropic | gemini | …
/// model       = "grok-4.3"     # vendor-specific identifier
/// base_url    = "https://api.x.ai/v1"   # optional; vendor-default if unset
/// api_key_env = "XAI_API_KEY"           # env var name (mutually exclusive
///                                        # with api_key_file)
/// # api_key_file = "/etc/ai-memory/keys/xai.key"   # mode 0400 enforced
///
/// [llm.auto_tag]
/// # Fast structured-output sibling (auto_tag, query expansion,
/// # contradiction detection). Fields fall back to parent [llm]
/// # field-by-field when unset; commonly only `model` is overridden.
/// model = "gemma3:4b"
/// ```
///
/// **Secret handling discipline.** Inline `api_key = "<literal>"` is
/// REJECTED at parse time — operators MUST use either
/// `api_key_env = "<ENV_VAR_NAME>"` (resolved at runtime) or
/// `api_key_file = "/path/to/key"` (mode 0400 enforced, override via
/// `AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS=1`). Both unset selects
/// the per-vendor-alias env-var fallback chain (see `src/llm.rs`
/// `alias_api_key_env_vars`).
///
/// **Precedence.** Resolved via [`crate::config::AppConfig::resolve_llm`] through the
/// uniform precedence ladder: CLI flag > `AI_MEMORY_LLM_*` env vars >
/// `[llm]` section > legacy flat fields (`llm_model`, `ollama_url`) >
/// compiled default (warn-logged once on the resolver's `CompiledDefault`
/// arm).
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct LlmSection {
    /// Backend selector. One of: `ollama` (native `/api/chat` +
    /// `/api/embed`, no auth), `openai-compatible` (generic; requires
    /// explicit `base_url`), or an alias that pre-fills `base_url`
    /// (`openai`, `xai`, `anthropic`, `gemini`,
    /// `mistral`, `groq`, `together`, `cerebras`, `openrouter`,
    /// `fireworks`, `lmstudio`, `vllm`). Unset = inherit legacy resolution
    /// (treated as `ollama`).
    pub backend: Option<String>,

    /// Model identifier passed verbatim to the chat endpoint.
    /// Vendor-specific (e.g., `grok-4.3`, `gpt-5`, `claude-opus-4.7`).
    /// Unset = backend-specific default (see `OllamaClient::from_env`).
    pub model: Option<String>,

    /// Optional base-URL override. Required when `backend =
    /// "openai-compatible"`; ignored otherwise (vendor-default
    /// applies). For `backend = "ollama"`, defaults to
    /// `http://localhost:11434`.
    pub base_url: Option<String>,

    /// Name of the environment variable to read at runtime for the
    /// API-key Bearer auth secret. Mutually exclusive with
    /// `api_key_file`. Example: `api_key_env = "XAI_API_KEY"`. The
    /// `AI_MEMORY_LLM_API_KEY` process-env override (and the
    /// per-vendor fallback chain at `src/llm.rs`
    /// `alias_api_key_env_vars`) take precedence over this field per
    /// the uniform precedence ladder.
    pub api_key_env: Option<String>,

    /// Path to a file whose first line is the API-key Bearer secret.
    /// Mutually exclusive with `api_key_env`. File must be `mode 0400`
    /// or stricter (overridable via
    /// `AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS=1` per #1055). Tilde
    /// expansion applies.
    pub api_key_file: Option<String>,

    /// **REJECTED AT PARSE TIME.** Accepting the field name here lets
    /// the validator emit a clear "use api_key_env or api_key_file"
    /// error instead of serde's generic "unknown field". Operators
    /// inlining secrets in the config file see the security-rationale
    /// message at load time.
    #[serde(default)]
    pub api_key: Option<String>,

    /// `[llm.auto_tag]` sub-table for the fast structured-output
    /// sibling (`auto_tag`, query expansion, contradiction detection).
    /// Unset = inherit every field from the parent [`LlmSection`].
    /// When set, only the explicitly-provided fields override; unset
    /// fields fall back to the parent.
    #[serde(default)]
    pub auto_tag: Option<LlmAutoTagSection>,
}

// #1454 (SEC, LOW) — manual `Debug` redacts the parse-time-rejected
// inline `api_key` so a `{:?}` of an `LlmSection` never echoes a secret
// (mirrors `ResolvedLlm`). `api_key_env` / `api_key_file` are env-var
// names / file paths (config, not secret) and stay verbatim. KEEP IN
// SYNC: a new field must be mirrored here or it drops from Debug.
impl std::fmt::Debug for LlmSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlmSection")
            .field("backend", &self.backend)
            .field("model", &self.model)
            .field("base_url", &self.base_url)
            .field("api_key_env", &self.api_key_env)
            .field("api_key_file", &self.api_key_file)
            .field(
                "api_key",
                &self.api_key.as_ref().map(|_| crate::REDACTED_PLACEHOLDER),
            )
            .field("auto_tag", &self.auto_tag)
            .finish()
    }
}

/// v0.7.x (#1146) — `[llm.auto_tag]` sub-table. Fast structured-output
/// sibling of [`LlmSection`]. Fields fall back to the parent `[llm]`
/// section field-by-field when unset; commonly only `model` is
/// overridden to point at a faster model (default `gemma3:4b`,
/// ~0.7s p50 vs ~15s p50 for thinking-mode Gemma 4 per L15 patch).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct LlmAutoTagSection {
    /// Backend override. Unset = inherit `[llm].backend`.
    pub backend: Option<String>,
    /// Model override. Unset = inherit `[llm].model`. Compiled default
    /// at the resolver level is `gemma3:4b` (L15 fast-structured-output
    /// model selection).
    pub model: Option<String>,
    /// Base-URL override. Unset = inherit `[llm].base_url`.
    pub base_url: Option<String>,
    /// Env-var-name override for the API key. Unset = inherit
    /// `[llm].api_key_env` (or `[llm].api_key_file`).
    pub api_key_env: Option<String>,
    /// File-path override for the API key. Unset = inherit
    /// `[llm].api_key_file` (or `[llm].api_key_env`).
    pub api_key_file: Option<String>,
}

/// v0.7.x (#1146) — `[embeddings]` sectioned embedding-model
/// configuration.
///
/// Wire format:
/// ```toml
/// [embeddings]
/// backend        = "openrouter"                # ollama (default) or any
///                                              # #1067 API alias /
///                                              # openai-compatible (#1598)
/// base_url       = "https://openrouter.ai/api/v1"
/// model          = "google/gemini-embedding-001"  # OpenRouter slug; native
///                                              # 3072-dim, honours dim=768
/// api_key_env    = "OPENROUTER_API_KEY"        # mutually exclusive with
/// # api_key_file = "/etc/ai-memory/keys/embed.key"   # mode 0400 enforced
/// dim            = 3072                        # only needed for models
///                                              # outside the known-dims table
/// backfill_batch = 100                         # 1-10000 (env override:
///                                              # AI_MEMORY_EMBED_BACKFILL_BATCH)
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct EmbeddingsSection {
    /// Embedding backend. `ollama` (the default — local `/api/embed`
    /// wire shape) or, since #1598, any #1067 OpenAI-compatible alias
    /// (`openrouter`, `openai`, `gemini`, …) or the generic
    /// `openai-compatible` escape hatch for self-hosted endpoints
    /// (HF TEI, vLLM).
    pub backend: Option<String>,

    /// Embedding endpoint URL. Defaults to `http://localhost:11434`
    /// when unset (ollama backend) or to the backend alias's default
    /// base URL (API backends, #1598). Synonym of [`Self::base_url`];
    /// `base_url` wins when both are set.
    pub url: Option<String>,

    /// #1598 — embedding endpoint base URL. Synonym of [`Self::url`]
    /// (named to match `[llm].base_url`); when both are set,
    /// `base_url` wins.
    pub base_url: Option<String>,

    /// Embedding model identifier. Legacy values `nomic_embed_v15`
    /// (alias for `nomic-embed-text-v1.5`) and `mini_lm_l6_v2` (alias
    /// for `sentence-transformers/all-MiniLM-L6-v2`) are honored at
    /// parse time.
    pub model: Option<String>,

    /// #1598 — inline API-key literal. ALWAYS REJECTED at config load
    /// (mirrors `[llm].api_key`): config.toml is typically
    /// world-readable, so inline secrets are a credential leak. The
    /// field exists solely so the rejection is loud instead of a
    /// silent unknown-key skip. Use [`Self::api_key_env`] or
    /// [`Self::api_key_file`].
    pub api_key: Option<String>,

    /// #1598 — name of the process env var holding the embedding API
    /// key. Mutually exclusive with [`Self::api_key_file`].
    pub api_key_env: Option<String>,

    /// #1598 — path of a file holding the embedding API key (mode
    /// 0400 enforced, mirroring `[llm].api_key_file`). Mutually
    /// exclusive with [`Self::api_key_env`].
    pub api_key_file: Option<String>,

    /// #1598 — explicit vector-dim override for embedding models not
    /// in [`crate::config::KNOWN_EMBEDDING_DIMS`]. Takes precedence over the table
    /// lookup; non-positive values are ignored.
    pub dim: Option<u32>,

    /// Backfill batch size. Bounded `1..=10000`; out-of-range values
    /// fall back to the compiled default (100) with a WARN. Env
    /// override: `AI_MEMORY_EMBED_BACKFILL_BATCH` (#38).
    pub backfill_batch: Option<u32>,

    /// #3329 — WHEN the boot embedding backfill runs relative to the MCP
    /// `initialize` handshake: `background` (the default — expose the full
    /// tool surface immediately and drain the backlog on a background task),
    /// `blocking` (drain first, but BOUNDED by a startup budget so it can
    /// never block the handshake unboundedly), or `off` (skip the boot sweep;
    /// heal out-of-band with `ai-memory reembed`). Env override:
    /// `AI_MEMORY_EMBED_BACKFILL_ON_BOOT`. Parsed via [`BackfillOnBoot::parse`];
    /// resolved through [`crate::config::AppConfig::resolve_embed_backfill_on_boot`].
    pub backfill_on_boot: Option<String>,
}

/// #3329 — boot embedding-backfill posture for the MCP stdio serve path.
///
/// The semantic/smart/autonomous tiers run an embedding backfill sweep at boot
/// to fill vectors for memories written while no embedder was configured.
/// Pre-#3329 that sweep ran SYNCHRONOUSLY before the MCP `initialize` handshake
/// completed, so against a DB with an embedding backlog the client timed out
/// (Codex CLI: 30 s) and the server came up advertising 0 tools. This knob
/// controls WHEN the sweep runs relative to the handshake.
///
/// Data integrity is unaffected in every mode: the durable memory TEXT is the
/// source of truth and is never touched here — only the derived vector is
/// deferred. Not-yet-embedded rows stay keyword-recallable, so recall degrades
/// (fewer semantically-scored rows) rather than ever returning a wrong result
/// — the same already-supported partial-embed state as a federation import or
/// a partial `reembed`.
///
/// Precedence: `AI_MEMORY_EMBED_BACKFILL_ON_BOOT` env >
/// `[embeddings].backfill_on_boot` config > compiled default
/// [`BackfillOnBoot::Background`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BackfillOnBoot {
    /// Default. Complete the handshake and expose the FULL tool surface
    /// immediately; drain the backlog on a detached background task. Semantic
    /// recall degrades to keyword for not-yet-embedded rows until their vectors
    /// exist.
    #[default]
    Background,
    /// Pre-#3329 behaviour: drain the backlog BEFORE completing the handshake,
    /// but BOUNDED by `crate::mcp::BOOT_BACKFILL_BLOCKING_BUDGET` so it can never block
    /// the handshake unboundedly — the remainder drains in the background and
    /// a WARN is logged.
    Blocking,
    /// Skip the boot backfill entirely. Unembedded rows stay keyword-recallable;
    /// fill their vectors out-of-band with `ai-memory reembed`.
    Off,
}

impl BackfillOnBoot {
    /// Parse the wire token (case-insensitive, trimmed). Returns `None` for an
    /// unrecognised value so the resolver can WARN and fall back to the
    /// fail-SAFE default (never re-introduce the #3329 handshake block on a
    /// typo).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "background" | "async" | "deferred" => Some(Self::Background),
            "blocking" | "sync" => Some(Self::Blocking),
            "off" | "none" | "disabled" | "skip" => Some(Self::Off),
            _ => None,
        }
    }

    /// Canonical lower-case token for banners / round-tripping.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Background => "background",
            Self::Blocking => "blocking",
            Self::Off => "off",
        }
    }
}

/// v0.7.x (#1146) — `[reranker]` sectioned cross-encoder
/// configuration.
///
/// Wire format:
/// ```toml
/// [reranker]
/// enabled = true
/// model   = "ms-marco-MiniLM-L-6-v2"   # v0.7.0 has one variant;
///                                       # field reserved for future
///                                       # bake-offs.
/// ```
///
/// Folds the legacy `cross_encoder = bool` top-level flag. Migration
/// (via `ai-memory config migrate`) writes the explicit `enabled` +
/// `model` fold; the legacy field continues to be honored at parse
/// time until v0.8.0.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct RerankerSection {
    /// Whether the cross-encoder rerank stage runs in the recall
    /// pipeline. Folded from `cross_encoder: Option<bool>` at the
    /// resolver layer.
    pub enabled: Option<bool>,

    /// Cross-encoder model identifier. Defaults to
    /// `ms-marco-MiniLM-L-6-v2` when unset. Field reserved for future
    /// model bake-offs (e.g., `bge-reranker-v2-m3`,
    /// `mxbai-rerank-large-v2`).
    pub model: Option<String>,

    /// #1604 — tokenized length cap for rerank inputs (the batched
    /// cross-encoder forward). Defaults to
    /// `crate::reranker::RERANK_MAX_SEQ_DEFAULT` when unset; values
    /// that are zero or above the model ceiling
    /// (`crate::reranker::CROSS_ENCODER_MAX_SEQ`) fall through.
    /// Overridable via `AI_MEMORY_RERANK_MAX_SEQ`.
    pub max_seq_tokens: Option<usize>,

    /// #1691/n14 — recall-reranker score floor: drops low-confidence
    /// rerank candidates below a threshold so noise-band paraphrase
    /// matches do not surface. Value grammar (case-insensitive):
    /// `off` (default) | `absolute:<f>` (drop below an absolute blended
    /// score) | `relative:<f>` (drop below `top_score * f`). Parsed via
    /// [`crate::reranker::RerankerScoreFloor::parse`] and fed to
    /// [`crate::reranker::BatchedReranker::with_score_floor`] at every
    /// reranker build site. Overridable via `AI_MEMORY_RERANK_SCORE_FLOOR`.
    pub score_floor: Option<String>,
}

/// #1671/n15 (v0.7.1) — `[curator]` sectioned per-namespace curator
/// configuration.
///
/// Wire format:
/// ```toml
/// # Per-namespace reflection-pass gate (#1671). `curator --reflect
/// # --all-namespaces` reflects ONLY namespaces listed here with
/// # `enabled = true`; a single `--namespace <ns>` invocation bypasses
/// # the gate (operator asked explicitly).
/// [curator.reflection_namespaces."team/eng"]
/// enabled = true
/// max_depth = 5
///
/// # Per-namespace confidence-decay half-life override, in days (n15).
/// # Absent → the compiled DEFAULT_HALF_LIFE_DAYS (30). Only consulted
/// # when the decay feature is enabled (AI_MEMORY_CONFIDENCE_DECAY=1).
/// [curator.confidence_decay_half_life_days]
/// "team/eng" = 14.0
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CuratorSection {
    /// #1671 — per-namespace reflection-pass overrides keyed by
    /// namespace. `curator --reflect --all-namespaces` participates ONLY
    /// for namespaces present here with `enabled = true`; absent /
    /// disabled namespaces are skipped (the conservative default that
    /// kept `--all-namespaces` a safe no-op before this wiring). Reuses
    /// the curator's own
    /// [`crate::curator::reflection_pass::ReflectionPassConfig`].
    #[serde(default)]
    pub reflection_namespaces: Option<
        std::collections::HashMap<
            String,
            crate::models::config_section_types::ReflectionPassConfig,
        >,
    >,

    /// n15 — per-namespace confidence-decay half-life override (days),
    /// keyed by namespace. Absent / non-finite / non-positive → the
    /// compiled [`crate::confidence::DEFAULT_HALF_LIFE_DAYS`]. Only
    /// consulted when confidence decay is enabled
    /// (`AI_MEMORY_CONFIDENCE_DECAY=1`).
    #[serde(default)]
    pub confidence_decay_half_life_days: Option<std::collections::HashMap<String, f64>>,

    /// #1749 — `[curator.compaction]` activation for the Pillar-2.5
    /// consolidation pass. See [`CuratorCompactionSection`].
    #[serde(default)]
    pub compaction: Option<CuratorCompactionSection>,

    /// #1393 sub-unit 2 — `[curator].transcript_classify_enabled` activation
    /// for the transcript-classify pass
    /// (`crate::curator::transcript_classify_pass::TranscriptClassifyPass`):
    /// when `true`, `curator --reflect` also reclassifies recovered-from-
    /// transcript `Observation` memories whose LLM-classified kind is more
    /// specific (Decision / Claim / Event …) via the audited
    /// `reclassify_memory_kind` path. Default `false` (opt-in). Env override:
    /// `AI_MEMORY_TRANSCRIPT_CLASSIFY_ENABLED` (see
    /// [`crate::config::ENV_TRANSCRIPT_CLASSIFY_ENABLED`]).
    #[serde(default)]
    pub transcript_classify_enabled: Option<bool>,
}

/// v0.8.0 #1749 — `[curator.compaction]` activation knobs for the Pillar-2.5
/// consolidation pass (`crate::curator::compaction::ConsolidationPass`).
///
/// ```toml
/// [curator.compaction]
/// enabled = true
/// ```
///
/// Only `enabled` is operator-reachable in this slice. Setting it `true` makes
/// the curator run the SAL `ConsolidationPass` as the LIVE consolidator
/// (suppressing the legacy autonomy Pass-1) — a hard-DELETE merge of
/// near-duplicate memories. Default `false` (opt-in). Consolidations are
/// operator-reversible via `ai-memory curator --rollback` on **sqlite** (#1745);
/// on **postgres** that reversal is not yet wired (#1748) and the curator emits
/// a runtime WARN. The clustering `cosine_threshold` is operator-tunable here
/// (#1750, threaded into the live clusterer). The size-GC `max_corpus_bytes`
/// knob is still intentionally NOT exposed — when it is, it must get its own
/// dedicated `[curator.size_gc]` switch rather than ride under this block
/// (#1750 5-agent vote, memory `a9b2fe09`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
pub struct CuratorCompactionSection {
    /// When `true`, the curator runs the SAL `ConsolidationPass` live. Default
    /// `false`. Env override: `AI_MEMORY_COMPACTION_ENABLED` (see
    /// [`crate::config::ENV_COMPACTION_ENABLED`]).
    pub enabled: Option<bool>,
    /// #1750 — cosine similarity gate for consolidation cluster formation.
    /// `None` → the compiled default (`0.75`,
    /// `crate::curator::cluster::DEFAULT_COSINE_THRESHOLD`). Env override:
    /// `AI_MEMORY_COMPACTION_COSINE_THRESHOLD` (see
    /// [`crate::config::ENV_COMPACTION_COSINE_THRESHOLD`]). Threaded into the live clusterer via
    /// `ConsolidationPass::with_cosine_threshold` (previously dead config).
    pub cosine_threshold: Option<f32>,
}

/// v0.7.x (#1146) — `[storage]` sectioned storage configuration.
///
/// Wire format:
/// ```toml
/// [storage]
/// default_namespace = "alphaone"
/// archive_on_gc     = true
/// archive_max_days  = 90
/// max_memory_mb     = 4096
/// ```
///
/// Carries the previously-flat top-level fields `default_namespace`,
/// `archive_on_gc`, `archive_max_days`, `max_memory_mb`. The `db`
/// path stays top-level per the #1146 I4 carve-out (path expansion
/// semantics pinned by #507).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct StorageSection {
    /// Default namespace for new memories when the caller's request
    /// omits one. Folded from the previously-flat top-level
    /// `default_namespace` field.
    pub default_namespace: Option<String>,

    /// Whether to archive memories before GC deletion. Folded from
    /// `archive_on_gc`. Default `true`.
    pub archive_on_gc: Option<bool>,

    /// Archive retention ceiling in days. `None` (default) disables
    /// the automatic purge. Folded from `archive_max_days`.
    pub archive_max_days: Option<i64>,

    /// Memory budget in MB for the auto tier selector. Folded from
    /// `max_memory_mb`.
    pub max_memory_mb: Option<usize>,

    /// #1579 B7 — sqlite `PRAGMA mmap_size` in bytes. `0` disables
    /// memory-mapped I/O (stock SQLite semantics); negative values are
    /// treated as unset and fall through the ladder. Env override:
    /// `AI_MEMORY_DB_MMAP_SIZE` (see [`crate::config::ENV_DB_MMAP_SIZE`]). Compiled
    /// default: 256 MiB
    /// ([`crate::storage::DEFAULT_DB_MMAP_SIZE_BYTES`]) — the only
    /// across-the-board winner of the P1 perf-audit PRAGMA A/B
    /// (15-30% on large-corpus reads).
    pub db_mmap_size_bytes: Option<i64>,

    /// #1735 (Pillar-4 4.C) — AGE graph-projection posture for postgres
    /// link writes: `"sync"` (default, inline MERGE) or `"deferred"`
    /// (enqueue to `kg_projection_outbox`, cold drainer projects later).
    /// Env override: `AI_MEMORY_AGE_PROJECTION_MODE` ([`crate::config::ENV_AGE_PROJECTION_MODE`]).
    /// Postgres-only; SQLite has no graph backend and ignores it.
    /// Unparseable / unset falls through to the compiled default `sync`.
    pub age_projection_mode: Option<String>,

    /// v0.9.0 G6 (#1823) — append-only spine master switch. When `true`,
    /// the (step 2+) write paths route memory mutations through the signed
    /// `memory_revisions` ledger rather than mutating rows in place.
    /// Default `false` (OFF). Env override: `AI_MEMORY_APPEND_ONLY`
    /// ([`crate::config::ENV_APPEND_ONLY`]).
    pub append_only: Option<bool>,

    /// v0.9.0 G13-mem (#1859) — memory-derivation lineage-DAG master
    /// switch. When `true` (the compiled default), edge writes populate
    /// `memory_links.source_cid`/`target_cid`, the P-wide acyclicity guard
    /// runs on `derived_from`/`reflects_on`/`derives_from` writes, and the
    /// lineage query surface is live. `false` = byte-identical legacy. Env
    /// override: `AI_MEMORY_LINEAGE_DAG` ([`crate::config::ENV_LINEAGE_DAG`]).
    pub lineage_dag: Option<bool>,

    /// v0.9.0 G13-mem (#1859) — when consolidation runs, tombstone source
    /// memories (retain id + cid, write navigable `derived_from` edges,
    /// emit a CONSOLIDATE leaf) instead of hard-deleting them. Default: ON
    /// when `lineage_dag` is on. Env override:
    /// `AI_MEMORY_CONSOLIDATE_TOMBSTONE_SOURCES`
    /// ([`crate::config::ENV_CONSOLIDATE_TOMBSTONE_SOURCES`]).
    pub consolidate_tombstone_sources: Option<bool>,
}

/// v0.7.x — `[limits]` sectioned operator-tunable capacity limits.
///
/// Wire format:
/// ```toml
/// [limits]
/// max_memories_per_day = 10000000   # per-(agent, namespace) daily write quota
/// max_storage_bytes    = 1073741824 # per-(agent, namespace) lifetime byte cap
/// max_links_per_day    = 5000       # per-(agent, namespace) daily link quota
/// max_page_size        = 1000       # list/bulk request page-size ceiling
/// ```
///
/// Every field is optional; an omitted (or non-positive) value falls
/// through to the compiled default (`crate::quotas::DEFAULT_MAX_*` for
/// the three quota knobs, [`crate::handlers::MAX_BULK_SIZE`] for the
/// page-size cap). Resolved via [`crate::config::AppConfig::resolve_limits`], which
/// also honours the `AI_MEMORY_MAX_*` env overrides at higher
/// precedence than the section.
///
/// **Operator guidance for `max_page_size`.** This bounds the number of
/// rows materialised into a single HTTP list response AND the number of
/// items accepted in a single bulk / federation-sync request. It is a
/// per-request in-memory bound, NOT a rate limit: a single request that
/// asks for (or carries) millions of rows allocates them all at once.
/// Raise it for bulk verification of a known-small corpus; for
/// genuinely large datasets paginate with `?offset=` / `?since=` rather
/// than removing the bound.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct LimitsSection {
    /// Per-(agent, namespace) daily memory-write ceiling stamped at
    /// quota-row auto-insert. Folds nothing legacy; new at v0.7.x.
    pub max_memories_per_day: Option<i64>,

    /// Per-(agent, namespace) lifetime storage cap in bytes.
    pub max_storage_bytes: Option<i64>,

    /// Per-(agent, namespace) daily link-creation ceiling.
    pub max_links_per_day: Option<i64>,

    /// Maximum items returned in a single list response / accepted in a
    /// single bulk or federation-sync request.
    pub max_page_size: Option<usize>,

    /// #1733 (Pillar-4 4.A) — global HTTP admission-control concurrency
    /// cap. TRI-STATE since #2032 M3, and the three states are NOT the
    /// obvious ones:
    ///
    /// * `Some(n)`, `n > 0` — admit at most `n` concurrent in-flight
    ///   requests, shedding the rest with a typed `503`.
    /// * `Some(0)` — the operator EXPLICITLY DISABLED admission control.
    /// * `None` (absent) — admission control is **ON**, CPU-scaled by
    ///   [`crate::config::resolve_default_max_inflight_requests`].
    ///
    /// This doc-comment said "`None` / `Some(0)` leaves admission control
    /// disabled" through v1.0.0, which was the pre-#2032 contract and is
    /// wrong for `None`. It is called out because this comment is what
    /// doc writers copy: the same inverted claim reached the `[limits]`
    /// blocks of both CLAUDE.md and `docs/CONFIG_SCHEMA.md`, where a
    /// copy-pasted `max_inflight_requests = 0` silently turned the DoS
    /// guard off. Unlike the sibling `[limits]` knobs there is
    /// deliberately NO `> 0` filter on the resolver — that is what makes
    /// explicit `0` distinguishable from unset.
    pub max_inflight_requests: Option<usize>,

    /// v0.9 #1005 (G2) — in-memory vector-index residency cap
    /// (entries). The eviction-rate ERROR in `src/hnsw.rs` has told
    /// operators to "increase vector_index_capacity" since v0.7.0 M8;
    /// this field finally wires that knob:
    /// `AI_MEMORY_VECTOR_INDEX_CAPACITY` env > this section >
    /// compiled [`crate::hnsw::DEFAULT_MAX_ENTRIES`] (100k). Omitted
    /// / non-positive falls through the ladder.
    pub vector_index_capacity: Option<usize>,

    /// v0.9 #1005 (G2) — opt-in hard-fail-at-cap mode for the vector
    /// index. `true` ⇒ inserts arriving at capacity are REJECTED
    /// (ERROR log, index unchanged) instead of evicting the oldest
    /// entries. `AI_MEMORY_VECTOR_INDEX_HARD_FAIL` env > this section
    /// > compiled default `false` (legacy evict-oldest).
    pub vector_index_hard_fail_at_cap: Option<bool>,
}
