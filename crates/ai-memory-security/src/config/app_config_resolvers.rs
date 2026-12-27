// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use super::agent_sections::{DEFAULT_LLM_CALL_TIMEOUT_SECS, DEFAULT_REQUEST_TIMEOUT_SECS};
use super::app_config::AppConfig;
use super::compliance_identity::{AuditConfig, BootConfig, LoggingConfig};
use super::env_consts::ConfigSource;
use super::loader_helpers;
use super::resolve_inference;
use super::resolve_runtime;
use super::resolved_inference::{
    ResolvedEmbeddings, ResolvedLlm, ResolvedModels, ResolvedReranker,
};
use super::resolved_storage_limits::{ResolvedLimits, ResolvedStorage};
use super::runtime_modes::PermissionsMode;
use super::sections::BackfillOnBoot;
use super::shape::DeploymentShape;
use super::tier_types::FeatureTier;
use super::ttl_scoring::{ResolvedScoring, ResolvedTtl, TranscriptsConfig};

impl AppConfig {
    /// #3714 — the deployment shape. Absent block or absent `shape` key
    /// resolves to [`DeploymentShape::Singleton`]; there is no env
    /// spelling (containers render `config.toml`), and nothing infers a
    /// stricter shape from any other setting.
    #[must_use]
    pub fn effective_shape(&self) -> DeploymentShape {
        resolve_runtime::effective_shape_inner(self.deployment.as_ref())
    }

    /// v0.7.0 K3 — resolve the effective [`PermissionsMode`] consulted
    /// by [`crate::db::enforce_governance`].
    ///
    /// Resolution order:
    /// 1. `AI_MEMORY_PERMISSIONS_MODE` env var (`enforce` /
    ///    `advisory` / `off`, case-insensitive). Lets the integration
    ///    suite — which sets `AI_MEMORY_NO_CONFIG=1` and therefore
    ///    cannot use `[permissions]` from `config.toml` — flip the
    ///    gate to Enforce per scenario.
    /// 2. `[permissions].mode` from `config.toml`.
    /// 3. v0.7.0 secure default ([`PermissionsMode::Enforce`]) when no
    ///    explicit configuration is present. Round-2 F8 / Round-3
    ///    re-verify: prior to this round the unconfigured fallback was
    ///    [`PermissionsMode::default`] (= `advisory`), which left an
    ///    upgrading deployment with `metadata.governance.write=owner`
    ///    bypassable. We now resolve via
    ///    [`crate::permissions::resolve_v07_default_mode`] so every
    ///    process-wide entry point (CLI, MCP, HTTP serve) shares the
    ///    same secure-by-default posture; operators who want advisory
    ///    set `[permissions].mode = "advisory"` explicitly.
    #[must_use]
    pub fn effective_permissions_mode(&self) -> PermissionsMode {
        resolve_runtime::effective_permissions_mode_inner(
            self.permissions.as_ref(),
            Self::ENV_PERMISSIONS_MODE,
        )
    }

    /// v0.8.0 #1734 (PE-1) — resolve the mandatory-hook enforcement mode.
    /// Ladder: `AI_MEMORY_HOOKS_ENFORCE_MODE` env > `[hooks].enforce_mode`
    /// config > compiled default [`crate::hooks::HookEnforceMode::Off`]. A
    /// valid `off`/`advisory`/`enforce` env token wins; an unparseable env
    /// value falls through to the config field then the default. Mirrors
    /// [`Self::effective_permissions_mode`]. Default `off` makes the presence
    /// check a no-op (byte-identical to pre-#1734).
    #[must_use]
    pub fn resolve_hooks_enforce_mode(&self) -> super::HookEnforceMode {
        resolve_runtime::resolve_hooks_enforce_mode_inner(self.hooks.as_ref())
    }

    /// v0.8.1 W1 (#1821 / gap G29) — resolve the pre-write credential-screen
    /// mode. Ladder: `AI_MEMORY_SECRET_SCREEN_MODE` env >
    /// `[security].secret_screen_mode` config > compiled default
    /// [`crate::secret_screen::SecretScreenMode::Refuse`]. A valid
    /// `off`/`redact`/`refuse` env token wins; an unparseable env value falls
    /// through to the config field then the default. Mirrors
    /// [`Self::resolve_hooks_enforce_mode`].
    #[must_use]
    pub fn resolve_secret_screen_mode(&self) -> crate::secret_screen::SecretScreenMode {
        resolve_runtime::resolve_secret_screen_mode_inner(self.security.as_ref())
    }

    /// v0.9.0 G10.1 (#1827); v1.0.0 R9 (#1960) — resolve the capability-token
    /// master switch. Ladder: `AI_MEMORY_CAPABILITIES` env (`on`/`off`,
    /// case-insensitive; unrecognised values fall through) >
    /// `[capabilities].enabled` > compiled default
    /// [`crate::governance::capability::DEFAULT_CAPABILITIES_ENABLED`].
    ///
    /// **R9 flipped the compiled default `false` → `true` (default-ON).** This
    /// is additive-only: a capability-LESS caller is byte-identical to the
    /// legacy inert posture (the gate hook short-circuits a token-less request
    /// before it ever consults `enabled`), and the grant path can only WIDEN
    /// (`Deny`/`Ask` → `Allow`) for a caller that presents a valid token —
    /// never add a new denial. See `DEFAULT_CAPABILITIES_ENABLED` for the full
    /// argument. Operators restore the fully-inert posture with
    /// `AI_MEMORY_CAPABILITIES=off` or `[capabilities].enabled = false`.
    #[must_use]
    pub fn resolve_capabilities_enabled(&self) -> bool {
        resolve_runtime::resolve_capabilities_enabled_inner(self.capabilities.as_ref())
    }

    /// v0.9.0 G10.1 (#1827); v1.0.0 R9 (#1960) — build the runtime
    /// [`crate::governance::capability::CapabilityConfig`].
    ///
    /// For every issuer listed under `[capabilities.issuers]`, resolve the
    /// attribution pubkey (keypair store `<id>.pub`, or the narrow operator
    /// key for the reserved id `operator`), load the `<id>.caproot` mint
    /// secret (mode 0o600), and parse the REQUIRED `max_op` ceiling. Any
    /// failure skips that issuer with an operator-visible warning — the closed
    /// allowlist only ever SHRINKS on misconfiguration (fail closed), and it
    /// NEVER consults the broad `db::agent_pubkey` registry.
    ///
    /// **R9 zero-config owner (#1960).** In ADDITION to the config-listed
    /// issuers, the reserved [`crate::governance::capability::OWNER_ISSUER`] is AUTO-ENROLLED (with an
    /// Admin ceiling, [`crate::governance::capability::OWNER_MAX_OP`]) whenever its on-disk custody
    /// exists — `owner.priv`/`owner.pub` (attribution) + `owner.caproot` (mint
    /// secret) in the key dir — and it is not already explicitly configured.
    /// This needs NO `[capabilities.issuers.owner]` entry: `ai-memory
    /// capability init` writes the custody, and the owner can then mint
    /// attenuated tokens with zero config. Enrolling the owner adds no new
    /// denial (it only makes the owner's own attenuated tokens verifiable).
    #[must_use]
    pub fn load_capability_config(&self) -> crate::governance::capability::CapabilityConfig {
        resolve_runtime::load_capability_config_inner(self.capabilities.as_ref())
    }

    /// v0.8.0 #1734 (PE-1) — resolve the declared `[hooks].required_events`
    /// (config-only; no env surface). Default empty. INELIGIBLE events
    /// (post-* / `OnIndexEviction`) are dropped with a WARN — only pre-*
    /// mutation / governance events may be required (a post-event `Deny` is
    /// log-only, so "required presence" is meaningless there). The boot
    /// banner + `ai-memory doctor` pre-flight surface the resolved set.
    #[must_use]
    pub fn resolve_required_events(&self) -> Vec<super::HookEvent> {
        resolve_runtime::resolve_required_events_inner(self.hooks.as_ref())
    }

    /// v0.7.0 K9 — resolve the effective declarative rule set
    /// consulted by [`crate::permissions::Permissions::evaluate`].
    ///
    /// Returns the rules from `[permissions]` when configured;
    /// otherwise an empty vec (no declarative rules — mode + hooks
    /// resolve every decision).
    #[must_use]
    pub fn effective_permission_rules(&self) -> Vec<crate::permissions::PermissionRule> {
        resolve_runtime::effective_permission_rules_inner(self.permissions.as_ref())
    }

    /// Resolve the effective feature tier from config (CLI flag overrides).
    pub fn effective_tier(&self, cli_tier: Option<&str>) -> FeatureTier {
        let tier_str = cli_tier.or(self.tier.as_deref()).unwrap_or("semantic");
        FeatureTier::from_str(tier_str).unwrap_or(FeatureTier::Semantic)
    }

    /// Resolve the effective database path (CLI flag overrides config).
    ///
    /// Expands a leading `~` / `~/` in the config-provided path to `$HOME`
    /// before returning (issue #507). Without this, `db = "~/.claude/ai-memory.db"`
    /// in `config.toml` would land on disk as the literal four-char dir
    /// `~/.claude/...` relative to cwd and the daemon would report
    /// `warn db unavailable` against the real DB that lives at the
    /// expanded path.
    pub fn effective_db(&self, cli_db: &Path) -> PathBuf {
        // A `cli_db` equal to the compiled default is indistinguishable from
        // "no `--db` was passed" on this signature, which is exactly why
        // #3431 introduced [`AppConfig::effective_db_explicit`]. Preserved
        // verbatim for the callers that only hold a resolved path.
        let explicit =
            (cli_db != Path::new(crate::models::config_defaults::DEFAULT_DB)).then_some(cli_db);
        self.effective_db_explicit(explicit)
    }

    /// v1.0.0 #3431 — resolve the effective database path from the
    /// EXPLICIT CLI/env value: `Some` when the operator passed `--db` (or set
    /// `AI_MEMORY_DB`), `None` when nobody did.
    ///
    /// This is the honest form of [`AppConfig::effective_db`]. That one has to
    /// infer explicitness by comparing against the `ai-memory.db` literal,
    /// which both discards an operator who deliberately passed
    /// `--db ai-memory.db` and — the #3431 defect — makes a path that came
    /// from `config.toml` look like a typed flag to any caller that needs to
    /// know which layer won.
    ///
    /// Precedence: explicit CLI/env > `[db]` in `config.toml` (with a leading
    /// `~` expanded against `$HOME`, issue #507) > the compiled
    /// `crate::models::config_defaults::DEFAULT_DB`.
    #[must_use]
    pub fn effective_db_explicit(&self, cli_db: Option<&Path>) -> PathBuf {
        loader_helpers::effective_db_explicit_inner(self.db.as_deref(), cli_db)
    }

    /// Resolve Ollama URL for LLM generation (config or default).
    ///
    /// DOC-6: legacy resolver — kept for v0.7.x backward compat.
    /// New callers should use the sectioned `[llm]` resolver.
    #[allow(deprecated)]
    pub fn effective_ollama_url(&self) -> &str {
        self.ollama_url
            .as_deref()
            .unwrap_or("http://localhost:11434")
    }

    /// Resolve TTL configuration from config file, falling back to compiled defaults.
    pub fn effective_ttl(&self) -> ResolvedTtl {
        ResolvedTtl::from_config(self.ttl.as_ref())
    }

    /// Resolve recall-scoring configuration (time-decay half-life) from the
    /// config file, falling back to compiled defaults. v0.6.0.0.
    pub fn effective_scoring(&self) -> ResolvedScoring {
        ResolvedScoring::from_config(self.scoring.as_ref())
    }

    /// Whether to archive memories before GC deletion (default: `true`).
    ///
    /// v1.0.0 #3385 — precedence, highest first:
    ///
    /// 1. `[storage].archive_on_gc` — the documented v2 key.
    /// 2. the DEPRECATED flat `archive_on_gc` key (v1 shape).
    /// 3. the compiled default `true` (archive before deletion).
    ///
    /// Before #3385 this resolver read the flat key ALONE while
    /// [`AppConfig::resolve_storage`] read the v2 key, so the documented
    /// `[storage].archive_on_gc` was dead config on every consuming surface
    /// (CLI `gc` / `gc_if_needed`, MCP `memory_gc` + `memory_forget`, the
    /// serve GC loop). Both directions of that split were wrong, and one of
    /// them destroys data: `[storage].archive_on_gc = true` next to a stale
    /// flat `archive_on_gc = false` silently HARD-DELETED expired memories
    /// with no archive copy, against an explicit operator instruction to
    /// keep one. The mirror case silently kept recoverable plaintext for an
    /// operator who asked for crypto-erase-on-expiry. This resolver is now
    /// the single source of truth: `resolve_storage` delegates to it, so the
    /// two can no longer disagree.
    ///
    /// Resolving a config whose flat key is IN EFFECT — or whose two keys
    /// DISAGREE — emits a one-shot deprecation WARN naming the winner.
    #[must_use]
    #[allow(deprecated)]
    pub fn effective_archive_on_gc(&self) -> bool {
        loader_helpers::effective_archive_on_gc_inner(self.storage.as_ref(), self.archive_on_gc)
    }

    /// #9945 — the archive retention bound as configured: the documented
    /// `[storage].archive_max_days` wins over the DEPRECATED flat key (the
    /// [`AppConfig::effective_archive_on_gc`] precedence). Before #9945 the
    /// serve loops read the flat key alone, so the `[storage]` key was dead.
    #[must_use]
    #[allow(deprecated)]
    pub fn effective_archive_max_days(&self) -> Option<i64> {
        loader_helpers::effective_archive_max_days_inner(
            self.storage.as_ref(),
            self.archive_max_days,
        )
    }

    /// #9945 (GA standard 1) — the typed retention bound the maintenance
    /// loops purge with. `None` (unset, zero, negative or past
    /// [`crate::validate::MAX_DURATION_DAYS`]) disables the purge; a set
    /// value that is refused WARNs once, so the operator sees why.
    #[must_use]
    #[allow(deprecated)]
    pub fn archive_retention(&self) -> Option<crate::validate::RetentionDays> {
        loader_helpers::archive_retention_inner(self.storage.as_ref(), self.archive_max_days)
    }

    /// v1.0.0 #3385 — provenance of the [`AppConfig::effective_archive_on_gc`]
    /// value, reported by `ai-memory doctor` so an operator can see WHICH
    /// layer decided whether expiry is reversible.
    ///
    /// [`ConfigSource::Config`] when `[storage].archive_on_gc` is set,
    /// [`ConfigSource::Legacy`] when only the deprecated flat key is set,
    /// otherwise [`ConfigSource::CompiledDefault`]. Pure — unlike
    /// [`AppConfig::effective_archive_on_gc`] it emits no WARN, so callers
    /// may report the source without a second one-shot side effect.
    #[must_use]
    #[allow(deprecated)]
    pub fn archive_on_gc_source(&self) -> ConfigSource {
        loader_helpers::archive_on_gc_source_inner(self.storage.as_ref(), self.archive_on_gc)
    }

    /// #1775 — one-shot boot WARN when the resolved `archive_on_gc` is
    /// `false`. An explicit `[storage].archive_on_gc = false` turns the
    /// GC TTL sweep AND `memory_forget` into **permanent hard-delete with
    /// no archive and no rollback** — the one spot where expiry-deletion
    /// becomes irreversible. The default (`true`) is safe and silent; this
    /// only fires on the misconfigured-false path. Mirrors the #1570
    /// [`crate::handlers::admin_role::ENV_ADMIN_HEADER_TRUST`] boot-WARN
    /// convention. Called from BOTH `serve` (`bootstrap_serve`) and `mcp`
    /// boot; a [`std::sync::Once`] keeps it to a single emission even when
    /// one process runs both surfaces.
    #[allow(deprecated)]
    pub fn warn_if_archive_on_gc_disabled(&self) {
        loader_helpers::warn_if_archive_on_gc_disabled_inner(
            self.storage.as_ref(),
            self.archive_on_gc,
        )
    }

    /// v0.7.0 H7 (round-2) — resolved per-request HTTP timeout.
    /// Falls back to [`DEFAULT_REQUEST_TIMEOUT_SECS`] when the
    /// `request_timeout_secs` config field is unset.
    #[must_use]
    pub fn effective_request_timeout_secs(&self) -> u64 {
        self.request_timeout_secs
            .unwrap_or(DEFAULT_REQUEST_TIMEOUT_SECS)
    }

    /// v0.7.0 H8 (round-2) — resolved per-LLM-call timeout. Falls
    /// back to [`DEFAULT_LLM_CALL_TIMEOUT_SECS`] when the
    /// `llm_call_timeout_secs` config field is unset.
    #[must_use]
    pub fn effective_llm_call_timeout_secs(&self) -> u64 {
        self.llm_call_timeout_secs
            .unwrap_or(DEFAULT_LLM_CALL_TIMEOUT_SECS)
    }

    /// v0.6.4-001 — resolve the effective MCP tool profile.
    ///
    /// Resolution order:
    /// 1. `cli_or_env` (already merged by clap's `#[arg(env="AI_MEMORY_PROFILE")]`)
    /// 2. `[mcp].profile` config field
    /// 3. compiled default `"core"`
    ///
    /// # Errors
    ///
    /// Returns [`crate::profile::ProfileParseError`] if any layer's
    /// value is malformed (unknown family or mixed-case token).
    pub fn effective_profile(
        &self,
        cli_or_env: Option<&str>,
    ) -> Result<crate::profile::Profile, crate::profile::ProfileParseError> {
        loader_helpers::effective_profile_inner(self.mcp.as_ref(), cli_or_env)
    }

    /// Whether post-store autonomy hooks (`auto_tag` + `detect_contradiction`)
    /// fire on every successful `memory_store`. v0.6.0.0.
    /// Precedence: `AI_MEMORY_AUTONOMOUS_HOOKS=1` env var (truthy) >
    /// config file > default false. `AI_MEMORY_AUTONOMOUS_HOOKS=0` also
    /// honored for explicit-off.
    pub fn effective_autonomous_hooks(&self) -> bool {
        loader_helpers::effective_autonomous_hooks_inner(self.autonomous_hooks)
    }

    /// Whether to anonymize the default `agent_id` fallback (Task 1.2 #198).
    /// Precedence: `AI_MEMORY_ANONYMIZE=1` env var (truthy) > config file > default false.
    pub fn effective_anonymize_default(&self) -> bool {
        loader_helpers::effective_anonymize_default_inner(self.identity.as_ref())
    }

    /// Resolve the [`LoggingConfig`] block, returning a default
    /// (disabled) instance when the config file omits it.
    pub fn effective_logging(&self) -> LoggingConfig {
        self.logging.clone().unwrap_or_default()
    }

    /// Resolve the [`AuditConfig`] block, returning a default
    /// (disabled) instance when the config file omits it.
    pub fn effective_audit(&self) -> AuditConfig {
        self.audit.clone().unwrap_or_default()
    }

    /// v0.7.0 I3 — resolve the [`TranscriptsConfig`] block, returning
    /// a default (no namespace overrides → compiled global defaults)
    /// instance when the config file omits it.
    #[must_use]
    pub fn effective_transcripts(&self) -> TranscriptsConfig {
        self.transcripts.clone().unwrap_or_default()
    }

    /// Resolve the [`BootConfig`] block, returning a default
    /// (enabled, no redaction) instance when the config file omits
    /// it. v0.6.3.1 (PR-9h / issue #487 PR #497 req #73).
    pub fn effective_boot(&self) -> BootConfig {
        self.boot.clone().unwrap_or_default()
    }

    /// Resolve URL for embedding model (falls back to `ollama_url`).
    ///
    /// DOC-6: legacy resolver — kept for v0.7.x backward compat.
    #[allow(deprecated)]
    pub fn effective_embed_url(&self) -> &str {
        loader_helpers::effective_embed_url_inner(
            self.embed_url.as_deref(),
            self.ollama_url.as_deref(),
        )
    }

    /// v0.7.x (#1146) — resolve the canonical LLM configuration.
    ///
    /// `cli_backend` / `cli_model` / `cli_base_url` carry CLI-flag
    /// overrides (pass `None` for `ai-memory mcp` / `ai-memory serve`
    /// which currently expose no CLI override; the CLI plumbing lands
    /// in a follow-up commit).
    ///
    /// DOC-6: this resolver intentionally reads the legacy flat
    /// fields as the lowest-precedence fallback layer (per the
    /// sectioned/v2 contract), so the `#[allow(deprecated)]`
    /// attribute is necessary here. External callers should pass
    /// CLI / env / `[llm]` section values and let this resolver
    /// reach for the legacy fields only when those are unset.
    #[must_use]
    #[allow(deprecated)]
    pub fn resolve_llm(
        &self,
        cli_backend: Option<&str>,
        cli_model: Option<&str>,
        cli_base_url: Option<&str>,
    ) -> ResolvedLlm {
        resolve_inference::resolve_llm_inner(
            self.llm.as_ref(),
            self.llm_model.as_deref(),
            self.ollama_url.as_deref(),
            cli_backend,
            cli_model,
            cli_base_url,
        )
    }

    /// v0.7.x (#1146) — resolve the `[llm.auto_tag]` fast-structured-
    /// output sibling. Fields fall back to [`Self::resolve_llm`] field-
    /// by-field; commonly only `model` is overridden (defaults to
    /// `gemma3:4b` per the L15 fast-structured-output policy).
    ///
    /// DOC-6: reads the legacy `auto_tag_model` field as the
    /// lowest-precedence fallback layer (`#[allow(deprecated)]`).
    #[must_use]
    #[allow(deprecated)]
    pub fn resolve_llm_auto_tag(&self) -> ResolvedLlm {
        resolve_inference::resolve_llm_auto_tag_inner(
            self.llm.as_ref(),
            self.llm_model.as_deref(),
            self.ollama_url.as_deref(),
            self.auto_tag_model.as_deref(),
        )
    }

    /// #3329 — resolve the boot embedding-backfill posture with the canonical
    /// env > config > compiled-default precedence.
    ///
    /// - env: [`crate::config::ENV_EMBED_BACKFILL_ON_BOOT`]
    /// - config: `[embeddings].backfill_on_boot`
    /// - default: [`BackfillOnBoot::Background`]
    ///
    /// A present-but-unrecognised value at either layer WARNs once and falls
    /// back to the default — fail SAFE, because a typo must never silently
    /// re-introduce the #3329 handshake block (nor silently disable the sweep).
    #[must_use]
    pub fn resolve_embed_backfill_on_boot(&self) -> BackfillOnBoot {
        resolve_inference::resolve_embed_backfill_on_boot_inner(self.embeddings.as_ref())
    }

    /// v0.7.x (#1146) — resolve the canonical embedder configuration.
    ///
    /// #1598 — extended per-field precedence ladder:
    ///
    /// - `backend`: `AI_MEMORY_EMBED_BACKEND` env > `[embeddings].backend`
    ///   > compiled default (`ollama`).
    /// - `url`: `AI_MEMORY_EMBED_BASE_URL` env > `[embeddings].base_url`
    ///   > `[embeddings].url` > legacy `embed_url` > legacy `ollama_url`
    ///   > the backend alias's default base URL (API backends) > the
    ///   > localhost Ollama default.
    /// - `model`: `AI_MEMORY_EMBED_MODEL` env > `[embeddings].model`
    ///   > legacy `embedding_model` > compiled default
    ///   > (`nomic-embed-text-v1.5`); legacy aliases canonicalised.
    /// - `api_key`: uses the `resolve_embed_api_key` ladder
    ///   (`AI_MEMORY_EMBED_API_KEY` > per-vendor alias env >
    ///   `[embeddings].api_key_env` > `[embeddings].api_key_file`).
    /// - `embedding_dim`: `[embeddings].dim` override >
    ///   [`crate::config::canonical_embedding_dim`] table > `None`.
    ///
    /// DOC-6: reads the legacy `embed_url`/`embedding_model`/
    /// `ollama_url` fields as the lowest-precedence fallback layer.
    #[must_use]
    #[allow(deprecated)]
    pub fn resolve_embeddings(&self) -> ResolvedEmbeddings {
        resolve_inference::resolve_embeddings_inner(
            self.embeddings.as_ref(),
            self.embed_url.as_deref(),
            self.embedding_model.as_deref(),
            self.ollama_url.as_deref(),
        )
    }

    /// v0.7.x (#1146) — resolve the canonical reranker configuration.
    /// Folds the legacy `cross_encoder: Option<bool>` flag into the
    /// `enabled` field; `model` defaults to `ms-marco-MiniLM-L-6-v2`.
    ///
    /// DOC-6: reads the legacy `cross_encoder` field as the
    /// lowest-precedence fallback layer.
    #[must_use]
    #[allow(deprecated)]
    pub fn resolve_reranker(&self) -> ResolvedReranker {
        resolve_inference::resolve_reranker_inner(self.reranker.as_ref(), self.cross_encoder)
    }

    /// v0.8.0 #1749 — resolve whether the curator runs Pillar-2.5 consolidation
    /// (the SAL `ConsolidationPass`) as the live consolidator. Uniform ladder:
    /// `AI_MEMORY_COMPACTION_ENABLED` env > `[curator.compaction].enabled`
    /// config > compiled default `false`. An explicit truthy/falsy env value
    /// wins; any other env string falls through to the config field, then to the
    /// safe `false` default. Default-false is the opt-in posture — enabling this
    /// activates a hard-DELETE merge of near-duplicate memories (reversible via
    /// `curator --rollback` on sqlite; postgres reversal is #1748).
    #[must_use]
    pub fn resolve_compaction_enabled(&self) -> bool {
        resolve_inference::resolve_compaction_enabled_inner(self.curator.as_ref())
    }

    /// #1393 sub-unit 2 — resolve the transcript-classify pass activation.
    /// Uniform ladder: `AI_MEMORY_TRANSCRIPT_CLASSIFY_ENABLED` env >
    /// `[curator].transcript_classify_enabled` config > compiled `false`
    /// (opt-in). Mirrors [`Self::resolve_compaction_enabled`]: an explicit
    /// truthy/falsy env wins; any other env string falls through to the
    /// config field then the default.
    #[must_use]
    pub fn resolve_transcript_classify_enabled(&self) -> bool {
        resolve_inference::resolve_transcript_classify_enabled_inner(self.curator.as_ref())
    }

    /// v0.8.0 #1750 — resolve the consolidation cosine gate threshold. Uniform
    /// ladder: `AI_MEMORY_COMPACTION_COSINE_THRESHOLD` env >
    /// `[curator.compaction].cosine_threshold` config > compiled default
    /// (`0.75`, `crate::curator::cluster::DEFAULT_COSINE_THRESHOLD`). A value
    /// is accepted only when it parses as `f32` and lies in `(0.0, 1.0]`
    /// (cosine similarity range; `0.0` would merge everything, so it is
    /// rejected); out-of-range / unparseable values at any layer fall through
    /// to the next. Threaded into the live clusterer via
    /// `ConsolidationPass::with_cosine_threshold`.
    #[must_use]
    pub fn resolve_compaction_cosine_threshold(&self) -> f32 {
        resolve_inference::resolve_compaction_cosine_threshold_inner(self.curator.as_ref())
    }

    /// #1691/n14 — resolve the recall-reranker score floor. Uniform
    /// ladder: `AI_MEMORY_RERANK_SCORE_FLOOR` env > `[reranker].score_floor`
    /// config > compiled default ([`crate::reranker::RerankerScoreFloor::Off`]).
    /// Unparseable values at any layer fall through to the next.
    ///
    /// Kept as a dedicated resolver (rather than a field on
    /// [`ResolvedReranker`]) because [`crate::reranker::RerankerScoreFloor`]
    /// carries an `f64` and is therefore `PartialEq`-only, while
    /// `ResolvedReranker` / `ResolvedModels` derive `Eq`. Fed to
    /// [`crate::reranker::BatchedReranker::with_score_floor`] at the
    /// `serve` and `mcp` reranker build sites so the score-floor
    /// capability is finally operator-reachable (it was dead config
    /// before #1691/n14).
    #[must_use]
    pub fn resolve_reranker_score_floor(&self) -> super::RerankerScoreFloor {
        resolve_inference::resolve_reranker_score_floor_inner(self.reranker.as_ref())
    }

    /// #1671 — whether `curator --reflect --all-namespaces` should
    /// reflect `namespace`. True ONLY when
    /// `[curator.reflection_namespaces."<ns>"]` exists with
    /// `enabled = true`. The conservative default is `false` (no config
    /// → no fan-out), matching the pre-#1671 inert-but-safe posture where
    /// `--all-namespaces` reflected nothing. A single `--namespace <ns>`
    /// invocation bypasses this gate at the call site.
    #[must_use]
    pub fn reflection_namespace_enabled(&self, namespace: &str) -> bool {
        resolve_inference::reflection_namespace_enabled_inner(self.curator.as_ref(), namespace)
    }

    /// n15 — resolve the confidence-decay half-life (days) for
    /// `namespace`: `[curator.confidence_decay_half_life_days."<ns>"]`
    /// when present, finite, and `> 0`, else the compiled
    /// [`crate::confidence::DEFAULT_HALF_LIFE_DAYS`].
    #[must_use]
    pub fn confidence_decay_half_life_for(&self, namespace: &str) -> f64 {
        resolve_inference::confidence_decay_half_life_for_inner(self.curator.as_ref(), namespace)
    }

    /// n15 — snapshot the per-namespace confidence-decay half-life
    /// overrides for boot-time seeding into the process-global resolver
    /// ([`crate::confidence::decay::set_namespace_half_life_overrides`]),
    /// keeping only finite, positive values. Empty when no `[curator]`
    /// overrides are configured.
    #[must_use]
    pub fn confidence_decay_half_life_overrides(&self) -> std::collections::HashMap<String, f64> {
        resolve_inference::confidence_decay_half_life_overrides_inner(self.curator.as_ref())
    }

    /// v0.7.x (issue #1168) — bundle the three model-resolver outputs
    /// into a single [`ResolvedModels`] triple for the capabilities
    /// surface (MCP `memory_capabilities`, HTTP `GET /api/v1/capabilities`).
    ///
    /// Routes through the canonical [`Self::resolve_llm`],
    /// [`Self::resolve_embeddings`], and [`Self::resolve_reranker`]
    /// resolvers so the capabilities `models.*` block reflects the
    /// same resolved configuration the live LLM client / embedder /
    /// reranker were built from, NEVER the compiled tier preset.
    ///
    /// Pairs with [`ResolvedModels::from_tier_preset`] (back-compat
    /// constructor for tests that scaffold a `TierConfig` without an
    /// `AppConfig`).
    #[must_use]
    pub fn resolve_models(&self) -> ResolvedModels {
        ResolvedModels {
            llm: self.resolve_llm(None, None, None),
            embeddings: self.resolve_embeddings(),
            reranker: self.resolve_reranker(),
        }
    }

    /// v0.7.x (#1146) — resolve the canonical storage configuration.
    ///
    /// DOC-6: reads the legacy `default_namespace`/`archive_on_gc`/
    /// `archive_max_days`/`max_memory_mb` fields as the
    /// lowest-precedence fallback layer.
    #[must_use]
    #[allow(deprecated)]
    pub fn resolve_storage(&self) -> ResolvedStorage {
        resolve_runtime::resolve_storage_inner(
            self.storage.as_ref(),
            self.default_namespace.as_deref(),
            self.archive_on_gc,
            self.archive_max_days,
            self.max_memory_mb,
        )
    }

    /// v0.7.x — resolve the operator-tunable capacity limits.
    ///
    /// Precedence ladder per field (highest wins):
    /// `AI_MEMORY_MAX_*` env > `[limits]` section > compiled default.
    /// Non-positive values (≤ 0) at any layer are treated as "unset" so
    /// a stray `0` never silently disables writes — the next layer down
    /// is consulted instead. The compiled defaults are the named
    /// `crate::quotas::DEFAULT_MAX_*` constants and
    /// [`crate::handlers::MAX_BULK_SIZE`]; no numeric literals live in
    /// this resolver.
    #[must_use]
    pub fn resolve_limits(&self) -> ResolvedLimits {
        resolve_runtime::resolve_limits_inner(self.limits.as_ref())
    }

    /// Resolve the Postgres connection-pool sizing knobs into a
    /// [`crate::store::PoolConfig`] for the daemon's `build_store_handle`.
    ///
    /// Follows the uniform precedence ladder, per field:
    ///
    /// ```text
    /// AI_MEMORY_PG_POOL_MAX / _MIN / _ACQUIRE_TIMEOUT_SECS env
    ///   > top-level config.toml field
    ///   > compiled default (PoolConfig::default())
    /// ```
    ///
    /// Mirrors [`Self::resolve_limits`]: any non-positive or unparseable
    /// value is filtered so it falls through to the next layer (a stray
    /// `0` `max_connections` can never collapse the pool to unusable).
    #[cfg(feature = "sal")]
    #[must_use]
    pub fn resolve_pg_pool(&self) -> super::PoolConfig {
        resolve_runtime::resolve_pg_pool_inner(
            self.postgres_pool_max_connections,
            self.postgres_pool_min_connections,
            self.postgres_acquire_timeout_secs,
        )
    }
}
