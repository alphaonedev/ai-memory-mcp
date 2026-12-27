// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Live `[llm]` configuration reload (#2166).
//!
//! The long-lived serve processes (the HTTP daemon and the MCP stdio
//! loop) resolve and build the `[llm]` client ONCE at boot. Before this
//! module the only way to change the MCP-invoked LLM model/provider was a
//! full `ai-memory serve` / MCP restart — the per-sweep curator path was
//! already effectively hot because it re-runs `AppConfig::load()` each
//! cycle, but the serve paths captured the boot client for the process
//! lifetime.
//!
//! This module hosts the **`[llm]`-only** hot-swap orchestration:
//!
//! - [`SwappableLlm`] — a concurrency-safe holder over the current
//!   `[llm]` client. It implements [`AutonomyLlm`] by resolving the
//!   CURRENT handle per call, so any consumer that is armed with it ONCE
//!   at boot always observes the live client with no re-arming
//!   (capture-inversion). Reads clone a cheap `Arc` under a read lock and
//!   drop the guard immediately, so NO lock guard is ever held across an
//!   `.await` (`async-no-lock-await` / `anti-lock-across-await`).
//! - [`Swappable`] — the generic sibling used for the resolved-model
//!   surface so `memory_capabilities` does not lie about the active model
//!   after a swap.
//! - [`resolve_and_build_mcp_llm`] — the shared synchronous MCP builder
//!   used at boot AND on reload (re-runs the #1963 inference-egress gate +
//!   provenance logging).
//! - [`reload_http_llm`] — the HTTP-daemon SIGHUP reload routine (reuses
//!   the async [`crate::daemon_runtime::build_llm_client`], which re-runs
//!   the egress gate for free).
//!
//! **Scope: `[llm]` client + the two per-op LLM handlers.** A reload
//! rebuilds the `[llm]` chat client, refreshes the `memory_capabilities`
//! model surface, AND — since #2172 — rebuilds the `memory_atomise`
//! (`LlmCurator`) and `memory_ingest_multistep` (`OllamaDispatch`) MCP
//! handlers from the freshly-resolved client, so EVERY per-op LLM consumer
//! resolves the CURRENT model after a swap (and the signed
//! `atomisation_complete` `curator_model` attests the client that actually
//! ran, never the boot string). The embedder is deliberately NOT
//! hot-swapped (changing the embedding model mid-corpus corrupts the shared
//! vector space; the sanctioned path stays `ai-memory reembed`), and the
//! reranker sits in a first-writer-wins `OnceLock` — neither is touched.
//!
//! **Restart-only sibling knobs (#2174).** A `[llm]` config edit can
//! co-move with a few sibling knobs that a reload deliberately does NOT
//! refresh (worst case: a stale sibling until restart — no data
//! corruption). Per-sibling disposition:
//!
//! - `auto_tag_model` (`[llm.auto_tag].model`) IS `[llm]`-family, but it is
//!   an `Arc<Option<String>>` `AppState` field constructed at ~140 call
//!   sites; hot-swapping it is a `Swappable` public-field migration
//!   tracked as a focused follow-up. Until then a changed auto-tag model
//!   override needs a restart — auto-tags are disposable/regenerable, so
//!   this is a convenience gap, not an integrity one.
//! - `llm_call_timeout` (`llm_call_timeout_secs`) is NOT part of `[llm]` —
//!   it is a separate top-level knob for the per-call wall-clock timeout,
//!   independent of which model/provider `[llm]` selects. Restart-only.
//! - `tier` is NOT `[llm]`-derived — it is a top-level knob that ALSO
//!   gates the embedder + reranker (which are deliberately not hot-swapped
//!   above). Refreshing it in an `[llm]`-only reload would half-apply a
//!   tier change (new tier for the LLM gate, boot tier for the other two
//!   planes) — an inconsistent state, so a `tier` change stays restart-only
//!   to re-tier all three planes together.
//!
//! **Validate-before-swap.** Reload resolves through
//! [`AppConfig::try_load`], which PROPAGATES a parse/validate error
//! instead of silently returning `AppConfig::default()` the way
//! `AppConfig::load_from` does. On failure the current client is KEPT and
//! a loud WARN is logged — a typo'd config can never swap in the
//! compiled-default model.
//!
//! Rule IDs applied: `own-arc-shared`, `own-rwlock-readers`,
//! `async-no-lock-await`, `anti-lock-across-await`, `err-no-unwrap-prod`,
//! `obs-structured-fields`, M-SERVICES-CLONE, M-TYPES-SEND,
//! M-STRONG-TYPES-GUARD.

use std::path::Path;
use std::sync::{Arc, RwLock};

use crate::autonomy::AutonomyLlm;
use crate::config::{AppConfig, ConfigSource, ResolvedModels, TierConfig};
use crate::llm::OllamaClient;

/// Concurrency-safe swap holder for an immutable value shared across the
/// axum handler pool.
///
/// Reads outnumber writes by many orders of magnitude (a swap happens
/// only on SIGHUP / a config-mtime change), so an `RwLock` guarding an
/// `Arc<T>` is the right primitive (`own-rwlock-readers`). Every read
/// clones the inner `Arc` and drops the guard before returning, so a
/// caller never holds the lock across an `.await`
/// (`anti-lock-across-await`).
#[derive(Debug)]
pub struct Swappable<T> {
    inner: RwLock<Arc<T>>,
}

impl<T> Swappable<T> {
    /// Wrap an owned value.
    #[must_use]
    pub fn new(value: T) -> Self {
        Self {
            inner: RwLock::new(Arc::new(value)),
        }
    }

    /// Snapshot the current value. Clones a cheap `Arc` and releases the
    /// read lock immediately (`M-SERVICES-CLONE`), so the returned handle
    /// may be held across an `.await` with no lock contention.
    #[must_use]
    pub fn current(&self) -> Arc<T> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Atomically replace the current value (the reload / SIGHUP path).
    pub fn store(&self, value: T) {
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(value);
    }
}

/// The single swap point for the `[llm]` client.
///
/// A newtype (`M-STRONG-TYPES-GUARD`) over `Swappable<Option<OllamaClient>>`
/// so it can carry the [`AutonomyLlm`] impl that resolves the CURRENT
/// client per call. `None` means "no LLM wired" (keyword/semantic tier,
/// unreachable backend, or the #1963 egress gate refused the target) —
/// exactly the degraded posture the substrate already tolerates, so each
/// trait method is a graceful no-op in that case.
///
/// No `Debug` derive: [`OllamaClient`] is not `Debug` (matching the
/// pre-#2166 `Arc<Option<OllamaClient>>` `AppState` field).
pub struct SwappableLlm {
    inner: Swappable<Option<OllamaClient>>,
}

impl SwappableLlm {
    /// Arm the swap point with the boot-resolved client (or `None`).
    #[must_use]
    pub fn new(client: Option<OllamaClient>) -> Self {
        Self {
            inner: Swappable::new(client),
        }
    }

    /// Snapshot the current client handle. Clones an `Arc` and releases
    /// the read lock immediately, so the handle can be carried across an
    /// `.await` boundary (`anti-lock-across-await`).
    #[must_use]
    pub fn current(&self) -> Arc<Option<OllamaClient>> {
        self.inner.current()
    }

    /// `true` when no client is currently wired.
    #[must_use]
    pub fn is_none(&self) -> bool {
        self.inner.current().is_none()
    }

    /// Atomically replace the current client (SIGHUP / reload path). A
    /// `None` legitimately disables the client (egress `deny`, tier
    /// change).
    pub fn store(&self, client: Option<OllamaClient>) {
        self.inner.store(client);
    }
}

impl AutonomyLlm for SwappableLlm {
    fn auto_tag(&self, title: &str, content: &str) -> anyhow::Result<Vec<String>> {
        match self.current().as_ref() {
            Some(client) => AutonomyLlm::auto_tag(client, title, content),
            None => Ok(Vec::new()),
        }
    }

    fn detect_contradiction(&self, mem_a: &str, mem_b: &str) -> anyhow::Result<bool> {
        match self.current().as_ref() {
            Some(client) => AutonomyLlm::detect_contradiction(client, mem_a, mem_b),
            None => Ok(false),
        }
    }

    fn summarize_memories(&self, memories: &[(String, String)]) -> anyhow::Result<String> {
        match self.current().as_ref() {
            Some(client) => AutonomyLlm::summarize_memories(client, memories),
            None => Err(anyhow::anyhow!(
                "llm client not configured (hot-swap current handle is None)"
            )),
        }
    }

    /// #8443: forward the grounded call. Without this override the trait
    /// default drops the owner and the role-grounding block, so a hot-swap
    /// handle would summarise ungrounded.
    fn summarize_memories_grounded(
        &self,
        owner: Option<&str>,
        memories: &[(String, String)],
    ) -> anyhow::Result<String> {
        match self.current().as_ref() {
            Some(client) => AutonomyLlm::summarize_memories_grounded(client, owner, memories),
            None => Err(anyhow::anyhow!(
                "llm client not configured (hot-swap current handle is None)"
            )),
        }
    }

    fn classify_kind(
        &self,
        title: &str,
        content: &str,
    ) -> anyhow::Result<Option<crate::models::MemoryKind>> {
        match self.current().as_ref() {
            Some(client) => AutonomyLlm::classify_kind(client, title, content),
            None => Ok(None),
        }
    }
}

/// Resolve + build the synchronous MCP `[llm]` client from `app_config`.
///
/// Shared by the MCP boot path AND the between-request reload path so the
/// two can never drift. Re-runs the #1963 inference-plane egress gate
/// (so a reload can legitimately DISABLE the client when egress is
/// `deny`/`loopback-only` against an external vendor) and honours the
/// no-preset-tier short-circuit. `verbose_banner` selects operator-facing
/// `eprintln!` boot banners vs quiet `tracing` breadcrumbs on reload.
///
/// Returns `None` when the client is intentionally disabled or fails to
/// build — the substrate's degraded (LLM-absent) posture.
#[must_use]
pub fn resolve_and_build_mcp_llm(
    app_config: &AppConfig,
    tier_config: &TierConfig,
    db_path: &Path,
    verbose_banner: bool,
) -> Option<Arc<OllamaClient>> {
    let resolved_llm = app_config.resolve_llm(None, None, None);

    // v1.0.0 #1963 (R68/D14) + #3822 (A2/A6) — inference-plane egress gate,
    // resolve-then-pin. On refuse the outbound client is NOT constructed. Under
    // `internal-only` the target is resolved and its addresses PINNED into the
    // rebuilt client (`Some(pin)`); this function runs on every hot-swap (#2166),
    // so a DNS change is re-admitted + RE-PINNED on the swap (A6).
    let (egress_refused, egress_pin) = match crate::egress::admit_inference_target(
        crate::egress::InferenceEgressMode::resolve(),
        crate::egress::EgressClass::InferenceLlm,
        &resolved_llm.base_url,
    ) {
        Ok(pin) => (false, pin),
        Err(crate::egress::EgressDecision::Refuse {
            class,
            target,
            reason,
        }) => {
            if verbose_banner {
                eprintln!(
                    "ai-memory: LLM DISABLED by inference-plane egress gate \
                     (target={target}); {reason} (#1963/#3822)"
                );
            } else {
                tracing::warn!(
                    target = %target,
                    "[llm] reload: client DISABLED by inference-plane egress gate; {reason} (#1963/#3822)"
                );
            }
            crate::storage::egress_audit::refuse_inference_egress_audited(
                db_path, class, &target, &reason,
            );
            (true, None)
        }
        Err(crate::egress::EgressDecision::Allow) => (false, None),
    };

    if egress_refused
        || (tier_config.llm_model.is_none() && resolved_llm.source == ConfigSource::CompiledDefault)
    {
        // Keyword/semantic tier with no operator LLM config, OR the egress
        // gate refused the outbound target: LLM intentionally disabled.
        return None;
    }

    match OllamaClient::build_from_resolved_pinned(&resolved_llm, egress_pin.as_ref()) {
        Ok(Some(client)) => {
            if verbose_banner {
                eprintln!(
                    "ai-memory: LLM ready (backend={}, model={}, source={}, key_source={})",
                    resolved_llm.backend,
                    resolved_llm.model,
                    resolved_llm.source.as_str(),
                    resolved_llm.api_key_source.as_str(),
                );
            } else {
                tracing::info!(
                    backend = %resolved_llm.backend,
                    model = %resolved_llm.model,
                    source = %resolved_llm.source.as_str(),
                    "[llm] reload: client ready"
                );
            }
            // For ollama backends, exercise the pull step so first-run UX
            // (model not on disk) still emits the pull-progress hint. The
            // backend identifier comes from `crate::llm::BACKEND_OLLAMA`
            // per the vendor-monoculture lint gate (#1174).
            if resolved_llm.backend == crate::llm::BACKEND_OLLAMA {
                if let Err(e) = client.ensure_model() {
                    if verbose_banner {
                        eprintln!("ai-memory: model pull failed: {e} (LLM features disabled)");
                    } else {
                        tracing::warn!("[llm] reload: model pull failed: {e} (client disabled)");
                    }
                    None
                } else {
                    Some(Arc::new(client))
                }
            } else {
                Some(Arc::new(client))
            }
        }
        Ok(None) => {
            if verbose_banner {
                eprintln!(
                    "ai-memory: LLM disabled — resolver returned no client \
                     (backend={}, source={})",
                    resolved_llm.backend,
                    resolved_llm.source.as_str(),
                );
            } else {
                tracing::warn!(
                    backend = %resolved_llm.backend,
                    "[llm] reload: resolver returned no client"
                );
            }
            None
        }
        Err(e) => {
            if verbose_banner {
                eprintln!(
                    "ai-memory: LLM init failed (backend={}, source={}): {e} \
                     (LLM features disabled)",
                    resolved_llm.backend,
                    resolved_llm.source.as_str(),
                );
            } else {
                tracing::warn!(
                    backend = %resolved_llm.backend,
                    "[llm] reload: client init failed: {e} (client disabled)"
                );
            }
            None
        }
    }
}

/// Refresh ONLY the `[llm]` slice of a [`ResolvedModels`] surface from a
/// freshly-loaded config, leaving embeddings/reranker untouched (they are
/// not hot-swapped, so their reported values must not change).
#[must_use]
pub fn refresh_llm_model_surface(current: &ResolvedModels, cfg: &AppConfig) -> ResolvedModels {
    let mut next = current.clone();
    next.llm = cfg.resolve_llm(None, None, None);
    next
}

/// `#10830` (`SRE-P2-5`) — typed outcome of building an `[llm]` client during
/// boot or `SIGHUP` hot-reload so reload can distinguish an intentional
/// operator/policy disable from a transient init/network error.
pub enum LlmBuildOutcome {
    /// A working client was built and is ready to swap in.
    Ready(OllamaClient),
    /// The client is intentionally disabled by tier/config/egress policy;
    /// swapping to `None` is expected.
    IntentionallyDisabled,
    /// A transient client-construction or reachability failure occurred; on
    /// `SIGHUP` reload the currently-live working client is KEPT instead of
    /// being wiped to `None`.
    TransientFailure(String),
}

/// Seam for rebuilding the `[llm]` client during a SIGHUP reload without
/// coupling `reload` (L4) upward to `daemon_runtime` (L5).
pub trait LlmClientBuilder: Send + Sync {
    fn build<'a>(
        &'a self,
        feature_tier: crate::config::FeatureTier,
        cfg: &'a AppConfig,
        db_path: &'a Path,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Option<crate::llm::OllamaClient>> + Send + 'a>,
    >;

    /// `#10830` (`SRE-P2-5`) — outcome-preserving builder hook. Defaults to
    /// delegating to [`Self::build`] (`Some` -> `Ready`, `None` ->
    /// `IntentionallyDisabled`) so existing callers stay source-compatible.
    fn build_with_outcome<'a>(
        &'a self,
        feature_tier: crate::config::FeatureTier,
        cfg: &'a AppConfig,
        db_path: &'a Path,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = LlmBuildOutcome> + Send + 'a>> {
        Box::pin(async move {
            match self.build(feature_tier, cfg, db_path).await {
                Some(c) => LlmBuildOutcome::Ready(c),
                None => LlmBuildOutcome::IntentionallyDisabled,
            }
        })
    }
}

/// HTTP-daemon SIGHUP reload routine (#2166 + #10830 `SRE-P2-5`).
///
/// Re-resolves the `[llm]` client through the validate-before-swap
/// [`AppConfig::try_load`] path, rebuilds via the injected
/// [`LlmClientBuilder`], then atomically swaps both the client and the
/// `memory_capabilities` model surface.
///
/// On a parse/validate failure OR a transient init failure while a live client
/// is already active, the CURRENT live client is KEPT and a loud WARN is
/// logged — neither a typo'd config nor a transient LLM endpoint blip can wipe
/// a working client.
pub async fn reload_http_llm(
    llm: &SwappableLlm,
    models: &Swappable<ResolvedModels>,
    feature_tier: crate::config::FeatureTier,
    db_path: &Path,
    builder: &dyn LlmClientBuilder,
) {
    let cfg = match AppConfig::try_load() {
        Ok(cfg) => cfg,
        Err(e) => {
            tracing::warn!(
                "SIGHUP [llm] reload: config parse/validate FAILED — keeping current LLM \
                 client (#2166): {e:#}"
            );
            return;
        }
    };
    reload_http_llm_with_config(&cfg, llm, models, feature_tier, db_path, builder).await;
}

/// Config-injected core of [`reload_http_llm`] (`#10830 SRE-P2-5`).
pub async fn reload_http_llm_with_config(
    cfg: &AppConfig,
    llm: &SwappableLlm,
    models: &Swappable<ResolvedModels>,
    feature_tier: crate::config::FeatureTier,
    db_path: &Path,
    builder: &dyn LlmClientBuilder,
) {
    match builder.build_with_outcome(feature_tier, cfg, db_path).await {
        LlmBuildOutcome::Ready(client) => {
            llm.store(Some(client));
            models.store(refresh_llm_model_surface(&models.current(), cfg));
            tracing::info!("SIGHUP [llm] reload: client hot-swapped (#2166)");
        }
        LlmBuildOutcome::IntentionallyDisabled => {
            llm.store(None);
            models.store(refresh_llm_model_surface(&models.current(), cfg));
            tracing::info!("SIGHUP [llm] reload: client hot-swapped to DISABLED (#2166)");
        }
        LlmBuildOutcome::TransientFailure(detail) => {
            if !llm.is_none() {
                tracing::warn!(
                    error = %detail,
                    "SIGHUP [llm] reload: transient LLM init failure — keeping current live \
                     LLM client (#10830 SRE-P2-5)"
                );
            } else {
                tracing::warn!(
                    error = %detail,
                    "SIGHUP [llm] reload: transient LLM init failure — client remains disabled \
                     (#10830 SRE-P2-5)"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppConfig, FeatureTier, LlmSection};

    fn dummy_client(base_url: &str) -> OllamaClient {
        let base = std::env::var_os("TMPDIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let dir = tempfile::tempdir_in(base).expect("disk-backed tempdir");
        let key_file = dir.path().join("dummy_llm.key");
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
                base_url: Some(base_url.to_string()),
                model: Some("test-model".to_string()),
                api_key_file: Some(key_file.to_string_lossy().into_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let resolved = cfg.resolve_llm(None, None, None);
        OllamaClient::build_from_resolved_pinned(&resolved, None)
            .expect("build")
            .expect("some client")
    }

    struct StubBuilder {
        mode: &'static str,
    }

    impl LlmClientBuilder for StubBuilder {
        fn build<'a>(
            &'a self,
            _feature_tier: FeatureTier,
            _cfg: &'a AppConfig,
            _db_path: &'a Path,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<OllamaClient>> + Send + 'a>>
        {
            let mode = self.mode;
            Box::pin(async move {
                if mode == "ready" {
                    Some(dummy_client("http://127.0.0.1:9/v1"))
                } else {
                    None
                }
            })
        }

        fn build_with_outcome<'a>(
            &'a self,
            feature_tier: FeatureTier,
            cfg: &'a AppConfig,
            db_path: &'a Path,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = LlmBuildOutcome> + Send + 'a>>
        {
            if self.mode == "transient" {
                Box::pin(async { LlmBuildOutcome::TransientFailure("upstream down".to_string()) })
            } else {
                Box::pin(async move {
                    match self.build(feature_tier, cfg, db_path).await {
                        Some(c) => LlmBuildOutcome::Ready(c),
                        None => LlmBuildOutcome::IntentionallyDisabled,
                    }
                })
            }
        }
    }

    struct DefaultOutcomeBuilder(bool);
    impl LlmClientBuilder for DefaultOutcomeBuilder {
        fn build<'a>(
            &'a self,
            _feature_tier: FeatureTier,
            _cfg: &'a AppConfig,
            _db_path: &'a Path,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<OllamaClient>> + Send + 'a>>
        {
            let ready = self.0;
            Box::pin(async move { ready.then(|| dummy_client("http://127.0.0.1:9/v1")) })
        }
    }

    #[test]
    fn swappable_and_swappable_llm_cover_none_and_store_paths() {
        let s = Swappable::new(42u32);
        assert_eq!(*s.current(), 42);
        s.store(99);
        assert_eq!(*s.current(), 99);

        let llm = SwappableLlm::new(None);
        assert!(llm.is_none());
        assert!(llm.auto_tag("t", "c").expect("auto_tag none").is_empty());
        assert!(
            !llm.detect_contradiction("a", "b")
                .expect("contradiction none")
        );
        assert!(llm.summarize_memories(&[("t".into(), "c".into())]).is_err());
        assert!(
            llm.summarize_memories_grounded(Some("ai:alice"), &[("t".into(), "c".into())])
                .is_err()
        );
        assert!(
            llm.classify_kind("t", "c")
                .expect("classify none")
                .is_none()
        );

        llm.store(Some(dummy_client("http://127.0.0.1:1/v1")));
        assert!(!llm.is_none());
        // With unreachable local port, all AutonomyLlm forwarding arms execute and return Err.
        let _ = llm.auto_tag("t", "c");
        let _ = llm.detect_contradiction("a", "b");
        let _ = llm.summarize_memories(&[("t".into(), "c".into())]);
        let _ = llm.summarize_memories_grounded(Some("ai:alice"), &[("t".into(), "c".into())]);
        let _ = llm.classify_kind("t", "c");
    }

    #[test]
    fn resolve_and_build_mcp_llm_and_refresh_surface_cover_branches() {
        let base = std::env::var_os("TMPDIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let dir = tempfile::tempdir_in(base).expect("tempdir");
        let db_path = dir.path().join("reload.db");
        let _ = crate::db::open(&db_path).expect("open db");

        let default_cfg = AppConfig::default();
        let kw_tier = FeatureTier::Keyword.config();
        assert!(resolve_and_build_mcp_llm(&default_cfg, &kw_tier, &db_path, false).is_none());

        // Non-ollama loopback openai-compatible backend with api_key_file succeeds for both verbose/quiet;
        // missing api_key_file exercises the Err(e) init-failed branch for both verbose/quiet.
        let key_file = dir.path().join("llm.key");
        std::fs::write(&key_file, "test-api-key\n").expect("write key file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600");
        }
        let openai_cfg = AppConfig {
            llm: Some(LlmSection {
                backend: Some("openai-compatible".to_string()),
                base_url: Some("http://127.0.0.1:9/v1".to_string()),
                model: Some("local-gpt".to_string()),
                api_key_file: Some(key_file.to_string_lossy().into_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(resolve_and_build_mcp_llm(&openai_cfg, &kw_tier, &db_path, true).is_some());
        assert!(resolve_and_build_mcp_llm(&openai_cfg, &kw_tier, &db_path, false).is_some());

        let openai_nokey = AppConfig {
            llm: Some(LlmSection {
                backend: Some("openai-compatible".to_string()),
                base_url: Some("http://127.0.0.1:9/v1".to_string()),
                model: Some("local-gpt".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(resolve_and_build_mcp_llm(&openai_nokey, &kw_tier, &db_path, true).is_none());
        assert!(resolve_and_build_mcp_llm(&openai_nokey, &kw_tier, &db_path, false).is_none());

        // Ollama backend with unreachable port exercises ensure_model failure in both verbose/quiet modes.
        let ollama_cfg = AppConfig {
            llm: Some(LlmSection {
                backend: Some("ollama".to_string()),
                base_url: Some("http://127.0.0.1:1".to_string()),
                model: Some("tiny".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(resolve_and_build_mcp_llm(&ollama_cfg, &kw_tier, &db_path, true).is_none());
        assert!(resolve_and_build_mcp_llm(&ollama_cfg, &kw_tier, &db_path, false).is_none());

        // refresh_llm_model_surface updates only `.llm`.
        let cur = default_cfg.resolve_models();
        let refreshed = refresh_llm_model_surface(&cur, &openai_cfg);
        assert_eq!(refreshed.llm.model, "local-gpt");
    }

    #[tokio::test]
    async fn reload_http_llm_with_config_and_default_outcome_builder_cover_all_arms() {
        let cfg = AppConfig::default();
        let models = Swappable::new(cfg.resolve_models());
        let llm = SwappableLlm::new(None);
        let path = Path::new(":memory:");

        // Default trait build_with_outcome: Ready and IntentionallyDisabled
        let b_ready = DefaultOutcomeBuilder(true);
        assert!(matches!(
            b_ready
                .build_with_outcome(FeatureTier::Smart, &cfg, path)
                .await,
            LlmBuildOutcome::Ready(_)
        ));
        let b_none = DefaultOutcomeBuilder(false);
        assert!(matches!(
            b_none
                .build_with_outcome(FeatureTier::Smart, &cfg, path)
                .await,
            LlmBuildOutcome::IntentionallyDisabled
        ));

        // 1. TransientFailure when already None -> stays None
        reload_http_llm_with_config(
            &cfg,
            &llm,
            &models,
            FeatureTier::Smart,
            path,
            &StubBuilder { mode: "transient" },
        )
        .await;
        assert!(llm.is_none());

        // 2. Ready -> swaps in client
        reload_http_llm_with_config(
            &cfg,
            &llm,
            &models,
            FeatureTier::Smart,
            path,
            &StubBuilder { mode: "ready" },
        )
        .await;
        assert!(!llm.is_none());

        // 3. TransientFailure while live -> keeps live client
        reload_http_llm_with_config(
            &cfg,
            &llm,
            &models,
            FeatureTier::Smart,
            path,
            &StubBuilder { mode: "transient" },
        )
        .await;
        assert!(!llm.is_none());

        // 4. IntentionallyDisabled -> swaps to None
        reload_http_llm_with_config(
            &cfg,
            &llm,
            &models,
            FeatureTier::Smart,
            path,
            &StubBuilder { mode: "disabled" },
        )
        .await;
        assert!(llm.is_none());
    }
}
