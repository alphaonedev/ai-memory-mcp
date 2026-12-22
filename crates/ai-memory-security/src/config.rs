// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
// Existing public submodules (preserved verbatim).
pub mod admin_ids;
pub mod config_keys;
pub mod deprecated_keys;
pub mod shape;
pub mod unknown_keys;
pub use shape::{
    AtRestPolicy, DeploymentSection, DeploymentShape, Requirement, ShapeBootReport, ShapeDerived,
    StorageBackend,
};
mod auto_tag_endpoint;
mod default_config_write;
mod inference_endpoint_transit;
// Private Wave-2 P3B submodules (strict DAG; zero new pub mod).
mod agent_sections;
mod app_config;
mod app_config_resolvers;
mod backend_models;
mod capabilities_core;
mod capabilities_schema;
mod capabilities_subsystems;
mod compliance_identity;
mod embedding_model;
mod env_consts;
mod legacy_warnings;
mod loader_helpers;
mod path_resolution;
mod permissions_state;
mod resolve_inference;
mod resolve_runtime;
mod resolved_inference;
mod resolved_storage_limits;
mod runtime_modes;
mod sections;
mod tier_types;
mod ttl_scoring;

#[cfg(feature = "sal")]
use crate::models::config_section_types::PoolConfig;
use crate::models::config_section_types::{HookEnforceMode, HookEvent, RerankerScoreFloor};
pub use agent_sections::*;
pub use app_config::AppConfig;
pub use backend_models::*;
pub use capabilities_core::*;
pub use capabilities_schema::*;
pub use capabilities_subsystems::*;
pub use compliance_identity::*;
pub use embedding_model::*;
pub use env_consts::*;
pub use legacy_warnings::reading_config_context;
use path_resolution::config_boot_warnings_suppressed;
pub use path_resolution::suppress_config_boot_warnings;
pub use permissions_state::*;
pub use resolved_inference::*;
pub use resolved_storage_limits::*;
pub use runtime_modes::{
    AgeProjectionMode, ENV_REFLECT_DECORRELATION_QUORUM_N, HttpIdentityMode, LogSink,
    PermissionsMode, REFLECT_DECORRELATION_ADVISORY_NOTICE, ReflectDecorrelationMode,
    active_hooks_hmac_secret, active_max_decompressed_bytes, age_projection_mode,
    allow_loopback_webhooks, append_only_enabled, compaction_enabled,
    consolidate_tombstone_sources_enabled, http_attested_identity_mode, lineage_dag_enabled,
    reflect_decorrelation_dominance_threshold, reflect_decorrelation_mode,
    reflect_decorrelation_quorum_n, resolve_log_sink, set_active_hooks_hmac_secret,
    set_active_max_decompressed_bytes, set_age_projection_mode, set_allow_loopback_webhooks,
    set_append_only, set_compaction_enabled, set_consolidate_tombstone_sources, set_lineage_dag,
    warn_reflect_decorrelation_default_once,
};
pub use sections::*;
pub use tier_types::*;
pub use ttl_scoring::*;
/// The `AI_MEMORY_NO_CONFIG` escape hatch (#3167).
///
/// The documented contract (`docs/ADMIN_GUIDE.md`, `docs/CLI_REFERENCE.md`)
/// is "set to `1` to skip config file loading". The pre-#3167 sites tested
/// `std::env::var(..).is_ok()` — mere PRESENCE — so an empty placeholder
/// export in a compose/unit file (`AI_MEMORY_NO_CONFIG=`) or an explicit
/// opt-OUT (`=0`) silently reverted every config-backed knob (including
/// `db`, see #3166) to compiled defaults, while a non-UTF-8 value had the
/// inverse effect (`var()` returned `Err`, so the config LOADED).
///
/// This resolves the var through the substrate-wide truthy grammar
/// (`1`/`true`/`yes`/`on`, trimmed, case-insensitive) shared by every other
/// `AI_MEMORY_*` boolean knob, and WARNs ONCE to stderr when the variable is
/// present but not truthy so an operator who meant to skip the config learns
/// that they did not.
#[must_use]
pub fn skip_config() -> bool {
    // `var_os` first so a non-UTF-8 value is treated as PRESENT (the
    // pre-#3167 `var()` path silently classified it as absent).
    let Some(raw) = std::env::var_os("AI_MEMORY_NO_CONFIG") else {
        return false;
    };
    let as_str = raw.to_str();
    if as_str.is_some_and(crate::security_profile::is_truthy) {
        return true;
    }
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        eprintln!(
            "ai-memory: AI_MEMORY_NO_CONFIG is set to {} — that is NOT one of \
             `1`/`true`/`yes`/`on`, so the config file IS being loaded (#3167). \
             Set AI_MEMORY_NO_CONFIG=1 to actually skip it, or unset the variable.",
            as_str.map_or_else(|| "a non-UTF-8 value".to_string(), |v| format!("`{v}`"))
        );
    });
    false
}

impl AppConfig {
    /// Returns the config file path: `<platform-config-dir>/ai-memory/config.toml`
    /// (`$XDG_CONFIG_HOME/ai-memory/config.toml` when `XDG_CONFIG_HOME` is set,
    /// else `$HOME/.config/ai-memory/config.toml` on Linux).
    ///
    /// #3002 — resolves through [`dirs::config_dir`], the SAME platform-config
    /// resolver the identity key dir (`src/identity/keypair.rs`) and the hooks
    /// resolver (`src/hooks/config.rs`) use. The pre-fix `$HOME/.config`
    /// hardcode ignored `XDG_CONFIG_HOME`, so on any host that set it (containers
    /// / Nix / systemd-user / multi-tenant) `config.toml` loaded from one root
    /// while the identity signing keys were looked for under another — a
    /// certified daemon could boot "continuing unsigned" because it never found
    /// the keys the config told it to use.
    /// # Migration safety (#3002 + #3166)
    ///
    /// The #3002 move from the hardcoded `$HOME/.config` to
    /// [`dirs::config_dir`] CHANGES where an existing deployment's config is
    /// looked for whenever `XDG_CONFIG_HOME` is set to something other than
    /// `~/.config`. Left unguarded that is a data-integrity regression, not a
    /// tidy-up: the XDG path would simply not exist, which is the documented
    /// "no config file" arm, so the daemon would boot on compiled defaults —
    /// resolving `db` to the RELATIVE `ai-memory.db` in `$PWD` and reverting
    /// `[storage].append_only` / `[governance].require_operator_pubkey` /
    /// `[[permissions.rules]]`. That is the exact corpus split-brain #3166
    /// exists to prevent, and the #3166 boot refusal would NOT catch it
    /// (a missing file is not an error).
    ///
    /// So the resolution is: prefer the XDG-correct path, but when it does
    /// NOT exist and the legacy `$HOME/.config/ai-memory/config.toml` DOES,
    /// keep honouring the legacy file and WARN once telling the operator to
    /// move it. New installs land at the XDG path (it is what is returned
    /// when neither exists, so `write_default_if_missing` creates it there).
    ///
    /// # `AI_MEMORY_NO_CONFIG` (#3603)
    ///
    /// Under a truthy [`skip_config`] no config file is consulted, so the
    /// config-path WARNs (legacy root, shadowed / Library-only macOS config)
    /// describe a choice nobody is making and are NOT emitted. The path is
    /// still resolved and returned for the callers that name it (doctor's
    /// `config_path` fact, `ai-memory config check|migrate`,
    /// `write_default_if_missing`).
    pub fn config_path() -> Option<PathBuf> {
        loader_helpers::config_path_inner(skip_config())
    }

    /// Load config from disk. Returns `AppConfig::default()` if file is missing.
    /// Set `AI_MEMORY_NO_CONFIG=1` to skip config loading (used by integration tests).
    ///
    /// LENIENT by construction: a parse / secret-validation failure falls back
    /// to compiled defaults. #3166 makes that fallback LOUD (an unreadable
    /// file is no longer indistinguishable from an absent one) but does not
    /// make it fatal, because this entry point is now reserved for callers
    /// that must keep working ON a broken config:
    ///
    /// * `ai-memory doctor` — the tool an operator reaches for precisely
    ///   BECAUSE the config is broken; it reports the breakage in its own
    ///   `Configuration` section rather than refusing to run.
    /// * the in-process `[llm]` re-resolvers (`cli::curator`,
    ///   `cli::commands::atomise`), which run only AFTER
    ///   [`Self::load_for_boot`] has already vetted the same file in `main`.
    ///
    /// EVERY boot path MUST use [`Self::load_for_boot`] instead: resolving a
    /// malformed config to defaults there silently repoints `db` at the
    /// relative `ai-memory.db` in `$PWD` (corpus split-brain) and reverts
    /// `append_only` / `require_operator_pubkey` / `[permissions.rules]`.
    pub fn load() -> Self {
        if skip_config() {
            return Self::default();
        }
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        Self::load_from(&path)
    }

    /// #3166 — FAIL-CLOSED boot resolution of the on-disk config.
    ///
    /// The one entry point a daemon / CLI boot may use. It differs from
    /// [`Self::load`] in exactly one way: anything that would make the
    /// resolved config DIFFERENT from what the operator wrote is returned as
    /// an error instead of being flattened into [`Self::default`]. The
    /// documented "no config file -> compiled defaults" contract is preserved
    /// verbatim (`ErrorKind::NotFound` only), as is the
    /// `AI_MEMORY_NO_CONFIG=1` test escape hatch.
    ///
    /// # Errors
    ///
    /// Returns an error when the config file exists but cannot be read
    /// (`EACCES`, `EIO`, a dangling symlink target, a directory in its
    /// place), when the TOML fails to parse, or when the secret-handling
    /// validation rejects it. The caller is expected to refuse the boot and
    /// exit [`EX_CONFIG`] — never to continue on compiled defaults.
    pub fn load_for_boot() -> anyhow::Result<Self> {
        if skip_config() {
            return Ok(Self::default());
        }
        let Some(path) = Self::config_path() else {
            // No `$HOME` => no config file was ever nominated, so there is
            // no operator intent to diverge from. Same arm as a missing file.
            return Ok(Self::default());
        };
        Self::try_load_from_optional(&path)
    }

    /// [`Self::try_load_from`] with the documented "a MISSING file means
    /// compiled defaults" arm (#3166).
    ///
    /// `try_load_from` treats every `read_to_string` failure as an error
    /// because its #2166 hot-swap callers only ever call it for a file they
    /// just stat'd. Boot must distinguish the two: `ENOENT` is the ordinary
    /// "operator has no config.toml" case, while `EACCES`/`EIO`/`EISDIR`
    /// means a config the operator DOES have is being silently ignored.
    ///
    /// # Errors
    ///
    /// Returns an error for any read failure other than
    /// [`std::io::ErrorKind::NotFound`], and for any parse / secret-handling
    /// validation failure.
    pub fn try_load_from_optional(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(contents) => Self::from_toml_contents(path, &contents),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(anyhow::Error::new(e).context(reading_config_context(path))),
        }
    }

    /// Load config from a specific path.
    pub fn load_from(path: &Path) -> Self {
        loader_helpers::load_from_inner(path, Self::validate_secret_handling, |cfg| {
            cfg.warn_legacy_schema_drift(path)
        })
    }

    /// Validate-before-swap sibling of [`Self::load`] (#2166).
    ///
    /// Unlike [`Self::load`] / [`Self::load_from`], which SWALLOW a parse
    /// or secret-validation error and fall back to [`Self::default`], this
    /// PROPAGATES the error so a live-reload caller (`SIGHUP` on the HTTP
    /// daemon; the between-request config-mtime check on the MCP stdio
    /// loop) never swaps a typo'd config's compiled-default model in over a
    /// working client. On error the caller KEEPS the current client and
    /// logs a loud WARN.
    ///
    /// # Errors
    ///
    /// Returns an error when `AI_MEMORY_NO_CONFIG` is set (config loading
    /// is disabled), the config path cannot be resolved, the file cannot
    /// be read, the TOML fails to parse, or the secret-handling validation
    /// (`[llm].api_key` inline-literal rejection, etc.) fails.
    pub fn try_load() -> anyhow::Result<Self> {
        if skip_config() {
            anyhow::bail!("AI_MEMORY_NO_CONFIG is set — config loading disabled");
        }
        let path = Self::config_path()
            .ok_or_else(|| anyhow::anyhow!("could not resolve config path (HOME unset)"))?;
        Self::try_load_from(&path)
    }

    /// Path-explicit sibling of [`Self::try_load`] / [`Self::load_from`]
    /// that PROPAGATES parse/validation errors instead of swallowing them
    /// (#2166). See [`Self::try_load`] for the rationale.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be read, the TOML fails to
    /// parse, or `validate_secret_handling` rejects the resolved config.
    pub fn try_load_from(path: &Path) -> anyhow::Result<Self> {
        use anyhow::Context as _;
        let contents =
            std::fs::read_to_string(path).with_context(|| reading_config_context(path))?;
        Self::from_toml_contents(path, &contents)
    }

    /// #3277 / #3197 — never interpolate `toml::de::Error` into logs.
    /// toml 0.8 renders the offending source line with a caret; that
    /// line may carry `api_key`. Report path + 1-based line only.
    fn toml_parse_error_redacted(path: &Path, contents: &str, err: &toml::de::Error) -> String {
        loader_helpers::toml_parse_error_redacted_inner(path, contents, err)
    }

    /// The shared PROPAGATING parse+validate tail of [`Self::try_load_from`]
    /// and [`Self::try_load_from_optional`] (#3166): unknown-key WARN, TOML
    /// parse, secret-handling validation, legacy-drift WARN.
    ///
    /// # Errors
    ///
    /// Returns an error when the TOML fails to parse or the secret-handling
    /// validation rejects the resolved config.
    fn from_toml_contents(path: &Path, contents: &str) -> anyhow::Result<Self> {
        // #3715 — unknown keys REFUSE the load (every nesting level). The
        // repair tools (`config check`, `config migrate`,
        // `governance migrate-to-permissions`) parse through `toml::Value`
        // and never cross this funnel, so the refused state is repairable.
        // #3715 item 3 — the deprecation lifecycle runs FIRST: a removed key
        // is refused by name with its replacement, never as "unknown".
        Self::enforce_deprecated_keys(path, contents)?;
        Self::refuse_unknown_keys(path, contents)?;
        Self::from_toml_contents_unchecked(path, contents)
    }

    /// #3715 item 3 — consult [`deprecated_keys::DEPRECATED_KEYS`] for the
    /// running release: removed keys REFUSE (naming the replacement),
    /// deprecated-but-accepted keys WARN once per process and still apply.
    ///
    /// # Errors
    /// The document carries a key whose scheduled removal release the
    /// running version has reached.
    fn enforce_deprecated_keys(path: &Path, contents: &str) -> anyhow::Result<()> {
        loader_helpers::enforce_deprecated_keys_inner(path, contents)
    }

    /// #3715 / the #2445 disposition — the EGRESS loader. `backup` / `export`
    /// take the operator's durable text OUT; a guard whose observable effect
    /// is "you may not back up your data" would invert the North Star it
    /// serves, so for those verbs an unknown key is a loud WARN and the
    /// config is loaded with serde's ignore-unknown semantics (every KNOWN
    /// key, including `db`, still applies — falling back to compiled
    /// defaults would back up the WRONG database). Nothing that WRITES or
    /// SERVES uses this arm. Returns the WARN text alongside the config so
    /// the caller prints it; a missing file is compiled defaults as in
    /// [`Self::try_load_from_optional`].
    ///
    /// # Errors
    ///
    /// Same as [`Self::try_load_from_optional`] except that unknown keys do
    /// not refuse.
    pub fn try_load_from_optional_for_egress(
        path: &Path,
    ) -> anyhow::Result<(Self, Option<String>)> {
        match std::fs::read_to_string(path) {
            Ok(contents) => {
                let warn = Self::refuse_unknown_keys(path, &contents)
                    .err()
                    .map(|e| e.to_string());
                Ok((Self::from_toml_contents_unchecked(path, &contents)?, warn))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((Self::default(), None)),
            Err(e) => Err(anyhow::Error::new(e).context(reading_config_context(path))),
        }
    }

    /// The parse + secret-handling tail shared by the boot loader and the
    /// egress loader. NEVER call this from a boot path directly — the
    /// unknown-key refusal lives in [`Self::from_toml_contents`].
    fn from_toml_contents_unchecked(path: &Path, contents: &str) -> anyhow::Result<Self> {
        // #3277 / #3197 — toml 0.8 Display echoes the offending source
        // line (caret-underlined). A malformed `api_key = "…"` therefore
        // lands in stderr/journald if we chain the toml error through
        // anyhow (`{e:#}` in `main`). Map to a line-number-only message
        // and drop the toml error so it cannot reappear as `Error::source`.
        let cfg: Self = match toml::from_str(contents) {
            Ok(cfg) => cfg,
            Err(e) => anyhow::bail!("{}", Self::toml_parse_error_redacted(path, contents, &e)),
        };
        cfg.validate_secret_handling()
            .map_err(|reason| anyhow::anyhow!("config rejected ({}): {reason}", path.display()))?;
        eprintln!("ai-memory: loaded config from {}", path.display());
        cfg.warn_legacy_schema_drift(path);
        cfg.warn_ignored_auto_tag_endpoint_keys(path); // #3808
        Ok(cfg)
    }

    /// v0.7.x (#1146) — emit a one-shot WARN to stderr when the loaded
    /// config carries legacy v1 flat fields under a v2 schema version.
    ///
    /// One posture WARN (the legacy-only shape is covered per key by
    /// `enforce_deprecated_keys`, #3715 — replacement and removal state,
    /// one line each):
    ///
    /// - **Drift** (`schema_version >= 2` AND any legacy field set):
    ///   operator has migrated but left legacy fields in place. The
    ///   sectioned value WINS where it is set, but the legacy field is
    ///   still the lowest-precedence FALLBACK for any key the sections
    ///   leave unset — it is not inert, which is exactly how #3385
    ///   turned a stale flat `archive_on_gc` into a live data-loss
    ///   hazard. Point them at `ai-memory config migrate`.
    ///
    /// The WARN is gated by [`std::sync::Once`] so re-loading the
    /// config in the same process (e.g. tests that call
    /// [`AppConfig::load_from`] in a loop) does not spam stderr.
    ///
    /// DOC-6 (FX-C4-batch2, 2026-05-26): the v2 sectioned schema
    /// resolution path intentionally reads the legacy fields to
    /// emit the warn — the `#[allow(deprecated)]` is scoped here
    /// so the WARN site (the only thing that legitimately TOUCHES
    /// the legacy fields post-#1146) doesn't cascade pedantic
    /// errors. External consumers writing `let cfg: AppConfig =
    /// ...; cfg.llm_model` still get the compile-time deprecation
    /// warning.
    #[allow(deprecated)]
    fn warn_legacy_schema_drift(&self, path: &Path) {
        loader_helpers::warn_legacy_schema_drift_inner(
            self.ollama_url.as_deref(),
            self.embed_url.as_deref(),
            self.embedding_model.as_deref(),
            self.llm_model.as_deref(),
            self.auto_tag_model.as_deref(),
            self.cross_encoder,
            self.default_namespace.as_deref(),
            self.max_memory_mb,
            self.archive_on_gc,
            self.archive_max_days,
            self.schema_version,
            path,
        )
    }

    /// v0.7.x (#1146) — validate secret-handling discipline in the
    /// `[llm]` (and `[llm.auto_tag]`) sections after parse. Three
    /// rejections fire at load time so misconfigurations are loud
    /// rather than silent:
    ///
    /// 1. Inline `api_key = "<literal>"` in `[llm]`. Operators MUST
    ///    use `api_key_env = "<ENV_VAR_NAME>"` or `api_key_file =
    ///    "/path/to/key"` instead. Closes the v0.6.x posture where
    ///    inline secrets in `~/.config/ai-memory/config.toml` were
    ///    silently accepted even though the file is typically
    ///    world-readable.
    ///
    /// 2. Both `api_key_env` and `api_key_file` set on `[llm]`.
    ///    Mutually exclusive — operator must pick one.
    ///
    /// 3. Both `api_key_env` and `api_key_file` set on
    ///    `[llm.auto_tag]`. Same mutex.
    ///
    /// 4. (#1598) Inline `api_key = "<literal>"` in `[embeddings]` —
    ///    same posture as rejection 1.
    ///
    /// 5. (#1598) Both `api_key_env` and `api_key_file` set on
    ///    `[embeddings]`. Same mutex as rejection 2.
    ///
    /// On any rejection, [`Self::load_from`] surfaces the message to
    /// stderr and falls back to [`Self::default`] so the daemon boots
    /// without the misconfigured secret rather than refusing to start
    /// entirely.
    pub fn validate_secret_handling(&self) -> Result<(), String> {
        loader_helpers::validate_secret_handling_inner(self.llm.as_ref(), self.embeddings.as_ref())
            .map_err(|e| e.to_string())?;
        self.validate_inference_endpoint_transit()
            .map_err(|e| e.to_string())
    }

    /// #3715 — refuse a config document that carries a key `AppConfig`
    /// would silently drop, at ANY nesting level. Replaces the v0.7.0 L1
    /// `warn_unknown_top_level_keys` (top level only, WARN only): a typo
    /// or a stale section (`[memory]`, `[autonomous]`, `[federation]`,
    /// `[[governance.policy]]`) used to neutralise an operator's intent
    /// with nothing louder than a `tracing::warn!` nobody had a
    /// subscriber for.
    ///
    /// Malformed TOML is deliberately NOT an error here — the
    /// strongly-typed parse in the caller owns that message (redacted,
    /// #3277 / #3197).
    ///
    /// # Errors
    /// Returns the full refusal text (every unknown path, the nearest
    /// accepted sibling, and the exact repair command) when at least one
    /// unknown key is present.
    fn refuse_unknown_keys(path: &Path, contents: &str) -> anyhow::Result<()> {
        loader_helpers::refuse_unknown_keys_inner(path, contents)
    }

    /// Write a default config file if one doesn't exist yet (#9620).
    ///
    /// No config path resolvable is `Ok(())`. A regular file already present
    /// is left byte for byte alone; a non-regular entry is refused (see
    /// [`Self::write_default_at`]). Any other failure is returned so the caller can
    /// name the path (rust-1-98 ERRORS-19); the caller decides which commands
    /// write at all (`writes_default_config` in `src/main.rs`).
    ///
    /// # Errors
    /// The I/O error from creating the config directory or the file.
    pub fn write_default_if_missing() -> std::io::Result<()> {
        loader_helpers::write_default_if_missing_inner(Self::config_path())
    }

    /// Create `path` with the default template, or leave it as it was
    /// (#9620). A regular file already there is kept byte for byte; any other
    /// entry (symlink, directory, FIFO, ...) is refused with one named
    /// `AlreadyExists` error and left unchanged. A missing path is filled
    /// through a synced temp file in the same directory published with
    /// `hard_link`, so the path never holds a partial file. Detail:
    /// `src/config/default_config_write.rs`.
    ///
    /// # Errors
    /// The I/O error from creating the parent directory, examining the path,
    /// creating, filling or publishing the temp file, or removing it; the
    /// named refusal for a non-regular entry at the path.
    pub fn write_default_at(path: &std::path::Path) -> std::io::Result<()> {
        loader_helpers::write_default_at_inner(path)
    }
}

// Test-only process-global env serializer (issue #1998)
/// The ONE canonical process-global mutex serialising every test in this
/// crate that mutates a process-global `AI_MEMORY_*` / `HOME` env var.
///
/// Env mutation is process-global, so two tests touching the same key under
/// the default multi-threaded runner (`cargo test`) race non-deterministically
/// (issue #1998). Before this existed, `config::tests`,
/// `recall_purity_flag_tests`, and `cli::commands::config::tests` each guarded
/// `HOME` with a *different* module-local mutex — so a `cli::commands::config`
/// test could restore `HOME` to the real value mid-critical-section of a
/// `config::tests` scenario, which then read the operator's real
/// `~/.config/ai-memory/config.toml`. All three modules now funnel through this
/// single lock so the guarantee is a genuine process-wide critical section, not
/// a per-module one.
///
/// Poison-OK (rust-skills `err-no-unwrap-prod`): a scenario that panics while
/// holding the guard still hands the next caller a usable lock, so one failing
/// test does not cascade. Callers bind the returned guard to a
/// `let _guard = ...` local (test-fixture-raii) — never `let _ = ...`, which
/// would drop it immediately and defeat the serialization.
///
/// #3523: this function no longer OWNS the mutex — it acquires
/// [`test_env_mutex`], the crate's single process-env `Mutex<()>`, which
/// `crate::test_support::env_lock()` now acquires too. Before #3523 the two
/// were INDEPENDENT `OnceLock<Mutex<()>>` statics over the same
/// process-global writes, so a `log_paths` / `encryption` test holding
/// `test_support::env_lock()` and a `config` / `reranker` / `egress` test
/// holding this one ran at literally the same instant — the identical
/// per-module-mutex defect $HOME already suffered three times
/// (#1998 -> #2115 -> #2127). `tests/env_lock_singleton_gate_3523.rs` pins
/// the singleton structurally; `test_support::tests` pins it by OBSERVATION
/// (hold one wrapper, a probe thread must fail to acquire the other).
#[cfg(any(test, feature = "test-support"))]
pub fn test_env_lock() -> std::sync::MutexGuard<'static, ()> {
    test_env_mutex()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
/// The ONE process-env `Mutex<()>` in this crate (#3523).
///
/// Exposed as the raw mutex (not just a guard) so the singleton can be
/// proven by OBSERVATION rather than only by reading the source: a test may
/// hold one wrapper and `try_lock()` this from a probe thread, which must
/// fail. Two independent mutexes would let the probe succeed.
///
/// Poison-OK is the CALLER's job (`test_env_lock` recovers via
/// `PoisonError::into_inner`): one panicking scenario must not wedge every
/// other env-mutating test.
#[cfg(any(test, feature = "test-support"))]
pub fn test_env_mutex() -> &'static std::sync::Mutex<()> {
    use std::sync::{Mutex, OnceLock};
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| {
        // #9509: pin the pristine HOME before any lock holder can change it.
        let _ = crate::test_support::pristine_home_env();
        Mutex::new(())
    })
}
/// The env-isolation child-spawn helpers live in `test_support` so this file
/// stays under its QUAL-10 ceiling (#2967 r5); callers keep this path.
#[cfg(any(test, feature = "test-support"))]
pub use crate::test_support::run_env_isolated_child_or_spawn;
#[cfg(test)]
impl AppConfig {
    /// v1.0.0 R9 (#1960) — whether the resolved [`Self::resolve_capabilities_enabled`]
    /// came from the compiled default.
    fn capabilities_enabled_is_compiled_default(&self) -> bool {
        resolve_runtime::capabilities_enabled_is_compiled_default_inner(self.capabilities.as_ref())
    }
}
#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    fn env_var_lock() -> std::sync::MutexGuard<'static, ()> {
        super::test_env_lock()
    }

    #[test]
    #[cfg(unix)]
    fn resolve_llm_1146_api_key_file_rejects_lax_perms() {
        use std::os::unix::fs::PermissionsExt;
        let _g = env_var_lock();
        super::sections_tests::scrub_llm_env();
        // Tempdir under .local-runs (project HARD rule: no /tmp).
        let base = crate::workspace_paths::workspace_local_runs()
            .join(format!("test-1146-perms-{}", super::env_consts::test_pid()));
        std::fs::create_dir_all(&base).unwrap();
        let key_path = base.join("xai.key");
        std::fs::write(&key_path, "shhh").unwrap();
        // World-readable mode 0644 — must be rejected.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let mut cfg = super::sections_tests::empty_app_config();
        cfg.llm = Some(LlmSection {
            backend: Some("xai".into()),
            api_key_file: Some(key_path.display().to_string()),
            ..LlmSection::default()
        });
        let resolved = cfg.resolve_llm(None, None, None);
        match &resolved.api_key_source {
            KeySource::Error(reason) => {
                assert!(
                    reason.contains("lax permissions") && reason.contains("0400"),
                    "error must name the perm policy"
                );
            }
            other => crate::test_support::key_panic("KeySource::Error(lax perms)", other),
        }
        // Cleanup.
        let _ = std::fs::remove_file(&key_path);
        let _ = std::fs::remove_dir(&base);
    }

    #[test]
    #[cfg(unix)]
    fn resolve_embed_api_key_1598_api_key_file_rejects_lax_perms() {
        use std::os::unix::fs::PermissionsExt;
        let _g = env_var_lock();
        super::sections_tests::scrub_llm_env();
        super::sections_tests::scrub_embed_env();
        let base = crate::workspace_paths::workspace_local_runs().join(format!(
            "test-1598-perms-lax-{}",
            super::env_consts::test_pid()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let key_path = base.join("embed.key");
        std::fs::write(&key_path, "leaky-embed-key\n").unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let mut cfg = super::sections_tests::empty_app_config();
        cfg.embeddings = Some(EmbeddingsSection {
            backend: Some("openai-compatible".into()),
            api_key_file: Some(key_path.display().to_string()),
            ..EmbeddingsSection::default()
        });
        let resolved = cfg.resolve_embeddings();
        assert!(
            resolved.api_key().is_none(),
            "lax-perm file must be refused"
        );
        match &resolved.key_source {
            KeySource::Error(reason) => {
                assert!(
                    reason.contains("[embeddings].api_key_file") && reason.contains("lax"),
                    "error must attribute the embeddings field"
                );
            }
            other => crate::test_support::key_panic("KeySource::Error", other),
        }

        let _ = std::fs::remove_file(&key_path);
        let _ = std::fs::remove_dir(&base);
    }
}
#[cfg(any(test, feature = "test-support"))]
pub use runtime_modes::lineage_flags_snapshot;
#[cfg(test)]
mod caps_and_tiers_tests;
#[cfg(test)]
mod core_tests;
#[cfg(test)]
mod macos_and_boot_tests;
#[cfg(test)]
mod paths_tests;
#[cfg(test)]
mod recall_purity_tests;
#[cfg(test)]
mod resolve_embed_tests;
#[cfg(test)]
mod resolve_llm_tests;
#[cfg(test)]
mod sections_tests;
