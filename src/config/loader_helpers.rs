// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::backend_models::expand_tilde;
use super::compliance_identity::{IdentityConfig, McpConfig};
use super::default_config_write;
use super::deprecated_keys;
use super::env_consts::{ConfigSource, DEFAULT_ARCHIVE_ON_GC};
use super::legacy_warnings::warn_deprecated_flat_archive_on_gc;
use super::path_resolution::{
    ConfigPathWarning, config_path_choice, warn_legacy_config_root_once,
    warn_macos_library_config_only_once, warn_macos_library_config_shadowed_once,
};
use super::sections::{EmbeddingsSection, LlmSection, StorageSection};
use super::unknown_keys;
use std::path::{Path, PathBuf};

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
pub(super) fn config_path_inner(skip: bool) -> Option<PathBuf> {
    let choice = config_path_choice(dirs::config_dir(), std::env::var_os("HOME"), skip)?;
    match &choice.warning {
        ConfigPathWarning::None => {}
        ConfigPathWarning::LegacyXdg { legacy, xdg } => {
            warn_legacy_config_root_once(legacy, xdg);
        }
        ConfigPathWarning::MacosLibraryShadowed {
            documented,
            library,
        } => {
            warn_macos_library_config_shadowed_once(documented, library);
        }
        ConfigPathWarning::MacosLibraryOnly {
            documented,
            library,
        } => {
            warn_macos_library_config_only_once(documented, library);
        }
    }
    Some(choice.path)
}

/// Load config from a specific path.
pub(super) fn load_from_inner<T: serde::de::DeserializeOwned + Default>(
    path: &Path,
    validate: impl FnOnce(&T) -> Result<(), String>,
    on_loaded: impl FnOnce(&T),
) -> T {
    match std::fs::read_to_string(path) {
        Ok(contents) => {
            // L1 fix (v0.7.0): warn on unknown top-level keys.
            // `serde(deny_unknown_fields)` would be a breaking change for
            // operators carrying forward-compat config snippets, so we
            // instead parse the document twice: once as a generic
            // `toml::Value` to enumerate every top-level key, and once
            // into `AppConfig` as before. Any top-level key that is not
            // part of the expected `AppConfig` field set is reported via
            // `tracing::warn!` and otherwise silently ignored — load
            // continues to succeed so a typo or stale Plan C section
            // (`[memory]`, `[autonomous]`, `[governance]`, `[federation]`)
            // can no longer silently neutralise an operator's intent.
            // #3715 — unknown keys REFUSE (see `from_toml_contents`);
            // this fail-open loader takes its existing parse-failure
            // arm (compiled defaults) rather than a silent load.
            if let Err(reason) = refuse_unknown_keys_inner(path, &contents) {
                eprintln!("ai-memory: {reason}");
                return T::default();
            }
            match toml::from_str::<T>(&contents) {
                Ok(cfg) => match validate(&cfg) {
                    Ok(()) => {
                        eprintln!("ai-memory: loaded config from {}", path.display());
                        on_loaded(&cfg);
                        cfg
                    }
                    Err(reason) => {
                        eprintln!(
                            "ai-memory: config rejected ({}): {}\n\
                             ai-memory: falling back to default config — \
                             fix the issue and restart. \
                             See https://github.com/alphaonedev/ai-memory-mcp/issues/1146",
                            path.display(),
                            reason
                        );
                        T::default()
                    }
                },
                Err(e) => {
                    eprintln!(
                        "ai-memory: {}",
                        toml_parse_error_redacted_inner(path, &contents, &e)
                    );
                    T::default()
                }
            }
        }
        // #3166 — a MISSING config file is the documented "fall back to
        // compiled defaults" contract. Every OTHER io error (EACCES on a
        // root-owned config, EIO on a failing disk, EISDIR) means the
        // operator HAS a config that is being ignored; discarding the
        // `ErrorKind` made the two indistinguishable and silent. Boot
        // callers get this as a hard error via `try_load_from_optional`;
        // the lenient callers at least get told.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => T::default(),
        Err(e) => {
            eprintln!(
                "ai-memory: config UNREADABLE ({}): {e}\n\
                 ai-memory: continuing on COMPILED DEFAULTS — every config-backed \
                 setting (including `db`) is being ignored. Fix the file permissions \
                 and restart. See \
                 https://github.com/alphaonedev/ai-memory-mcp/issues/3166",
                path.display()
            );
            T::default()
        }
    }
}

/// #3277 / #3197 — never interpolate `toml::de::Error` into logs.
/// toml 0.8 renders the offending source line with a caret; that
/// line may carry `api_key`. Report path + 1-based line only.
pub(super) fn toml_parse_error_redacted_inner(
    path: &Path,
    contents: &str,
    err: &toml::de::Error,
) -> String {
    let line = err.span().map(|span| {
        let start = span.start.min(contents.len());
        contents.as_bytes()[..start]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            .saturating_add(1)
    });
    match line {
        Some(n) => format!(
            "config parse error at {path}:{n} (offending source line omitted — may contain secrets; #3277)",
            path = path.display()
        ),
        None => format!(
            "config parse error at {path} (offending source omitted — may contain secrets; #3277)",
            path = path.display()
        ),
    }
}

/// #3715 item 3 — consult [`deprecated_keys::DEPRECATED_KEYS`] for the
/// running release: removed keys REFUSE (naming the replacement),
/// deprecated-but-accepted keys WARN once per process and still apply.
///
/// # Errors
/// The document carries a key whose scheduled removal release the
/// running version has reached.
pub(super) fn enforce_deprecated_keys_inner(path: &Path, contents: &str) -> anyhow::Result<()> {
    use std::sync::Once;
    static WARN_ONCE: Once = Once::new();
    let Ok(value) = toml::from_str::<toml::Value>(contents) else {
        return Ok(());
    };
    let c = deprecated_keys::classify(&value, deprecated_keys::DEPRECATED_KEYS, crate::PKG_VERSION);
    if !c.removed.is_empty() {
        anyhow::bail!(
            "{}",
            deprecated_keys::refusal_message(path, &c.removed, crate::PKG_VERSION)
        );
    }
    if !c.deprecated.is_empty() {
        WARN_ONCE.call_once(|| {
            for f in &c.deprecated {
                eprintln!("{}", deprecated_keys::warn_line(path, f));
            }
        });
    }
    Ok(())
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
pub(super) fn warn_legacy_schema_drift_inner(
    ollama_url: Option<&str>,
    embed_url: Option<&str>,
    embedding_model: Option<&str>,
    llm_model: Option<&str>,
    auto_tag_model: Option<&str>,
    cross_encoder: Option<bool>,
    default_namespace: Option<&str>,
    max_memory_mb: Option<usize>,
    archive_on_gc: Option<bool>,
    archive_max_days: Option<i64>,
    schema_version: Option<u32>,
    path: &Path,
) {
    use std::sync::Once;
    static WARN_ONCE: Once = Once::new();

    let has_legacy = llm_model.is_some()
        || ollama_url.is_some()
        || embed_url.is_some()
        || embedding_model.is_some()
        || cross_encoder.is_some()
        || default_namespace.is_some()
        || archive_on_gc.is_some()
        || archive_max_days.is_some()
        || max_memory_mb.is_some()
        || auto_tag_model.is_some();

    if !has_legacy {
        return;
    }

    let v2 = matches!(schema_version, Some(v) if v >= 2);

    // #3715 — the per-key deprecation lines (`enforce_deprecated_keys`,
    // one per legacy key: replacement + removal state) already say "this
    // key is deprecated, run `config migrate`" for the legacy-only shape;
    // repeating it here was the same fact in two voices (review G1). The
    // DRIFT arm is kept: it carries the #3385 hazard no per-key line
    // states — under schema_version >= 2 a legacy field is still the
    // FALLBACK for any key the sections leave unset.
    if !v2 {
        return;
    }
    WARN_ONCE.call_once(|| {
        eprintln!(
            "ai-memory: WARN — schema_version = {:?} but legacy v1 fields \
             are still present in {} (llm_model / ollama_url / embed_url / \
             embedding_model / cross_encoder / default_namespace / \
             archive_on_gc / archive_max_days / max_memory_mb / \
             auto_tag_model). Section values in [llm] / [embeddings] / \
             [reranker] / [storage] WIN, but a legacy field is still the \
             FALLBACK for any key the sections leave unset — it is NOT \
             inert (#3385). Run `ai-memory config migrate` to remove them.",
            schema_version,
            path.display(),
        );
    });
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
pub(super) fn validate_secret_handling_inner(
    llm: Option<&LlmSection>,
    embeddings: Option<&EmbeddingsSection>,
) -> Result<(), String> {
    if let Some(llm) = &llm {
        // Rejection 1 — inline api_key literal.
        if llm.api_key.is_some() {
            return Err("inline `api_key = \"<literal>\"` in [llm] is forbidden — \
                 use `api_key_env = \"<ENV_VAR_NAME>\"` to reference a \
                 process env var, or `api_key_file = \"/path/to/key\"` to \
                 reference a file (mode 0400 enforced). Inline secrets in \
                 config.toml (typically world-readable) are a credential \
                 leak."
                .to_string());
        }
        // Rejection 2 — env vs file mutex.
        if llm.api_key_env.is_some() && llm.api_key_file.is_some() {
            return Err("[llm].api_key_env and [llm].api_key_file are mutually \
                 exclusive — set exactly one (or neither, to fall back \
                 to the per-vendor env-var chain)."
                .to_string());
        }
        // Rejection 3 — auto_tag env vs file mutex.
        if let Some(auto_tag) = &llm.auto_tag {
            if auto_tag.api_key_env.is_some() && auto_tag.api_key_file.is_some() {
                return Err("[llm.auto_tag].api_key_env and \
                     [llm.auto_tag].api_key_file are mutually exclusive."
                    .to_string());
            }
        }
    }
    if let Some(embeddings) = &embeddings {
        // #1598 Rejection 4 — inline [embeddings].api_key literal
        // (mirrors the [llm] rejection above).
        if embeddings.api_key.is_some() {
            return Err(
                "inline `api_key = \"<literal>\"` in [embeddings] is forbidden — \
                 use `api_key_env = \"<ENV_VAR_NAME>\"` to reference a \
                 process env var, or `api_key_file = \"/path/to/key\"` to \
                 reference a file (mode 0400 enforced). Inline secrets in \
                 config.toml (typically world-readable) are a credential \
                 leak."
                    .to_string(),
            );
        }
        // #1598 Rejection 5 — [embeddings] env vs file mutex.
        if embeddings.api_key_env.is_some() && embeddings.api_key_file.is_some() {
            return Err(
                "[embeddings].api_key_env and [embeddings].api_key_file are \
                 mutually exclusive — set exactly one (or neither, to fall \
                 back to the per-vendor env-var chain)."
                    .to_string(),
            );
        }
    }
    // #3823 — rejection 6 runs on the facade after this helper.
    Ok(())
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
pub(super) fn refuse_unknown_keys_inner(path: &Path, contents: &str) -> anyhow::Result<()> {
    let Ok(value) = toml::from_str::<toml::Value>(contents) else {
        return Ok(());
    };
    let unknown = unknown_keys::find_unknown_keys(&value);
    if unknown.is_empty() {
        return Ok(());
    }
    anyhow::bail!("{}", unknown_keys::refusal_message(path, &unknown))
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
/// [`crate::daemon_runtime::DEFAULT_DB`].
#[must_use]
pub(super) fn effective_db_explicit_inner(db: Option<&str>, cli_db: Option<&Path>) -> PathBuf {
    if let Some(p) = cli_db {
        return p.to_path_buf();
    }
    db.map_or_else(
        || PathBuf::from(crate::daemon_runtime::DEFAULT_DB),
        |s| expand_tilde(s),
    )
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
pub(super) fn effective_archive_on_gc_inner(
    storage: Option<&StorageSection>,
    archive_on_gc: Option<bool>,
) -> bool {
    let section = storage.and_then(|s| s.archive_on_gc);
    let legacy = archive_on_gc;
    warn_deprecated_flat_archive_on_gc(section, legacy);
    section.or(legacy).unwrap_or(DEFAULT_ARCHIVE_ON_GC)
}

/// #9945 — the archive retention bound as configured: the documented
/// `[storage].archive_max_days` wins over the DEPRECATED flat key (the
/// [`AppConfig::effective_archive_on_gc`] precedence). Before #9945 the
/// serve loops read the flat key alone, so the `[storage]` key was dead.
#[must_use]
#[allow(deprecated)]
pub(super) fn effective_archive_max_days_inner(
    storage: Option<&StorageSection>,
    archive_max_days: Option<i64>,
) -> Option<i64> {
    let section = storage.and_then(|s| s.archive_max_days);
    section.or(archive_max_days)
}

/// #9945 (GA standard 1) — the typed retention bound the maintenance
/// loops purge with. `None` (unset, zero, negative or past
/// [`crate::validate::MAX_DURATION_DAYS`]) disables the purge; a set
/// value that is refused WARNs once, so the operator sees why.
#[must_use]
pub(super) fn archive_retention_inner(
    storage: Option<&StorageSection>,
    archive_max_days: Option<i64>,
) -> Option<crate::validate::RetentionDays> {
    static WARNED: std::sync::Once = std::sync::Once::new();
    let days = effective_archive_max_days_inner(storage, archive_max_days)?;
    crate::validate::RetentionDays::new(days)
        .inspect_err(|_| {
            WARNED.call_once(|| {
                tracing::warn!(
                    "archive purge disabled: archive_max_days = {days} is outside 1..={}",
                    crate::validate::MAX_DURATION_DAYS
                );
            });
        })
        .ok()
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
pub(super) fn archive_on_gc_source_inner(
    storage: Option<&StorageSection>,
    archive_on_gc: Option<bool>,
) -> ConfigSource {
    if storage.and_then(|s| s.archive_on_gc).is_some() {
        ConfigSource::Config
    } else if archive_on_gc.is_some() {
        ConfigSource::Legacy
    } else {
        ConfigSource::CompiledDefault
    }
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
pub(super) fn warn_if_archive_on_gc_disabled_inner(
    storage: Option<&StorageSection>,
    archive_on_gc: Option<bool>,
) {
    if effective_archive_on_gc_inner(storage, archive_on_gc) {
        return;
    }
    static WARN_ONCE: std::sync::Once = std::sync::Once::new();
    WARN_ONCE.call_once(|| {
        tracing::warn!(
            "[storage].archive_on_gc = false: the GC TTL sweep AND memory_forget will \
             PERMANENTLY HARD-DELETE expired/forgotten memories with NO archive and NO \
             rollback. Set archive_on_gc = true (the default) to archive before deletion \
             so memories remain restorable (#1775)."
        );
    });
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
pub(super) fn effective_profile_inner(
    mcp: Option<&McpConfig>,
    cli_or_env: Option<&str>,
) -> Result<crate::profile::Profile, crate::profile::ProfileParseError> {
    let raw = cli_or_env
        .or_else(|| mcp.and_then(|m| m.profile.as_deref()))
        .unwrap_or("core");
    crate::profile::Profile::parse(raw)
}

/// Whether post-store autonomy hooks (`auto_tag` + `detect_contradiction`)
/// fire on every successful `memory_store`. v0.6.0.0.
/// Precedence: `AI_MEMORY_AUTONOMOUS_HOOKS=1` env var (truthy) >
/// config file > default false. `AI_MEMORY_AUTONOMOUS_HOOKS=0` also
/// honored for explicit-off.
pub(super) fn effective_autonomous_hooks_inner(autonomous_hooks: Option<bool>) -> bool {
    if let Ok(v) = std::env::var("AI_MEMORY_AUTONOMOUS_HOOKS") {
        let v = v.trim().to_ascii_lowercase();
        if matches!(v.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
        if matches!(v.as_str(), "0" | "false" | "no" | "off" | "") {
            return false;
        }
    }
    autonomous_hooks.unwrap_or(false)
}

/// Whether to anonymize the default `agent_id` fallback (Task 1.2 #198).
/// Precedence: `AI_MEMORY_ANONYMIZE=1` env var (truthy) > config file > default false.
pub(super) fn effective_anonymize_default_inner(identity: Option<&IdentityConfig>) -> bool {
    let env_val = crate::effective_policy::EffectivePolicy::with_current(|p| {
        p.effective_env("AI_MEMORY_ANONYMIZE").map(str::to_owned)
    })
    .unwrap_or_else(|| std::env::var("AI_MEMORY_ANONYMIZE").ok());
    if let Some(v) = env_val {
        let v = v.trim().to_ascii_lowercase();
        if matches!(v.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
        if matches!(v.as_str(), "0" | "false" | "no" | "off" | "") {
            return false;
        }
    }
    identity.is_some_and(|i| i.anonymize_default)
}

/// Resolve URL for embedding model (falls back to `ollama_url`).
///
/// DOC-6: legacy resolver — kept for v0.7.x backward compat.
#[allow(deprecated)]
pub(super) fn effective_embed_url_inner<'a>(
    embed_url: Option<&'a str>,
    ollama_url: Option<&'a str>,
) -> &'a str {
    embed_url.or(ollama_url).unwrap_or("http://localhost:11434")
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
pub(super) fn write_default_if_missing_inner(path: Option<PathBuf>) -> std::io::Result<()> {
    match path {
        Some(path) => write_default_at_inner(&path),
        None => Ok(()),
    }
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
pub(super) fn write_default_at_inner(path: &std::path::Path) -> std::io::Result<()> {
    default_config_write::write_default_at(path)
}
