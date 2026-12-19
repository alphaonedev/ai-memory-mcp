// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use super::env_consts::{CONFIG_APP_DIR, CONFIG_FILE, LEGACY_CONFIG_DIR};

/// Process-global, boot-time one-way latch for explicit `boot --quiet`
/// advisory suppression.
///
/// Seeded by the binary after CLI parsing and before config resolution. Relaxed
/// ordering is sufficient: this publishes no data and is written/read on the
/// same boot thread before any worker thread exists.
static CONFIG_BOOT_WARN_SUPPRESSED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Suppress config-path boot advisories for an explicitly quiet boot.
///
/// This changes only warning emission; config-path selection is unaffected.
pub fn suppress_config_boot_warnings() {
    CONFIG_BOOT_WARN_SUPPRESSED.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub(in crate::config) fn config_boot_warnings_suppressed() -> bool {
    CONFIG_BOOT_WARN_SUPPRESSED.load(std::sync::atomic::Ordering::Relaxed)
}

/// One-shot stderr WARN for the #3002 legacy-config-root fallback.
///
/// Emitted by [`AppConfig::config_path`] when `XDG_CONFIG_HOME` moves the
/// platform config root but the operator's `config.toml` is still at the
/// pre-#3002 `$HOME/.config/ai-memory/config.toml`. `Once`-gated
/// (CONCURRENCY-16) so a daemon that re-resolves the path on every reload
/// poll does not spam the log. `eprintln!` rather than `tracing::warn!`
/// because this fires during boot, BEFORE file logging is initialised.
pub(super) fn warn_legacy_config_root_once(legacy: &Path, xdg: &Path) {
    if config_boot_warnings_suppressed() {
        return;
    }
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        eprintln!(
            "ai-memory: using the LEGACY config path {} — the platform config \
             root is now {} (XDG_CONFIG_HOME is set), which is also where the \
             identity keys and hooks live (#3002). The legacy file is still \
             honoured so this upgrade cannot silently drop your configuration \
             (#3166); move it to {} to consolidate.",
            legacy.display(),
            xdg.parent().unwrap_or(xdg).display(),
            xdg.display()
        );
    });
}

/// macOS config-path (#3329 sibling) — one-shot stderr WARN when the
/// documented `~/.config/ai-memory/config.toml` is being loaded while a
/// platform (`~/Library/Application Support/ai-memory/config.toml`) config
/// ALSO exists and is therefore SHADOWED. Never silently pick one operator
/// file over another. `Once`-gated (CONCURRENCY-16); `eprintln!` because this
/// fires during boot before file logging is initialised.
pub(super) fn warn_macos_library_config_shadowed_once(documented: &Path, library: &Path) {
    if config_boot_warnings_suppressed() {
        return;
    }
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        eprintln!(
            "ai-memory: loading the DOCUMENTED config {} — a second config exists at the \
             platform path {} and is being IGNORED (macOS resolves config.toml at \
             `~/.config`, matching every doc and the identity-keys split). Delete or merge \
             the shadowed Library file to remove the ambiguity.",
            documented.display(),
            library.display()
        );
    });
}

/// macOS config-path (#3329 sibling) — one-shot stderr WARN when ONLY the
/// platform (`~/Library/Application Support`) config exists: it is honoured (an
/// operator's config is never silently dropped) but the operator is told it
/// sits at the non-documented location and should move it to `~/.config`.
pub(super) fn warn_macos_library_config_only_once(documented: &Path, library: &Path) {
    if config_boot_warnings_suppressed() {
        return;
    }
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        eprintln!(
            "ai-memory: loading config from the macOS platform path {} — the DOCUMENTED \
             location is {} (config.toml resolves at `~/.config` on macOS, matching every \
             doc and the identity-keys split). The Library file is still honoured so nothing \
             is silently dropped; move it to `~/.config/ai-memory/config.toml` to match the docs.",
            library.display(),
            documented.display()
        );
    });
}

/// #3329 sibling — one-shot boot WARN to emit alongside a resolved config path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ConfigPathWarning {
    /// No warning.
    None,
    /// #3002 (Linux/Windows) — the legacy `$HOME/.config` file is being
    /// honoured because the `XDG_CONFIG_HOME` root carries none.
    LegacyXdg { legacy: PathBuf, xdg: PathBuf },
    /// macOS — the documented `~/.config` config is loaded while a Library
    /// config also exists and is shadowed.
    MacosLibraryShadowed {
        documented: PathBuf,
        library: PathBuf,
    },
    /// macOS — only the Library config exists; honoured with a move-me WARN.
    MacosLibraryOnly {
        documented: PathBuf,
        library: PathBuf,
    },
}

/// #3329 sibling — the resolved config path plus the WARN (if any) to emit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ConfigPathChoice {
    pub(super) path: PathBuf,
    pub(super) warning: ConfigPathWarning,
}

/// #3603 — drop the config-path WARN when `AI_MEMORY_NO_CONFIG` is truthy.
///
/// The WARNs report which on-disk config is being LOADED and which is being
/// ignored. Under the escape hatch no config is loaded at all, so reporting a
/// shadowed or legacy file is false and, worse, breaks the quiet-success
/// contract of every child spawned with `AI_MEMORY_NO_CONFIG=1` on a host
/// that happens to carry two config files. The PATH is unchanged: callers
/// that name the file still get the same answer.
pub(super) fn gate_config_path_warning(
    choice: ConfigPathChoice,
    skip_config: bool,
) -> ConfigPathChoice {
    if skip_config {
        ConfigPathChoice {
            warning: ConfigPathWarning::None,
            ..choice
        }
    } else {
        choice
    }
}

/// #3603 — [`AppConfig::config_path`] minus the side effects: resolve from
/// the given platform config dir (`dirs::config_dir()` in production) and
/// `$HOME`, then apply the `AI_MEMORY_NO_CONFIG` gate. The returned
/// `warning` is exactly what `config_path` emits. Takes its inputs as
/// parameters so the gate is testable against a real temp tree without
/// mutating the process environment.
pub(super) fn config_path_choice(
    config_dir: Option<PathBuf>,
    home: Option<std::ffi::OsString>,
    skip_config: bool,
) -> Option<ConfigPathChoice> {
    let platform = config_dir.map(|base| base.join(CONFIG_APP_DIR).join(CONFIG_FILE));
    let dotconfig = home.map(|home| Path::new(&home).join(LEGACY_CONFIG_DIR).join(CONFIG_FILE));
    // #3329 sibling — the platform-parameterised core is unit-tested for
    // BOTH `is_macos` values (macOS resolution can thus be verified on a
    // Linux CI host). See [`resolve_config_path_choice`].
    let choice = resolve_config_path_choice(platform, dotconfig, cfg!(target_os = "macos"), |p| {
        p.exists()
    })?;
    Some(gate_config_path_warning(choice, skip_config))
}

/// Pure, platform-parameterised core of [`AppConfig::config_path`] (extracted
/// so the macOS branch is unit-testable ON any host).
///
/// - `platform`  — `dirs::config_dir()/ai-memory/config.toml` (XDG on Linux;
///   `~/Library/Application Support/ai-memory/config.toml` on macOS).
/// - `dotconfig` — `$HOME/.config/ai-memory/config.toml` (the DOCUMENTED path).
/// - `is_macos`  — `cfg!(target_os = "macos")` in production; a test knob here.
/// - `exists`    — filesystem existence predicate (`Path::exists` in prod).
///
/// # macOS (#3329 sibling)
///
/// On macOS `dirs::config_dir()` is `~/Library/Application Support`, but every
/// doc — QUICKSTART, CONFIG_SCHEMA, ADMIN_GUIDE, and the explicit
/// keys-vs-config split in `batman-active-mode.md` — promises config.toml at
/// the XDG `~/.config/ai-memory/config.toml`. Pre-fix, the platform (Library)
/// path won unconditionally, so an operator who followed the docs and wrote
/// `~/.config/ai-memory/config.toml` had it SILENTLY IGNORED whenever a Library
/// config existed (e.g. a first-boot default) — a dangerous silent degradation
/// to compiled defaults (MiniLM-384, no LLM). We therefore treat `~/.config` as
/// the documented PRIMARY on macOS, keeping the Library path as a WARN-on-use
/// read-side fallback so no existing operator config is ever dropped either.
///
/// # Linux / Windows (#3002 — unchanged)
///
/// `dirs::config_dir()` IS the documented path (XDG on Linux), so it wins;
/// the legacy `~/.config` file is honoured only when the XDG root carries none,
/// with a move-me WARN. This branch is byte-for-byte the pre-#3329 logic.
pub(super) fn resolve_config_path_choice(
    platform: Option<PathBuf>,
    dotconfig: Option<PathBuf>,
    is_macos: bool,
    exists: impl Fn(&Path) -> bool,
) -> Option<ConfigPathChoice> {
    if is_macos {
        match (dotconfig, platform) {
            (Some(doc), Some(lib)) => {
                if exists(&doc) {
                    let warning = if lib != doc && exists(&lib) {
                        ConfigPathWarning::MacosLibraryShadowed {
                            documented: doc.clone(),
                            library: lib,
                        }
                    } else {
                        ConfigPathWarning::None
                    };
                    Some(ConfigPathChoice { path: doc, warning })
                } else if lib != doc && exists(&lib) {
                    Some(ConfigPathChoice {
                        warning: ConfigPathWarning::MacosLibraryOnly {
                            documented: doc,
                            library: lib.clone(),
                        },
                        path: lib,
                    })
                } else {
                    // Neither exists → new installs land at the DOCUMENTED path
                    // (matches the docs; `write_default_if_missing` creates it
                    // there).
                    Some(ConfigPathChoice {
                        path: doc,
                        warning: ConfigPathWarning::None,
                    })
                }
            }
            (Some(doc), None) => Some(ConfigPathChoice {
                path: doc,
                warning: ConfigPathWarning::None,
            }),
            (None, Some(lib)) => Some(ConfigPathChoice {
                path: lib,
                warning: ConfigPathWarning::None,
            }),
            (None, None) => None,
        }
    } else {
        match (platform, dotconfig) {
            (Some(xdg_path), Some(legacy_path))
                if xdg_path != legacy_path && !exists(&xdg_path) && exists(&legacy_path) =>
            {
                Some(ConfigPathChoice {
                    warning: ConfigPathWarning::LegacyXdg {
                        legacy: legacy_path.clone(),
                        xdg: xdg_path,
                    },
                    path: legacy_path,
                })
            }
            (Some(xdg_path), _) => Some(ConfigPathChoice {
                path: xdg_path,
                warning: ConfigPathWarning::None,
            }),
            (None, legacy_path) => legacy_path.map(|p| ConfigPathChoice {
                path: p,
                warning: ConfigPathWarning::None,
            }),
        }
    }
}
