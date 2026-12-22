// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(deprecated)]

#![allow(unsafe_code)]
use super::*;

fn env_var_lock() -> std::sync::MutexGuard<'static, ()> {
    super::test_env_lock()
}

#[test]

fn effective_profile_falls_back_to_core_default() {
    let cfg = AppConfig::default();
    // No mcp config, no CLI → core (the v0.6.4 default flip).
    assert_eq!(
        cfg.effective_profile(None).unwrap(),
        crate::profile::Profile::core()
    );
}

#[test]
fn effective_profile_surfaces_parse_error_for_unknown_family() {
    let cfg = AppConfig::default();
    assert!(matches!(
        cfg.effective_profile(Some("xyz")),
        Err(crate::profile::ProfileParseError::UnknownFamily(_))
    ));
}

#[test]
fn effective_profile_surfaces_parse_error_for_mixed_case() {
    let cfg = AppConfig::default();
    assert!(matches!(
        cfg.effective_profile(Some("Core")),
        Err(crate::profile::ProfileParseError::CaseMismatch(_))
    ));
}

// ---- v0.6.4-008 — `[mcp.allowlist]` resolution tests.

fn allowlist_table(rows: &[(&str, &[&str])]) -> McpConfig {
    let mut map = std::collections::HashMap::new();
    for (k, v) in rows {
        map.insert(
            (*k).to_string(),
            v.iter().map(|s| (*s).to_string()).collect(),
        );
    }
    McpConfig {
        profile: None,
        allowlist: Some(map),
        ..McpConfig::default()
    }
}

#[test]
fn allowlist_disabled_when_table_absent() {
    let cfg = McpConfig::default();
    assert_eq!(
        cfg.allowlist_decision(Some("alice"), "graph"),
        AllowlistDecision::Disabled
    );
}

#[test]
fn allowlist_disabled_when_table_empty() {
    let cfg = McpConfig {
        profile: None,
        allowlist: Some(std::collections::HashMap::new()),
        ..McpConfig::default()
    };
    assert_eq!(
        cfg.allowlist_decision(Some("alice"), "graph"),
        AllowlistDecision::Disabled
    );
}

#[test]
fn allowlist_exact_match_grants_or_denies_per_family_set() {
    let cfg = allowlist_table(&[("alice", &["core", "graph"]), ("*", &["core"])]);
    assert_eq!(
        cfg.allowlist_decision(Some("alice"), "graph"),
        AllowlistDecision::Allow
    );
    assert_eq!(
        cfg.allowlist_decision(Some("alice"), "power"),
        AllowlistDecision::Deny
    );
}

#[test]
fn allowlist_full_grants_every_family() {
    let cfg = allowlist_table(&[("bob", &["full"])]);
    assert_eq!(
        cfg.allowlist_decision(Some("bob"), "graph"),
        AllowlistDecision::Allow
    );
    assert_eq!(
        cfg.allowlist_decision(Some("bob"), "archive"),
        AllowlistDecision::Allow
    );
}

#[test]
fn allowlist_wildcard_default_for_unknown_agents() {
    let cfg = allowlist_table(&[("alice", &["full"]), ("*", &["core"])]);
    assert_eq!(
        cfg.allowlist_decision(Some("eve"), "core"),
        AllowlistDecision::Allow
    );
    assert_eq!(
        cfg.allowlist_decision(Some("eve"), "graph"),
        AllowlistDecision::Deny
    );
}

#[test]
fn allowlist_default_deny_when_no_wildcard() {
    let cfg = allowlist_table(&[("alice", &["full"])]);
    assert_eq!(
        cfg.allowlist_decision(Some("eve"), "core"),
        AllowlistDecision::Deny
    );
}

#[test]
fn allowlist_longest_prefix_match_wins() {
    let cfg = allowlist_table(&[
        ("ai:", &["core"]),
        ("ai:claude-code", &["full"]),
        ("*", &["core"]),
    ]);
    // The longer prefix takes precedence over the shorter one.
    assert_eq!(
        cfg.allowlist_decision(Some("ai:claude-code@host"), "graph"),
        AllowlistDecision::Allow
    );
    // Shorter prefix still works for other ai:* agents.
    assert_eq!(
        cfg.allowlist_decision(Some("ai:codex@host"), "graph"),
        AllowlistDecision::Deny
    );
}

#[test]
fn allowlist_no_agent_id_uses_wildcard() {
    // Tier-1 / anonymous: no agent_id provided → only the wildcard
    // rule is consulted.
    let cfg = allowlist_table(&[("alice", &["full"]), ("*", &["core"])]);
    assert_eq!(
        cfg.allowlist_decision(None, "core"),
        AllowlistDecision::Allow
    );
    assert_eq!(
        cfg.allowlist_decision(None, "graph"),
        AllowlistDecision::Deny
    );
}

#[test]
fn effective_db_cli_path_wins_when_non_default() {
    let cfg = AppConfig {
        db: Some("/from/config.db".to_string()),
        ..AppConfig::default()
    };
    let cli_path = Path::new("/from/cli.db");
    assert_eq!(cfg.effective_db(cli_path), PathBuf::from("/from/cli.db"));
}

#[test]
fn effective_db_falls_back_to_config_when_cli_default() {
    let cfg = AppConfig {
        db: Some("/from/config.db".to_string()),
        ..AppConfig::default()
    };
    // The CLI default is "ai-memory.db" — config wins for that case.
    assert_eq!(
        cfg.effective_db(Path::new("ai-memory.db")),
        PathBuf::from("/from/config.db")
    );
}

#[test]
fn effective_db_falls_back_to_cli_when_no_config() {
    let cfg = AppConfig::default();
    let cli_path = Path::new("ai-memory.db");
    assert_eq!(cfg.effective_db(cli_path), PathBuf::from("ai-memory.db"));
}

#[test]
fn effective_db_expands_tilde_against_home() {
    // #507: `db = "~/.claude/ai-memory.db"` must resolve to $HOME-based
    // path rather than the literal four-char prefix. Use env_var_lock
    // because HOME mutation is process-global.
    let _g = env_var_lock();
    let prev_home = std::env::var("HOME").ok();
    // SAFETY: serialized via env_var_lock; restored below.
    unsafe { std::env::set_var("HOME", "/expanded/home") };
    let cfg = AppConfig {
        db: Some("~/.claude/ai-memory.db".to_string()),
        ..AppConfig::default()
    };
    assert_eq!(
        cfg.effective_db(Path::new("ai-memory.db")),
        PathBuf::from("/expanded/home/.claude/ai-memory.db")
    );
    // Bare `~` resolves to $HOME itself.
    let cfg_bare = AppConfig {
        db: Some("~".to_string()),
        ..AppConfig::default()
    };
    assert_eq!(
        cfg_bare.effective_db(Path::new("ai-memory.db")),
        PathBuf::from("/expanded/home")
    );
    // Restore.
    match prev_home {
        Some(h) => unsafe { std::env::set_var("HOME", h) },
        None => unsafe { std::env::remove_var("HOME") },
    }
}

#[test]
fn effective_ollama_url_default_when_unset() {
    let cfg = AppConfig::default();
    assert_eq!(cfg.effective_ollama_url(), "http://localhost:11434");
}

#[test]
fn effective_ollama_url_uses_configured_value() {
    let cfg = AppConfig {
        ollama_url: Some("http://my-host:9999".to_string()),
        ..AppConfig::default()
    };
    assert_eq!(cfg.effective_ollama_url(), "http://my-host:9999");
}

#[test]
fn effective_embed_url_falls_back_to_ollama_url() {
    let cfg = AppConfig {
        ollama_url: Some("http://ollama:11434".to_string()),
        ..AppConfig::default()
    };
    // No embed_url → fall back to ollama_url.
    assert_eq!(cfg.effective_embed_url(), "http://ollama:11434");
}

#[test]
fn effective_embed_url_uses_dedicated_value_when_set() {
    let cfg = AppConfig {
        ollama_url: Some("http://ollama:11434".to_string()),
        embed_url: Some("http://embed:8080".to_string()),
        ..AppConfig::default()
    };
    // Dedicated embed_url wins.
    assert_eq!(cfg.effective_embed_url(), "http://embed:8080");
}

#[test]
fn effective_embed_url_uses_default_when_neither_set() {
    let cfg = AppConfig::default();
    assert_eq!(cfg.effective_embed_url(), "http://localhost:11434");
}

#[test]
fn effective_archive_on_gc_default_is_true() {
    let cfg = AppConfig::default();
    assert!(cfg.effective_archive_on_gc());
}

#[test]
fn effective_archive_on_gc_respects_explicit_false() {
    let cfg = AppConfig {
        archive_on_gc: Some(false),
        ..AppConfig::default()
    };
    assert!(!cfg.effective_archive_on_gc());
}

/// v1.0.0 #3385 — the documented v2 `[storage].archive_on_gc` key must
/// GOVERN `effective_archive_on_gc()`, and must WIN over a stale flat
/// key. Pre-#3385 the resolver read the flat key alone, so a conflicting
/// pair resolved to the legacy value on every GC surface — including the
/// data-loss direction pinned by the second half of this test, where a
/// stale `archive_on_gc = false` hard-deleted expired memories against an
/// explicit `[storage].archive_on_gc = true`. The end-to-end GC-path
/// proof (sqlite + postgres) lives in
/// `tests/archive_on_gc_config_3385.rs`.
#[test]
fn effective_archive_on_gc_v2_key_wins_over_legacy_3385() {
    let section_only = AppConfig {
        storage: Some(StorageSection {
            archive_on_gc: Some(false),
            ..StorageSection::default()
        }),
        ..AppConfig::default()
    };
    assert!(!section_only.effective_archive_on_gc());
    assert_eq!(section_only.archive_on_gc_source(), ConfigSource::Config);

    // Conflict, data-loss direction: [storage] asks to KEEP a restorable
    // copy; the deprecated flat key must not be able to override that.
    let conflict = AppConfig {
        archive_on_gc: Some(false),
        storage: Some(StorageSection {
            archive_on_gc: Some(true),
            ..StorageSection::default()
        }),
        ..AppConfig::default()
    };
    assert!(conflict.effective_archive_on_gc());
    assert_eq!(conflict.archive_on_gc_source(), ConfigSource::Config);
    // The single-source-of-truth property: the two resolvers agree.
    assert_eq!(
        conflict.resolve_storage().archive_on_gc,
        conflict.effective_archive_on_gc()
    );
}

/// v1.0.0 #3385 — provenance reported by `ai-memory doctor` when no key
/// is set (compiled default) and when only the deprecated flat key is.
#[test]
fn archive_on_gc_source_reports_default_and_legacy_3385() {
    assert_eq!(
        AppConfig::default().archive_on_gc_source(),
        ConfigSource::CompiledDefault
    );
    let legacy = AppConfig {
        archive_on_gc: Some(false),
        ..AppConfig::default()
    };
    assert_eq!(legacy.archive_on_gc_source(), ConfigSource::Legacy);
}

// #1775 — the boot WARN helper is a pure side-effecting `eprintln`/
// `tracing::warn!` gated by `effective_archive_on_gc()`, so the WARN
// text itself is not deterministically observable from a unit test
// (it routes through the process-wide tracing subscriber + a one-shot
// `Once`). What IS tractable: assert the gate branches correctly and
// neither call path panics — the default-true config takes the early
// return, the explicit-false config takes the WARN branch.
#[test]
fn warn_if_archive_on_gc_disabled_is_noop_on_safe_default() {
    let cfg = AppConfig::default();
    assert!(cfg.effective_archive_on_gc());
    cfg.warn_if_archive_on_gc_disabled(); // early-return path, no panic
}

#[test]
fn warn_if_archive_on_gc_disabled_fires_branch_on_explicit_false() {
    let cfg = AppConfig {
        archive_on_gc: Some(false),
        ..AppConfig::default()
    };
    assert!(!cfg.effective_archive_on_gc());
    cfg.warn_if_archive_on_gc_disabled(); // WARN branch, no panic
}

#[test]
fn effective_autonomous_hooks_default_is_false() {
    // M9 — process-wide serialization via env_var_lock.
    let _g = env_var_lock();
    // SAFETY: env mutation serialised by `_g`.
    unsafe { std::env::remove_var("AI_MEMORY_AUTONOMOUS_HOOKS") };
    let cfg = AppConfig::default();
    assert!(!cfg.effective_autonomous_hooks());
}

#[test]
fn effective_autonomous_hooks_config_value_used_when_env_unset() {
    // M9 — process-wide serialization via env_var_lock.
    let _g = env_var_lock();
    // SAFETY: env mutation serialised by `_g`.
    unsafe { std::env::remove_var("AI_MEMORY_AUTONOMOUS_HOOKS") };
    let cfg = AppConfig {
        autonomous_hooks: Some(true),
        ..AppConfig::default()
    };
    assert!(cfg.effective_autonomous_hooks());
}

#[test]
fn effective_anonymize_default_falls_back_to_config() {
    // M9 — process-wide serialization via env_var_lock.
    let _g = env_var_lock();
    // SAFETY: env mutation serialised by `_g`.
    unsafe { std::env::remove_var("AI_MEMORY_ANONYMIZE") };
    let cfg = AppConfig::default();
    assert!(!cfg.effective_anonymize_default());
}

/// #8634: local drop-guard that sets and restores `HOME` on scope exit
/// (including panic) while the caller's `env_var_lock()` guard is held.
pub(super) struct HomeRestoreGuard(Option<std::ffi::OsString>);

impl HomeRestoreGuard {
    pub(super) fn set(val: impl AsRef<std::ffi::OsStr>) -> Self {
        let prev = std::env::var_os("HOME");
        // SAFETY: callers always declare `let _g = env_var_lock();` first.
        unsafe { std::env::set_var("HOME", val) };
        Self(prev)
    }
}

impl Drop for HomeRestoreGuard {
    fn drop(&mut self) {
        // SAFETY: callers always declare `let _g = env_var_lock();` before
        // constructing `HomeRestoreGuard`, so Drop runs while `_g` is held.
        unsafe {
            match &self.0 {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
        }
    }
}

#[test]
fn write_default_if_missing_creates_file_then_noops() {
    // M9 — process-wide serialization via env_var_lock.
    let _g = env_var_lock();
    // Use a temp dir as $HOME so we don't clobber a real config.
    let tmp = tempfile::tempdir().unwrap();
    // #8634: restore HOME on drop (also on panic); a HOME left pointing at this
    // removed tempdir let a later model download recreate it under TMPDIR.
    let _home_guard = HomeRestoreGuard::set(tmp.path());
    // First call writes the file.
    AppConfig::write_default_if_missing().expect("first call writes the default config");
    let expected = AppConfig::config_path().unwrap();
    assert!(expected.exists(), "config not written at {expected:?}");
    let original = std::fs::read_to_string(&expected).unwrap();
    assert!(original.contains("ai-memory configuration"));
    // Second call must NOT overwrite (idempotent).
    std::fs::write(&expected, "# user-edited\n").unwrap();
    AppConfig::write_default_if_missing().expect("second call is a no-op");
    let after = std::fs::read_to_string(&expected).unwrap();
    assert_eq!(after, "# user-edited\n");
}

/// #9620 — an existing file is left byte for byte alone and reported Ok.
#[test]
fn write_default_at_leaves_an_existing_file_alone_9620() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("ai-memory").join("config.toml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::io::Write::write_all(&mut std::fs::File::create_new(&path).unwrap(), b"# mine\n").unwrap();
    AppConfig::write_default_at(&path).expect("AlreadyExists is Ok");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "# mine\n");
}

/// #9620 — a missing file is created with the template, parents included.
#[test]
fn write_default_at_creates_parents_and_template_9620() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a").join("b").join("config.toml");
    AppConfig::write_default_at(&path).expect("creates");
    let body = std::fs::read_to_string(&path).unwrap();
    assert!(body.starts_with("# ai-memory configuration"), "{body:.40}");
}

/// Kind `create_dir_all` reports when the parent path is a regular file
/// (measured on Linux: the std fallback maps a non-directory that already
/// exists to `AlreadyExists`).
const REFUSED_PARENT_KIND_9620: std::io::ErrorKind = std::io::ErrorKind::AlreadyExists;

/// #9620 — a refused write is an Err, never dropped: here the parent
/// path is a regular file, so the directory cannot be created.
#[test]
fn write_default_at_reports_a_refused_parent_9620() {
    let tmp = tempfile::tempdir().unwrap();
    let blocker = tmp.path().join("blocker");
    std::io::Write::write_all(&mut std::fs::File::create_new(&blocker).unwrap(), b"x").unwrap();
    let path = blocker.join("config.toml");
    let err = AppConfig::write_default_at(&path).expect_err("parent is a file");
    // `create_dir_all` reports a non-directory in the way as an error;
    // it must reach the caller instead of being read as "already there".
    assert_eq!(
        err.kind(),
        REFUSED_PARENT_KIND_9620,
        "a file in the way of the parent directory must give exactly this kind: {err}"
    );
    assert!(!path.exists());
    assert_eq!(std::fs::read_to_string(&blocker).unwrap(), "x");
}

#[test]
fn config_path_returns_some_when_home_set() {
    // M9 — process-wide serialization via env_var_lock.
    let _g = env_var_lock();
    let prev_xdg = std::env::var("XDG_CONFIG_HOME").ok();
    // #8634: restore HOME on drop (also on panic); the test used to leave it at /some/home.
    let _home_guard = HomeRestoreGuard::set("/some/home");
    // SAFETY: env mutation serialised by `_g`.
    unsafe {
        // Clear XDG_CONFIG_HOME so `dirs::config_dir()` falls back to
        // `$HOME/.config` for this assertion (#3002 makes config_path
        // XDG-aware; without this the host's XDG value would win).
        std::env::remove_var("XDG_CONFIG_HOME");
    }
    let path = AppConfig::config_path().unwrap();
    assert!(path.starts_with("/some/home"));
    assert!(path.ends_with("ai-memory/config.toml"), "got: {path:?}");
    // SAFETY: restore under the same lock.
    unsafe {
        match prev_xdg {
            Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
    }
}

/// #3002 — `config_path()` MUST resolve under `dirs::config_dir()` so
/// `config.toml` lives at the SAME platform-config root the identity key
/// dir (`src/identity/keypair.rs`) and the hooks resolver
/// (`src/hooks/config.rs`) use. Pre-fix it hardcoded `$HOME/.config`.
///
/// `dirs::config_dir()` is `$XDG_CONFIG_HOME` (else `$HOME/.config`) on
/// Linux and `$HOME/Library/Application Support` on macOS — it does
/// **not** honor `XDG_CONFIG_HOME` on macOS. Pinning the expected path
/// against `dirs::config_dir()` (rather than the env var) is what keeps
/// this test true on both Check legs (#3215 macos-fed,sqlite RED).
#[test]
fn config_path_honors_xdg_config_home() {
    // M9 — process-wide serialization via env_var_lock.
    let _g = env_var_lock();
    let prev_xdg = std::env::var("XDG_CONFIG_HOME").ok();
    let prev_home = std::env::var("HOME").ok();
    let xdg_root = std::path::Path::new("/nonstandard/xdg-root");
    // SAFETY: env mutation serialised by `_g`; restored below.
    unsafe {
        std::env::set_var("HOME", "/some/home");
        std::env::set_var("XDG_CONFIG_HOME", xdg_root);
    }
    let path = AppConfig::config_path().expect("config_path resolves");
    let platform = dirs::config_dir()
        .expect("dirs::config_dir resolves under the sandbox env")
        .join("ai-memory")
        .join("config.toml");
    let documented_dotconfig = std::path::Path::new("/some/home")
        .join(".config")
        .join("ai-memory")
        .join("config.toml");
    // SAFETY: restore under the same lock, BEFORE asserting so a failure
    // cannot leak the sandbox env into sibling tests.
    unsafe {
        match prev_home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
        match prev_xdg {
            Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
    }
    // #3329 — macOS intentionally prefers the documented `~/.config`
    // path; Linux/Windows keep the #3002 platform/XDG resolution.
    let expected = if cfg!(target_os = "macos") {
        &documented_dotconfig
    } else {
        &platform
    };
    assert_eq!(
        &path, expected,
        "config_path must resolve the platform-appropriate root \
         (macOS -> documented ~/.config; else -> dirs::config_dir())"
    );
}

/// #3002 + #3166 — the XDG move must NOT orphan a config an operator
/// already has. When `XDG_CONFIG_HOME` points at a root that carries no
/// `ai-memory/config.toml` but the legacy `$HOME/.config` one does,
/// `config_path()` keeps honouring the legacy file. Without this the
/// XDG path is simply ABSENT, which is the documented "compiled
/// defaults" arm (the #3166 boot refusal does not fire on a missing
/// file), so the daemon would silently repoint `db` at the relative
/// `ai-memory.db` — the corpus split-brain #3166 exists to prevent.
#[test]
fn config_path_falls_back_to_legacy_home_config_3002() {
    // M9 — process-wide serialization via env_var_lock.
    let _g = env_var_lock();
    let prev_xdg = std::env::var_os("XDG_CONFIG_HOME");
    let prev_home = std::env::var_os("HOME");
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let xdg_root = tmp.path().join("xdg");
    let legacy = home.join(".config").join("ai-memory").join("config.toml");
    std::fs::create_dir_all(legacy.parent().expect("legacy parent")).expect("mkdir legacy");
    std::fs::create_dir_all(&xdg_root).expect("mkdir xdg");
    std::fs::write(&legacy, "db = \"/var/lib/ai-memory/prod.db\"\n").expect("write legacy");
    // SAFETY: env mutation serialised by `_g`; restored below.
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_CONFIG_HOME", &xdg_root);
    }
    let path = AppConfig::config_path().expect("config_path resolves");
    // SAFETY: restore under the same lock, BEFORE asserting so a failure
    // cannot leak the sandbox env into sibling tests.
    unsafe {
        match prev_home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
        match prev_xdg {
            Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
    }
    assert_eq!(
        path, legacy,
        "an existing legacy config must keep being honoured after the #3002 XDG move"
    );
}

/// #3002 / #3329 — when BOTH roots carry a `config.toml`:
/// * Linux/Windows: the `dirs::config_dir()` (XDG) file wins — `~/.config`
///   is a fallback, never an override (#3002, unchanged).
/// * macOS: the DOCUMENTED `~/.config` file wins and the Library file is
///   shadowed-with-WARN (#3329) — every doc promises config.toml at
///   `~/.config` on macOS, so honouring Library over it silently ignored a
///   docs-following operator's config. The macOS "both exist" precedence is
///   exhaustively covered by `resolve_config_path_choice_macos_*` below;
///   here we only pin the platform-appropriate winner.
#[test]
fn config_path_prefers_xdg_when_both_exist_3002() {
    // M9 — process-wide serialization via env_var_lock.
    let _g = env_var_lock();
    let prev_xdg = std::env::var_os("XDG_CONFIG_HOME");
    let prev_home = std::env::var_os("HOME");
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let xdg_root = tmp.path().join("xdg");
    let legacy = home.join(".config").join("ai-memory").join("config.toml");
    // SAFETY: env mutation serialised by `_g`; restored below. Must be
    // set BEFORE `dirs::config_dir()` so the platform path we write is
    // the one production will actually prefer.
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_CONFIG_HOME", &xdg_root);
    }
    let platform = dirs::config_dir()
        .expect("dirs::config_dir resolves under the sandbox env")
        .join("ai-memory")
        .join("config.toml");
    for f in [&legacy, &platform] {
        std::fs::create_dir_all(f.parent().expect("parent")).expect("mkdir");
        std::fs::write(f, "tier = \"keyword\"\n").expect("write");
    }
    let path = AppConfig::config_path().expect("config_path resolves");
    // SAFETY: restore under the same lock, before asserting.
    unsafe {
        match prev_home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
        match prev_xdg {
            Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
    }
    // #3329 — on macOS the documented `~/.config` file wins over Library;
    // everywhere else the `dirs::config_dir()` (XDG) file wins.
    let expected = if cfg!(target_os = "macos") {
        &legacy
    } else {
        &platform
    };
    assert_eq!(
        &path, expected,
        "config_path must resolve the platform-appropriate winner when both roots \
         carry a config (macOS → documented ~/.config; else → dirs::config_dir())"
    );
}

// -----------------------------------------------------------------------
// #3329 — `resolve_config_path_choice` pure-helper matrix. These verify the
// macOS config-path resolution ON ANY HOST (the production `is_macos` comes
// from `cfg!(target_os = "macos")`; here it is a parameter), so a Linux CI
// leg proves the macOS behaviour that the flaky macOS leg would otherwise
// be the only witness to.
// -----------------------------------------------------------------------

pub(super) fn pb(s: &str) -> PathBuf {
    PathBuf::from(s)
}

/// Existence predicate over a fixed set of "present" paths.
pub(super) fn present(set: &[&str]) -> impl Fn(&Path) -> bool {
    // The returned closure captures only `owned` (by value), so it borrows
    // nothing from `set` and needs no lifetime tie.
    let owned: Vec<PathBuf> = set.iter().map(|s| pb(s)).collect();
    move |p: &Path| owned.iter().any(|q| q == p)
}
