// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(deprecated)]
#![allow(unsafe_code)]
use super::path_resolution::{
    ConfigPathWarning, config_path_choice, gate_config_path_warning, resolve_config_path_choice,
};
use super::paths_tests::{pb, present};
use super::*;

fn env_var_lock() -> std::sync::MutexGuard<'static, ()> {
    super::test_env_lock()
}

const MAC_DOC: &str = "/Users/x/.config/ai-memory/config.toml";
const MAC_LIB: &str = "/Users/x/Library/Application Support/ai-memory/config.toml";

#[test]

fn macos_both_exist_documented_dotconfig_wins_library_shadowed_3329() {
    let choice = resolve_config_path_choice(
        Some(pb(MAC_LIB)),
        Some(pb(MAC_DOC)),
        true,
        present(&[MAC_DOC, MAC_LIB]),
    )
    .expect("resolves");
    assert_eq!(
        choice.path,
        pb(MAC_DOC),
        "documented ~/.config must win on macOS"
    );
    assert_eq!(
        choice.warning,
        ConfigPathWarning::MacosLibraryShadowed {
            documented: pb(MAC_DOC),
            library: pb(MAC_LIB),
        },
        "the shadowed Library config must produce a loud WARN, never silence"
    );
}

#[test]
fn macos_only_documented_exists_no_warn_3329() {
    let choice = resolve_config_path_choice(
        Some(pb(MAC_LIB)),
        Some(pb(MAC_DOC)),
        true,
        present(&[MAC_DOC]),
    )
    .expect("resolves");
    assert_eq!(choice.path, pb(MAC_DOC));
    assert_eq!(choice.warning, ConfigPathWarning::None);
}

#[test]
fn macos_only_library_exists_is_honoured_with_move_me_warn_3329() {
    // The operator's config must NEVER be silently dropped: an existing
    // Library-only config is honoured, with a WARN telling them to move it.
    let choice = resolve_config_path_choice(
        Some(pb(MAC_LIB)),
        Some(pb(MAC_DOC)),
        true,
        present(&[MAC_LIB]),
    )
    .expect("resolves");
    assert_eq!(
        choice.path,
        pb(MAC_LIB),
        "an existing Library config must be honoured"
    );
    assert_eq!(
        choice.warning,
        ConfigPathWarning::MacosLibraryOnly {
            documented: pb(MAC_DOC),
            library: pb(MAC_LIB),
        }
    );
}

#[test]
fn macos_neither_exists_new_install_lands_at_documented_path_3329() {
    let choice =
        resolve_config_path_choice(Some(pb(MAC_LIB)), Some(pb(MAC_DOC)), true, present(&[]))
            .expect("resolves");
    assert_eq!(
        choice.path,
        pb(MAC_DOC),
        "new macOS installs must land at the DOCUMENTED ~/.config path"
    );
    assert_eq!(choice.warning, ConfigPathWarning::None);
}

#[test]
fn linux_both_exist_platform_xdg_wins_unchanged_3002() {
    let xdg = "/home/x/.config/ai-memory/config.toml";
    let choice = resolve_config_path_choice(Some(pb(xdg)), Some(pb(xdg)), false, present(&[xdg]))
        .expect("resolves");
    assert_eq!(choice.path, pb(xdg));
    assert_eq!(choice.warning, ConfigPathWarning::None);
}

#[test]
fn linux_xdg_absent_legacy_present_falls_back_with_warn_3002() {
    let xdg = "/nonstd/xdg/ai-memory/config.toml";
    let legacy = "/home/x/.config/ai-memory/config.toml";
    let choice =
        resolve_config_path_choice(Some(pb(xdg)), Some(pb(legacy)), false, present(&[legacy]))
            .expect("resolves");
    assert_eq!(
        choice.path,
        pb(legacy),
        "an existing legacy config must be honoured (#3002)"
    );
    assert_eq!(
        choice.warning,
        ConfigPathWarning::LegacyXdg {
            legacy: pb(legacy),
            xdg: pb(xdg),
        }
    );
}

#[test]
fn no_home_no_platform_resolves_to_none() {
    assert!(resolve_config_path_choice(None, None, true, present(&[])).is_none());
    assert!(resolve_config_path_choice(None, None, false, present(&[])).is_none());
}

// -----------------------------------------------------------------------
// #3603 — `AI_MEMORY_NO_CONFIG` silences the config-path WARNs.
// -----------------------------------------------------------------------

/// Every WARN-bearing choice loses its WARN under the gate, and keeps it
/// (byte-identical) without the gate. The PATH never changes. Host
/// independent: covers the macOS shapes on a Linux leg and vice versa.
#[test]
fn gate_drops_every_config_path_warning_under_no_config_3603() {
    let xdg = "/nonstd/xdg/ai-memory/config.toml";
    let legacy = "/home/x/.config/ai-memory/config.toml";
    let warned = [
        resolve_config_path_choice(Some(pb(xdg)), Some(pb(legacy)), false, present(&[legacy])),
        resolve_config_path_choice(
            Some(pb(MAC_LIB)),
            Some(pb(MAC_DOC)),
            true,
            present(&[MAC_DOC, MAC_LIB]),
        ),
        resolve_config_path_choice(
            Some(pb(MAC_LIB)),
            Some(pb(MAC_DOC)),
            true,
            present(&[MAC_LIB]),
        ),
    ];
    for choice in warned {
        let choice = choice.expect("resolves");
        assert_ne!(
            choice.warning,
            ConfigPathWarning::None,
            "fixture must carry a WARN, or the gate assertion below is vacuous"
        );
        let gated = gate_config_path_warning(choice.clone(), true);
        assert_eq!(gated.warning, ConfigPathWarning::None, "{choice:?}");
        assert_eq!(gated.path, choice.path, "the gate must not move the path");
        assert_eq!(gate_config_path_warning(choice.clone(), false), choice);
    }
}

/// macOS: a temp `$HOME` carrying BOTH the documented `~/.config` file and
/// the Library file (the f1 host shape that reddened
/// `capture_turn_cli_3587`). With the escape hatch on, the resolver still
/// names the documented file but reports no shadow WARN; with it off the
/// same tree does report it, so the fixture is proven to reproduce.
#[cfg(target_os = "macos")]
#[test]
fn no_config_silences_shadowed_library_warn_on_real_tree_3603() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let config_dir = home.join("Library").join("Application Support");
    let documented = home.join(".config").join("ai-memory").join("config.toml");
    let library = config_dir.join("ai-memory").join("config.toml");
    for f in [&documented, &library] {
        std::fs::create_dir_all(f.parent().expect("parent")).expect("mkdir");
        std::fs::write(f, "tier = \"keyword\"\n").expect("write");
    }

    let quiet = config_path_choice(
        Some(config_dir.clone()),
        Some(home.clone().into_os_string()),
        true,
    )
    .expect("resolves");
    assert_eq!(quiet.path, documented);
    assert_eq!(
        quiet.warning,
        ConfigPathWarning::None,
        "#3603: AI_MEMORY_NO_CONFIG consults no config, so no shadow WARN"
    );

    let loud =
        config_path_choice(Some(config_dir), Some(home.into_os_string()), false).expect("resolves");
    assert_eq!(loud.path, documented);
    assert_eq!(
        loud.warning,
        ConfigPathWarning::MacosLibraryShadowed {
            documented,
            library,
        },
        "control: without the escape hatch the shadow WARN still fires"
    );
}

/// Linux/Windows twin: the one WARN-bearing shape off macOS is the #3002
/// legacy fallback (`XDG_CONFIG_HOME` root empty, legacy `~/.config` file
/// present). When BOTH files exist the XDG file wins with no WARN at all
/// (`config_path_prefers_xdg_when_both_exist_3002`), so that shape cannot
/// witness the gate.
#[cfg(not(target_os = "macos"))]
#[test]
fn no_config_silences_legacy_root_warn_on_real_tree_3603() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let xdg_root = tmp.path().join("xdg");
    let legacy = home.join(".config").join("ai-memory").join("config.toml");
    std::fs::create_dir_all(legacy.parent().expect("parent")).expect("mkdir legacy");
    std::fs::create_dir_all(&xdg_root).expect("mkdir xdg");
    std::fs::write(&legacy, "tier = \"keyword\"\n").expect("write legacy");

    let quiet = config_path_choice(
        Some(xdg_root.clone()),
        Some(home.clone().into_os_string()),
        true,
    )
    .expect("resolves");
    assert_eq!(quiet.path, legacy);
    assert_eq!(
        quiet.warning,
        ConfigPathWarning::None,
        "#3603: AI_MEMORY_NO_CONFIG consults no config, so no legacy-root WARN"
    );

    let loud = config_path_choice(Some(xdg_root.clone()), Some(home.into_os_string()), false)
        .expect("resolves");
    assert_eq!(loud.path, legacy);
    assert_eq!(
        loud.warning,
        ConfigPathWarning::LegacyXdg {
            legacy,
            xdg: xdg_root.join("ai-memory").join("config.toml"),
        },
        "control: without the escape hatch the legacy-root WARN still fires"
    );
}

// -----------------------------------------------------------------------
// #3329 — BackfillOnBoot parsing + resolver.
// -----------------------------------------------------------------------

#[test]
fn backfill_on_boot_parse_grammar_3329() {
    use BackfillOnBoot::{Background, Blocking, Off};
    for (raw, want) in [
        ("background", Background),
        ("  BACKGROUND ", Background),
        ("async", Background),
        ("deferred", Background),
        ("blocking", Blocking),
        ("SYNC", Blocking),
        ("off", Off),
        ("None", Off),
        ("disabled", Off),
        ("skip", Off),
    ] {
        assert_eq!(BackfillOnBoot::parse(raw), Some(want), "parse({raw:?})");
    }
    // Unknown → None (resolver then fails SAFE to Background).
    assert_eq!(BackfillOnBoot::parse("nope"), None);
    assert_eq!(BackfillOnBoot::parse(""), None);
    // Round-trip of the canonical tokens.
    for m in [Background, Blocking, Off] {
        assert_eq!(BackfillOnBoot::parse(m.as_str()), Some(m));
    }
}

#[test]
fn resolve_embed_backfill_on_boot_default_is_background_3329() {
    let _g = env_var_lock();
    let prev = std::env::var_os(ENV_EMBED_BACKFILL_ON_BOOT);
    // SAFETY: env mutation serialised by `_g`; restored below.
    unsafe {
        std::env::remove_var(ENV_EMBED_BACKFILL_ON_BOOT);
    }
    // No env, no [embeddings] section → compiled default.
    assert_eq!(
        AppConfig::default().resolve_embed_backfill_on_boot(),
        BackfillOnBoot::Background
    );
    // Config layer honoured when env is unset.
    let cfg_off = AppConfig {
        embeddings: Some(EmbeddingsSection {
            backfill_on_boot: Some("off".to_string()),
            ..EmbeddingsSection::default()
        }),
        ..AppConfig::default()
    };
    assert_eq!(
        cfg_off.resolve_embed_backfill_on_boot(),
        BackfillOnBoot::Off,
        "[embeddings].backfill_on_boot must win when env is unset"
    );
    // An unrecognised config value fails SAFE to Background.
    let cfg_bad = AppConfig {
        embeddings: Some(EmbeddingsSection {
            backfill_on_boot: Some("whenever".to_string()),
            ..EmbeddingsSection::default()
        }),
        ..AppConfig::default()
    };
    assert_eq!(
        cfg_bad.resolve_embed_backfill_on_boot(),
        BackfillOnBoot::Background,
        "an unrecognised value must fail SAFE to the non-blocking default"
    );
    // SAFETY: restore under the same lock.
    unsafe {
        match prev {
            Some(v) => std::env::set_var(ENV_EMBED_BACKFILL_ON_BOOT, v),
            None => std::env::remove_var(ENV_EMBED_BACKFILL_ON_BOOT),
        }
    }
}

#[test]
fn resolve_embed_backfill_on_boot_env_beats_config_3329() {
    let _g = env_var_lock();
    let prev = std::env::var_os(ENV_EMBED_BACKFILL_ON_BOOT);
    let cfg = AppConfig {
        embeddings: Some(EmbeddingsSection {
            backfill_on_boot: Some("off".to_string()),
            ..EmbeddingsSection::default()
        }),
        ..AppConfig::default()
    };
    // SAFETY: env mutation serialised by `_g`; restored below.
    unsafe {
        std::env::set_var(ENV_EMBED_BACKFILL_ON_BOOT, "blocking");
    }
    let resolved = cfg.resolve_embed_backfill_on_boot();
    // SAFETY: restore under the same lock, BEFORE asserting.
    unsafe {
        match prev {
            Some(v) => std::env::set_var(ENV_EMBED_BACKFILL_ON_BOOT, v),
            None => std::env::remove_var(ENV_EMBED_BACKFILL_ON_BOOT),
        }
    }
    assert_eq!(
        resolved,
        BackfillOnBoot::Blocking,
        "AI_MEMORY_EMBED_BACKFILL_ON_BOOT env MUST beat [embeddings].backfill_on_boot"
    );
}

#[test]
fn load_from_returns_default_for_missing_file() {
    // Non-existent path → default config.
    let cfg = AppConfig::load_from(Path::new("/non/existent/path.toml"));
    assert!(cfg.tier.is_none());
    assert!(cfg.db.is_none());
}

#[test]
fn load_from_returns_default_for_unparseable_toml() {
    // Garbage TOML → load_from prints a warning and returns default.
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    std::fs::write(tmp.path(), "this is not [valid toml]]]").unwrap();
    let cfg = AppConfig::load_from(tmp.path());
    assert!(cfg.tier.is_none());
}

#[test]
fn load_from_parses_valid_toml() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    std::fs::write(
        tmp.path(),
        r#"
            tier = "smart"
            db = "/disk.db"
        "#,
    )
    .unwrap();
    let cfg = AppConfig::load_from(tmp.path());
    assert_eq!(cfg.tier.as_deref(), Some("smart"));
    assert_eq!(cfg.db.as_deref(), Some("/disk.db"));
}

// -----------------------------------------------------------------
// #3166 — fail-closed boot resolution. Path-explicit and therefore
// env-free: the process-environment half (`AI_MEMORY_NO_CONFIG`, the
// exit-78 refusal, the orphan `./ai-memory.db`) is pinned end-to-end
// against the real binary by
// `tests/boot_fail_closed_config_3166.rs`, never by mutating this
// process's environment (the #2905 env-leak precedent).
// -----------------------------------------------------------------

#[test]
fn try_load_from_optional_returns_default_for_missing_file_3166() {
    // The documented "no config.toml -> compiled defaults" contract is
    // the ONE io arm that stays lenient.
    let cfg = AppConfig::try_load_from_optional(Path::new("/non/existent/path.toml"))
        .expect("a missing config must resolve to compiled defaults");
    assert!(cfg.tier.is_none());
    assert!(cfg.db.is_none());
}

#[test]
fn try_load_from_optional_propagates_parse_error_3166() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    std::fs::write(
        tmp.path(),
        "db = \"/var/lib/ai-memory/prod.db\"\nnot toml]]]",
    )
    .unwrap();
    let err = AppConfig::try_load_from_optional(tmp.path())
        .expect_err("a TOML syntax error must NOT resolve to compiled defaults");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("config parse error"),
        "expected the parse error to be surfaced; got {rendered}"
    );
    assert!(
        !rendered.contains("/var/lib/ai-memory/prod.db"),
        "#3277: toml Display must not echo the source line; got {rendered}"
    );
}

#[test]
fn try_load_from_optional_does_not_echo_api_key_on_toml_error_3277() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    std::fs::write(tmp.path(), "api_key = \"sekrit-must-not-leak\"unclosed\n").unwrap();
    let err = AppConfig::try_load_from_optional(tmp.path())
        .expect_err("malformed api_key TOML must refuse, not default");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("config parse error"),
        "expected a redacted parse error; got {rendered}"
    );
    assert!(
        !rendered.contains("sekrit-must-not-leak"),
        "#3277: boot parse error must not echo api_key; got {rendered}"
    );
}

#[test]
fn try_load_from_optional_propagates_non_notfound_io_error_3166() {
    // A DIRECTORY where the config should be: `read_to_string` fails
    // with `EISDIR`, which is NOT `NotFound`. Deterministic on every
    // runner (unlike a mode-000 file, which a root runner can read).
    let tmp = tempfile::tempdir().unwrap();
    let as_dir = tmp.path().join("config.toml");
    std::fs::create_dir(&as_dir).unwrap();
    let err = AppConfig::try_load_from_optional(&as_dir)
        .expect_err("a non-NotFound io error must be surfaced, not swallowed");
    assert!(
        format!("{err:#}").contains("reading config"),
        "expected the io error to carry its context; got {err:#}"
    );
}

#[test]
fn try_load_from_optional_preserves_the_configured_db_3166() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    std::fs::write(tmp.path(), "db = \"/var/lib/ai-memory/prod.db\"\n").unwrap();
    let cfg = AppConfig::try_load_from_optional(tmp.path()).expect("valid config");
    assert_eq!(cfg.db.as_deref(), Some("/var/lib/ai-memory/prod.db"));
    // The regression this whole issue is about: the resolved db must be
    // the configured one, never the relative `ai-memory.db` fallback.
    assert_eq!(
        cfg.effective_db(Path::new("ai-memory.db")),
        PathBuf::from("/var/lib/ai-memory/prod.db")
    );
}

// -----------------------------------------------------------------
// v0.7 I5 — auto_extract opt-in resolver
// -----------------------------------------------------------------

#[test]
fn auto_extract_default_off_when_no_namespaces_block() {
    let cfg = TranscriptsConfig::default();
    assert!(!cfg.auto_extract_for("agent/claude"));
    assert!(!cfg.auto_extract_for("anything"));
}

#[test]
fn auto_extract_exact_namespace_match_wins() {
    let mut nss = std::collections::HashMap::new();
    nss.insert(
        "agent/claude".into(),
        TranscriptNamespaceConfig {
            auto_extract: Some(true),
            ..Default::default()
        },
    );
    // Wildcard says "off" — exact match must still flip it on.
    nss.insert(
        "*".into(),
        TranscriptNamespaceConfig {
            auto_extract: Some(false),
            ..Default::default()
        },
    );
    let cfg = TranscriptsConfig {
        namespaces: Some(nss),
        ..Default::default()
    };
    assert!(cfg.auto_extract_for("agent/claude"));
    assert!(!cfg.auto_extract_for("agent/gpt"));
}

#[test]
fn auto_extract_prefix_match_then_wildcard_fallback() {
    let mut nss = std::collections::HashMap::new();
    nss.insert(
        "team/security/*".into(),
        TranscriptNamespaceConfig {
            auto_extract: Some(true),
            ..Default::default()
        },
    );
    nss.insert(
        "*".into(),
        TranscriptNamespaceConfig {
            auto_extract: Some(false),
            ..Default::default()
        },
    );
    let cfg = TranscriptsConfig {
        namespaces: Some(nss),
        ..Default::default()
    };
    assert!(cfg.auto_extract_for("team/security/audit"));
    assert!(!cfg.auto_extract_for("team/eng/main"));
}

#[test]
fn auto_extract_unset_field_inherits_default_off() {
    // A namespace block that sets only TTL — auto_extract is None
    // and so falls through to the next layer (wildcard, then off).
    let mut nss = std::collections::HashMap::new();
    nss.insert(
        "agent/claude".into(),
        TranscriptNamespaceConfig {
            default_ttl_secs: Some(crate::SECS_PER_HOUR),
            auto_extract: None,
            ..Default::default()
        },
    );
    let cfg = TranscriptsConfig {
        namespaces: Some(nss),
        ..Default::default()
    };
    assert!(!cfg.auto_extract_for("agent/claude"));
}

// -----------------------------------------------------------------
// L1 fix (v0.7.0): unknown top-level keys WARN diagnostic
// -----------------------------------------------------------------
//
// The earlier Plan C bug planted `[memory]`, `[autonomous]`,
// `[governance]`, `[federation]` tables in the operator's
// config.toml — none of them are real `AppConfig` fields, so serde
// silently dropped them and the operator's intent never reached the
// daemon. v0.7.0 L1 WARNed on the top level only; #3715 REFUSES at
// every level. This is the one deliberate ignore-unknown pin the
// corpus census found, flipped to the refusal it now guards.

/// #3715 — an unknown key (top-level or nested) REFUSES the boot
/// loader with a message naming the path, the nearest accepted
/// sibling and the repair command; the fail-open `load_from` takes
/// its compiled-defaults arm instead of loading the rest silently.
#[test]
fn unknown_keys_refuse_the_boot_loader_at_every_level() {
    let toml_src = "tier = \"autonomous\"\n\n[memory]\ntier = \"ignored\"\n\n[storage]\ndb_mmap_size_byte = 1\n";
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("create temp file");
    std::fs::write(tmp.path(), toml_src).expect("write temp config");

    let err = AppConfig::try_load_from_optional(tmp.path())
        .expect_err("unknown keys must refuse the boot loader")
        .to_string();
    assert!(err.contains("`memory`"), "{err}");
    assert!(err.contains("`storage.db_mmap_size_byte`"), "{err}");
    assert!(
        err.contains("db_mmap_size_bytes"),
        "nearest sibling named: {err}"
    );
    assert!(
        err.contains("config check --file"),
        "repair command named: {err}"
    );

    // The fail-open loader must not load HALF the file either.
    let cfg = AppConfig::load_from(tmp.path());
    assert_eq!(cfg.tier, None, "load_from falls back to compiled defaults");

    // Carve-out 1: the same document parses through `toml::Value` for
    // the repair tools — refusal lives ONLY in the AppConfig funnel.
    assert!(toml::from_str::<toml::Value>(toml_src).is_ok());
}

/// #3715 / #2445 — the EGRESS loader (`backup` / `export`) applies every
/// KNOWN key (so `db` is the configured one, never the relative default)
/// and returns the refusal text as a WARN instead of refusing; a clean
/// file yields no WARN; a MALFORMED file still errors (that is not an
/// unknown key, it is an unparseable config).
#[test]
fn egress_loader_applies_known_keys_and_warns_on_unknown_ones() {
    let toml_src =
        "tier = \"keyword\"\ndb = \"/srv/ai-memory/live.db\"\n\n[memory]\ntier = \"x\"\n";
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("create temp file");
    std::fs::write(tmp.path(), toml_src).expect("write temp config");
    assert!(
        AppConfig::try_load_from_optional(tmp.path()).is_err(),
        "boot refuses"
    );
    let (cfg, warn) =
        AppConfig::try_load_from_optional_for_egress(tmp.path()).expect("egress loads");
    assert_eq!(
        cfg.db.as_deref(),
        Some("/srv/ai-memory/live.db"),
        "the CONFIGURED db, not the default"
    );
    assert_eq!(cfg.tier.as_deref(), Some("keyword"));
    let warn = warn.expect("the refusal text is returned as a WARN");
    assert!(warn.contains("`memory`"), "{warn}");

    std::fs::write(tmp.path(), "tier = \"keyword\"\n").unwrap();
    let (_, warn) = AppConfig::try_load_from_optional_for_egress(tmp.path()).unwrap();
    assert!(warn.is_none(), "a clean file has nothing to warn about");

    std::fs::write(tmp.path(), "tier = \"unclosed\n").unwrap();
    assert!(
        AppConfig::try_load_from_optional_for_egress(tmp.path()).is_err(),
        "malformed TOML still errors"
    );

    let missing = tmp.path().with_extension("absent");
    let (cfg, warn) = AppConfig::try_load_from_optional_for_egress(&missing).unwrap();
    assert!(
        cfg.db.is_none() && warn.is_none(),
        "a missing file is compiled defaults"
    );
}

/// #3715 — a clean config (every key accepted, secrets included)
/// still loads through both loaders.
#[test]
fn clean_config_loads_unchanged_under_unknown_key_refusal() {
    let toml_src = "schema_version = 2\ntier = \"autonomous\"\napi_key = \"k\"\n\n[deployment]\nshape = \"team\"\n\n[storage]\ndb_mmap_size_bytes = 1\n";
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("create temp file");
    std::fs::write(tmp.path(), toml_src).expect("write temp config");
    let cfg = AppConfig::try_load_from_optional(tmp.path()).expect("clean config loads");
    assert_eq!(cfg.tier.as_deref(), Some("autonomous"));
    assert_eq!(cfg.effective_shape(), DeploymentShape::Team);
    let cfg = AppConfig::load_from(tmp.path());
    assert_eq!(cfg.tier.as_deref(), Some("autonomous"));
}

/// Every field in `AppConfig` is in the schema-derived accepted set
/// (#3715), so a field whose type forgot `schemars::JsonSchema` cannot
/// make the loader refuse a legitimate key. Serialises a
/// fully-populated `AppConfig` and asserts every emitted top-level key
/// is a prefix of an accepted leaf.
#[test]
fn schema_derived_accepted_keys_cover_every_appconfig_field() {
    // Build an AppConfig with every Option populated so serde emits
    // every field. We only need the keys, not the values, so
    // default placeholder sub-structs are fine.
    let cfg = AppConfig {
        wake_hub: Some(WakeHubConfig::default()),
        a2a: Some(A2aConfig::default()),
        tier: Some("keyword".into()),
        db: Some(String::new()),
        ollama_url: Some(String::new()),
        embed_url: Some(String::new()),
        embedding_model: Some(String::new()),
        llm_model: Some(String::new()),
        auto_tag_model: Some(String::new()),
        cross_encoder: Some(false),
        default_namespace: Some(String::new()),
        max_memory_mb: Some(0),
        ttl: Some(TtlConfig::default()),
        archive_on_gc: Some(false),
        api_key: Some(String::new()),
        archive_max_days: Some(0),
        identity: Some(IdentityConfig::default()),
        scoring: Some(RecallScoringConfig::default()),
        autonomous_hooks: Some(false),
        logging: Some(LoggingConfig::default()),
        audit: Some(AuditConfig::default()),
        boot: Some(BootConfig::default()),
        mcp: Some(McpConfig::default()),
        swarm_guard: Some(crate::swarm_guard::SwarmGuardConfig::default()),
        permissions: Some(PermissionsConfig::default()),
        capabilities: Some(CapabilitiesConfig::default()),
        transcripts: Some(TranscriptsConfig::default()),
        hooks: Some(HooksConfig::default()),
        security: Some(SecurityConfig::default()),
        subscriptions: Some(SubscriptionsConfig::default()),
        postgres_statement_timeout_secs: Some(30),
        postgres_pool_max_connections: Some(16),
        postgres_pool_min_connections: Some(2),
        postgres_acquire_timeout_secs: Some(30),
        request_timeout_secs: Some(60),
        llm_call_timeout_secs: Some(30),
        verify: Some(VerifyConfig::default()),
        mcp_federation_forward_url: Some(String::new()),
        agents: Some(AgentsConfig::default()),
        governance: Some(GovernanceConfig::default()),
        confidence: Some(ConfidenceConfig::default()),
        admin: Some(AdminConfig::default()),
        monitoring: Some(crate::models::config_section_types::MonitoringConfig::default()),
        // v0.7.x (#1146) — enterprise configuration sections.
        schema_version: Some(2),
        llm: Some(LlmSection::default()),
        decision: Some(crate::models::config_section_types::DecisionSection::default()),
        embeddings: Some(EmbeddingsSection::default()),
        reranker: Some(RerankerSection::default()),
        curator: Some(CuratorSection::default()),
        storage: Some(StorageSection::default()),
        limits: Some(LimitsSection::default()),
        encryption: Some(EncryptionSection::default()),
        deployment: Some(DeploymentSection::default()),
        corroboration: Some(crate::models::config_section_types::CorroborationConfig::default()),
        tls: Some(TlsSection::default()),
    };

    let serialised = toml::to_string(&cfg).expect("serialise AppConfig to TOML");
    let value: toml::Value = toml::from_str(&serialised).expect("re-parse serialised AppConfig");
    let table = value.as_table().expect("serialised AppConfig is a table");

    // #3715 — the accepted set is derived from the schema, so parity is
    // "every serialised top-level field is a prefix of an accepted leaf".
    let leaves = unknown_keys::accepted_leaf_keys();
    for key in table.keys() {
        assert!(
            leaves
                .iter()
                .any(|l| l == key || l.starts_with(&format!("{key}."))),
            "AppConfig field `{key}` is missing from the schema-derived accepted set — \
             does its type derive `schemars::JsonSchema`?",
        );
    }
}
