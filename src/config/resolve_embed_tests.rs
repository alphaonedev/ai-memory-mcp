// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(deprecated)]

use super::sections_tests::{empty_app_config, scrub_embed_env, scrub_llm_env};
use super::*;

fn env_var_lock() -> std::sync::MutexGuard<'static, ()> {
    super::test_env_lock()
}

#[test]

fn resolved_embeddings_1598_debug_redacts_api_key() {
    let _g = env_var_lock();
    scrub_llm_env();
    scrub_embed_env();
    unsafe {
        std::env::set_var(ENV_EMBED_API_KEY, "super-secret-embed-key");
    }
    let mut cfg = empty_app_config();
    cfg.embeddings = Some(EmbeddingsSection {
        backend: Some("openrouter".into()),
        ..EmbeddingsSection::default()
    });
    let resolved = cfg.resolve_embeddings();
    let debugged = format!("{resolved:?}");
    assert!(
        !debugged.contains("super-secret-embed-key"),
        "Debug must never leak the key: {debugged}"
    );
    assert!(
        debugged.contains(crate::REDACTED_PLACEHOLDER),
        "Debug must show the redaction placeholder: {debugged}"
    );
    scrub_embed_env();
}

#[test]
fn validate_secret_handling_1598_rejects_inline_embeddings_api_key() {
    let mut cfg = empty_app_config();
    cfg.embeddings = Some(EmbeddingsSection {
        backend: Some("openrouter".into()),
        api_key: Some("embed-INLINE-SECRET".into()),
        ..EmbeddingsSection::default()
    });
    let err = cfg
        .validate_secret_handling()
        .expect_err("inline [embeddings].api_key must be rejected");
    assert!(
        err.contains("api_key") && err.contains("forbidden") && err.contains("[embeddings]"),
        "error must name the field, section, and policy: {err}"
    );
}

#[test]
fn validate_secret_handling_1598_rejects_embeddings_env_and_file_both_set() {
    let mut cfg = empty_app_config();
    cfg.embeddings = Some(EmbeddingsSection {
        api_key_env: Some("EMBED_KEY".into()),
        api_key_file: Some("/etc/embed.key".into()),
        ..EmbeddingsSection::default()
    });
    let err = cfg
        .validate_secret_handling()
        .expect_err("[embeddings] env+file mutex must be enforced");
    assert!(
        err.contains("[embeddings].api_key_env") && err.contains("[embeddings].api_key_file"),
        "error must call out the mutex: {err}"
    );
}

#[test]
fn is_api_embed_backend_1598_classification() {
    // "ollama" is the ONLY non-API backend (case/space tolerant).
    assert!(!is_api_embed_backend(crate::llm::BACKEND_OLLAMA));
    assert!(!is_api_embed_backend(" Ollama "));
    // Every #1067 alias + the generic escape hatch is an API backend.
    for api in ["openrouter", "openai", "gemini", "openai-compatible"] {
        assert!(is_api_embed_backend(api), "{api} must classify as API");
    }
}

#[test]
fn known_embedding_dims_1598_gemini_and_granite_entries() {
    assert_eq!(
        canonical_embedding_dim("google/gemini-embedding-2"),
        Some(3072)
    );
    assert_eq!(canonical_embedding_dim("gemini-embedding-2"), Some(3072));
    assert_eq!(
        canonical_embedding_dim("ibm-granite/granite-embedding-125m-english"),
        Some(768)
    );
    assert_eq!(canonical_embedding_dim("granite-embedding"), Some(768));
}

// ── #1579 B7 — `[storage].db_mmap_size_bytes` / AI_MEMORY_DB_MMAP_SIZE ──

#[test]
fn resolve_storage_1579_mmap_compiled_default() {
    let _g = env_var_lock();
    unsafe {
        std::env::remove_var(ENV_DB_MMAP_SIZE);
    }
    let cfg = empty_app_config();
    let resolved = cfg.resolve_storage();
    assert_eq!(
        resolved.db_mmap_size_bytes,
        crate::storage::DEFAULT_DB_MMAP_SIZE_BYTES,
        "no env + no section must bottom out on the compiled 256 MiB default"
    );
}

#[test]
fn resolve_storage_carries_but_does_not_enforce_max_memory_mb_fbl13() {
    // FBL-13 — the legacy `max_memory_mb` flat field resolves onto
    // ResolvedStorage (the produced field is what is dead — no consumer),
    // and the resolve path is reachable with the WARN branch taken. This
    // pins that setting the knob does NOT error and is carried verbatim
    // (removing the field is a separate vote-gated wire change).
    let _g = env_var_lock();
    let mut cfg = empty_app_config();
    cfg.max_memory_mb = Some(64);
    let resolved = cfg.resolve_storage();
    assert_eq!(
        resolved.max_memory_mb,
        Some(64),
        "legacy max_memory_mb must still resolve onto ResolvedStorage (it is \
         the produced-but-unconsumed field that is dead, not the parse)"
    );
    // A config with no max_memory_mb leaves it None (WARN branch not taken).
    let bare = empty_app_config();
    assert_eq!(bare.resolve_storage().max_memory_mb, None);
}

#[test]
fn resolve_storage_1579_mmap_env_overrides_config() {
    let _g = env_var_lock();
    unsafe {
        std::env::set_var(ENV_DB_MMAP_SIZE, "1048576");
    }
    let mut cfg = empty_app_config();
    cfg.storage = Some(StorageSection {
        db_mmap_size_bytes: Some(2_097_152),
        ..StorageSection::default()
    });
    let resolved = cfg.resolve_storage();
    assert_eq!(
        resolved.db_mmap_size_bytes, 1_048_576,
        "env must beat the [storage] section"
    );
    unsafe {
        std::env::remove_var(ENV_DB_MMAP_SIZE);
    }
}

#[test]
fn resolve_storage_1579_mmap_config_zero_disables() {
    let _g = env_var_lock();
    unsafe {
        std::env::remove_var(ENV_DB_MMAP_SIZE);
    }
    let mut cfg = empty_app_config();
    cfg.storage = Some(StorageSection {
        db_mmap_size_bytes: Some(0),
        ..StorageSection::default()
    });
    let resolved = cfg.resolve_storage();
    assert_eq!(
        resolved.db_mmap_size_bytes, 0,
        "explicit 0 (mmap disabled) is a deliberate operator choice and must be honoured"
    );
}

#[test]
fn resolve_storage_1579_mmap_garbage_falls_through() {
    let _g = env_var_lock();
    unsafe {
        std::env::set_var(ENV_DB_MMAP_SIZE, "not-a-number");
    }
    let mut cfg = empty_app_config();
    cfg.storage = Some(StorageSection {
        db_mmap_size_bytes: Some(-5),
        ..StorageSection::default()
    });
    let resolved = cfg.resolve_storage();
    assert_eq!(
        resolved.db_mmap_size_bytes,
        crate::storage::DEFAULT_DB_MMAP_SIZE_BYTES,
        "unparseable env + negative section value must both fall through to the compiled default"
    );
    unsafe {
        std::env::remove_var(ENV_DB_MMAP_SIZE);
    }
}

// ── #1463 Tier 1 — `[logging].sink` / AI_MEMORY_LOG_SINK ladder ──

#[test]
fn log_sink_from_str_opt_and_as_str_roundtrip() {
    assert_eq!(LogSink::from_str_opt("file"), Some(LogSink::File));
    assert_eq!(LogSink::from_str_opt("STDOUT"), Some(LogSink::Stdout));
    assert_eq!(LogSink::from_str_opt("  Stdout  "), Some(LogSink::Stdout));
    // #1765 Tier 2 — `syslog` now parses in every build (the fail-closed-
    // when-not-compiled check lives at the init_file_logging consumer).
    assert_eq!(LogSink::from_str_opt("syslog"), Some(LogSink::Syslog));
    assert_eq!(LogSink::from_str_opt("  SYSLOG "), Some(LogSink::Syslog));
    // journald was DROPPED from #1765's re-scope (Linux-only, can't be
    // OS-agnostic); it is not a recognized sink.
    assert_eq!(
        LogSink::from_str_opt("journald"),
        None,
        "journald dropped (Linux-only); not OS-agnostic"
    );
    assert_eq!(LogSink::from_str_opt("garbage"), None);
    assert_eq!(LogSink::File.as_str(), "file");
    assert_eq!(LogSink::Stdout.as_str(), "stdout");
    assert_eq!(LogSink::Syslog.as_str(), "syslog");
    assert_eq!(LogSink::default(), LogSink::File);
}

#[test]
fn resolve_log_sink_compiled_default_is_file() {
    let _g = env_var_lock();
    unsafe {
        std::env::remove_var(ENV_LOG_SINK);
    }
    assert_eq!(
        resolve_log_sink(&LoggingConfig::default()),
        LogSink::File,
        "no env + no [logging].sink must bottom out on file (byte-identical to pre-#1463)"
    );
}

#[test]
fn resolve_log_sink_section_selects_stdout() {
    let _g = env_var_lock();
    unsafe {
        std::env::remove_var(ENV_LOG_SINK);
    }
    let cfg = LoggingConfig {
        sink: Some("stdout".to_string()),
        ..LoggingConfig::default()
    };
    assert_eq!(resolve_log_sink(&cfg), LogSink::Stdout);
}

#[test]
fn resolve_log_sink_env_overrides_section() {
    let _g = env_var_lock();
    unsafe {
        std::env::set_var(ENV_LOG_SINK, "file");
    }
    let cfg = LoggingConfig {
        sink: Some("stdout".to_string()),
        ..LoggingConfig::default()
    };
    assert_eq!(
        resolve_log_sink(&cfg),
        LogSink::File,
        "env must beat the [logging].sink section"
    );
    unsafe {
        std::env::remove_var(ENV_LOG_SINK);
    }
}

#[test]
fn resolve_log_sink_garbage_falls_through() {
    let _g = env_var_lock();
    // Unparseable env falls THROUGH to the section (mirrors mmap/age).
    unsafe {
        std::env::set_var(ENV_LOG_SINK, "not-a-sink");
    }
    let cfg = LoggingConfig {
        sink: Some("stdout".to_string()),
        ..LoggingConfig::default()
    };
    assert_eq!(
        resolve_log_sink(&cfg),
        LogSink::Stdout,
        "garbage env falls through to the section value"
    );
    // Garbage at BOTH layers bottoms out on the compiled default.
    let cfg_bad = LoggingConfig {
        sink: Some("also-bad".to_string()),
        ..LoggingConfig::default()
    };
    assert_eq!(resolve_log_sink(&cfg_bad), LogSink::File);
    unsafe {
        std::env::remove_var(ENV_LOG_SINK);
    }
}

// ── #1590 — `[storage].default_namespace` explicit-vs-compiled provenance ──

/// #1590 regression — `resolve_storage` distinguishes an EXPLICIT
/// operator `default_namespace` (section or legacy flat field)
/// from the compiled `"global"` fallback, and
/// `explicit_default_namespace()` only reports the former.
#[test]
fn resolve_storage_default_namespace_provenance_1590() {
    let _g = env_var_lock();
    // Unconfigured: compiled default, NOT explicit.
    let cfg = empty_app_config();
    let resolved = cfg.resolve_storage();
    assert_eq!(resolved.default_namespace, crate::DEFAULT_NAMESPACE);
    assert_eq!(
        resolved.default_namespace_source,
        ConfigSource::CompiledDefault
    );
    assert_eq!(resolved.explicit_default_namespace(), None);

    // A [storage] section WITHOUT default_namespace is still NOT
    // explicit (the section-level `source` tag says Config, which
    // is exactly why the per-field tag exists).
    let mut cfg = empty_app_config();
    cfg.storage = Some(StorageSection {
        archive_on_gc: Some(true),
        ..StorageSection::default()
    });
    let resolved = cfg.resolve_storage();
    assert_eq!(resolved.explicit_default_namespace(), None);
    assert_eq!(
        resolved.default_namespace_source,
        ConfigSource::CompiledDefault
    );

    // Explicit [storage].default_namespace → Config provenance.
    let mut cfg = empty_app_config();
    cfg.storage = Some(StorageSection {
        default_namespace: Some("alphaone".to_string()),
        ..StorageSection::default()
    });
    let resolved = cfg.resolve_storage();
    assert_eq!(resolved.default_namespace, "alphaone");
    assert_eq!(resolved.default_namespace_source, ConfigSource::Config);
    assert_eq!(resolved.explicit_default_namespace(), Some("alphaone"));

    // Legacy flat field → Legacy provenance, still explicit.
    #[allow(deprecated)]
    let resolved = {
        let mut cfg = empty_app_config();
        cfg.default_namespace = Some("legacy-ns".to_string());
        cfg.resolve_storage()
    };
    assert_eq!(resolved.default_namespace, "legacy-ns");
    assert_eq!(resolved.default_namespace_source, ConfigSource::Legacy);
    assert_eq!(resolved.explicit_default_namespace(), Some("legacy-ns"));

    // Whitespace-only is treated as unset (not explicit).
    let mut cfg = empty_app_config();
    cfg.storage = Some(StorageSection {
        default_namespace: Some("   ".to_string()),
        ..StorageSection::default()
    });
    let resolved = cfg.resolve_storage();
    assert_eq!(resolved.explicit_default_namespace(), None);
}

/// #1590 regression — the process-wide seeded slot round-trips,
/// filters blank values, and clears back to the unconfigured state.
#[test]
fn configured_default_namespace_seed_and_clear_1590() {
    let _gate = lock_configured_default_namespace_for_test();
    set_configured_default_namespace(Some("alphaone".to_string()));
    assert_eq!(
        configured_default_namespace().as_deref(),
        Some("alphaone"),
        "seeded value must be readable process-wide"
    );
    set_configured_default_namespace(Some("  ".to_string()));
    assert_eq!(
        configured_default_namespace(),
        None,
        "blank seeds are filtered to the unconfigured state"
    );
    set_configured_default_namespace(Some("ns2".to_string()));
    set_configured_default_namespace(None);
    assert_eq!(configured_default_namespace(), None, "clear resets");
}

#[test]
fn resolve_reranker_1146_folds_legacy_cross_encoder() {
    let _g = env_var_lock();
    let mut cfg = AppConfig::default();
    cfg.cross_encoder = Some(true);
    let resolved = cfg.resolve_reranker();
    assert!(resolved.enabled);
    assert_eq!(resolved.model, "ms-marco-MiniLM-L-6-v2");
    assert_eq!(resolved.source, ConfigSource::Legacy);
}

#[test]
fn curator_reflection_namespace_enabled_1671() {
    use std::collections::HashMap;
    // No [curator] section → conservative default false (the
    // pre-#1671 inert-but-safe --all-namespaces posture).
    let bare = AppConfig::default();
    assert!(!bare.reflection_namespace_enabled("team/eng"));

    let mut ns_map = HashMap::new();
    ns_map.insert(
        "team/eng".to_string(),
        crate::curator::reflection_pass::ReflectionPassConfig {
            enabled: true,
            max_depth: None,
        },
    );
    ns_map.insert(
        "team/ops".to_string(),
        crate::curator::reflection_pass::ReflectionPassConfig {
            enabled: false,
            max_depth: None,
        },
    );
    let cfg = AppConfig {
        curator: Some(CuratorSection {
            transcript_classify_enabled: None,
            reflection_namespaces: Some(ns_map),
            confidence_decay_half_life_days: None,
            compaction: None,
        }),
        ..AppConfig::default()
    };
    assert!(
        cfg.reflection_namespace_enabled("team/eng"),
        "#1671: enabled=true namespace participates"
    );
    assert!(
        !cfg.reflection_namespace_enabled("team/ops"),
        "#1671: enabled=false namespace is skipped"
    );
    assert!(
        !cfg.reflection_namespace_enabled("team/unlisted"),
        "#1671: namespace with no entry is skipped"
    );
}

#[test]
fn curator_confidence_decay_half_life_resolver_n15() {
    use std::collections::HashMap;
    // No config → compiled default.
    let bare = AppConfig::default();
    assert!(
        (bare.confidence_decay_half_life_for("team/eng")
            - crate::confidence::DEFAULT_HALF_LIFE_DAYS)
            .abs()
            < f64::EPSILON
    );

    let mut hl = HashMap::new();
    hl.insert("team/eng".to_string(), 14.0_f64);
    hl.insert("team/bad".to_string(), -5.0_f64); // non-positive → falls through
    hl.insert("team/nan".to_string(), f64::NAN); // non-finite → falls through
    let cfg = AppConfig {
        curator: Some(CuratorSection {
            transcript_classify_enabled: None,
            reflection_namespaces: None,
            confidence_decay_half_life_days: Some(hl),
            compaction: None,
        }),
        ..AppConfig::default()
    };
    assert!((cfg.confidence_decay_half_life_for("team/eng") - 14.0).abs() < f64::EPSILON);
    assert!(
        (cfg.confidence_decay_half_life_for("team/bad")
            - crate::confidence::DEFAULT_HALF_LIFE_DAYS)
            .abs()
            < f64::EPSILON,
        "n15: non-positive override falls through to the default"
    );
    assert!(
        (cfg.confidence_decay_half_life_for("team/nan")
            - crate::confidence::DEFAULT_HALF_LIFE_DAYS)
            .abs()
            < f64::EPSILON,
        "n15: non-finite override falls through to the default"
    );
    // The boot-seed snapshot keeps only the admissible entries.
    let snap = cfg.confidence_decay_half_life_overrides();
    assert_eq!(snap.len(), 1, "only the finite positive entry survives");
    assert!((snap["team/eng"] - 14.0).abs() < f64::EPSILON);
}

/// #1749 — `[curator.compaction].enabled` config-field resolution (the env
/// layer is covered by `tests/config_precedence.rs`). Absent → false;
/// explicit true/false honored.
#[test]
fn curator_compaction_enabled_resolver_1749() {
    // No config / no env → compiled default false.
    let bare = AppConfig::default();
    assert!(
        !bare.resolve_compaction_enabled(),
        "default-off opt-in posture"
    );

    let on = AppConfig {
        curator: Some(CuratorSection {
            transcript_classify_enabled: None,
            reflection_namespaces: None,
            confidence_decay_half_life_days: None,
            compaction: Some(CuratorCompactionSection {
                enabled: Some(true),
                cosine_threshold: None,
            }),
        }),
        ..AppConfig::default()
    };
    assert!(
        on.resolve_compaction_enabled(),
        "[curator.compaction].enabled=true"
    );

    let off = AppConfig {
        curator: Some(CuratorSection {
            transcript_classify_enabled: None,
            reflection_namespaces: None,
            confidence_decay_half_life_days: None,
            compaction: Some(CuratorCompactionSection {
                enabled: Some(false),
                cosine_threshold: None,
            }),
        }),
        ..AppConfig::default()
    };
    assert!(!off.resolve_compaction_enabled(), "explicit false honored");

    // Section present but enabled omitted → false.
    let omitted = AppConfig {
        curator: Some(CuratorSection {
            transcript_classify_enabled: None,
            reflection_namespaces: None,
            confidence_decay_half_life_days: None,
            compaction: Some(CuratorCompactionSection {
                enabled: None,
                cosine_threshold: None,
            }),
        }),
        ..AppConfig::default()
    };
    assert!(
        !omitted.resolve_compaction_enabled(),
        "omitted enabled → false"
    );
}

#[test]
fn transcript_classify_enabled_resolver_1393() {
    // #1393 sub-unit 2 — config-layer resolution (env layer is process-
    // global and asserted by the resolver's shared ladder; mirrors the
    // compaction resolver test which is also config-only).
    let bare = AppConfig::default();
    assert!(
        !bare.resolve_transcript_classify_enabled(),
        "default-off opt-in posture"
    );

    let on = AppConfig {
        curator: Some(CuratorSection {
            transcript_classify_enabled: Some(true),
            reflection_namespaces: None,
            confidence_decay_half_life_days: None,
            compaction: None,
        }),
        ..AppConfig::default()
    };
    assert!(
        on.resolve_transcript_classify_enabled(),
        "[curator].transcript_classify_enabled=true"
    );

    let off = AppConfig {
        curator: Some(CuratorSection {
            transcript_classify_enabled: Some(false),
            reflection_namespaces: None,
            confidence_decay_half_life_days: None,
            compaction: None,
        }),
        ..AppConfig::default()
    };
    assert!(
        !off.resolve_transcript_classify_enabled(),
        "explicit false honored"
    );

    // Section present but the field omitted → false.
    let omitted = AppConfig {
        curator: Some(CuratorSection {
            transcript_classify_enabled: None,
            reflection_namespaces: None,
            confidence_decay_half_life_days: None,
            compaction: None,
        }),
        ..AppConfig::default()
    };
    assert!(
        !omitted.resolve_transcript_classify_enabled(),
        "omitted field → false"
    );
}

/// #1750 — resolve the consolidation cosine gate. Ladder:
/// `AI_MEMORY_COMPACTION_COSINE_THRESHOLD` env > `[curator.compaction]`
/// config > compiled default 0.75; out-of-range / unparseable falls through.
#[test]
fn curator_compaction_cosine_threshold_resolver_1750() {
    // Default (no env, no config) → 0.75.
    let default_cfg = AppConfig::default();
    assert!(
        (default_cfg.resolve_compaction_cosine_threshold()
            - crate::curator::cluster::DEFAULT_COSINE_THRESHOLD)
            .abs()
            < f32::EPSILON,
        "default → DEFAULT_COSINE_THRESHOLD (0.75)"
    );

    // Config value honored.
    let cfg = AppConfig {
        curator: Some(CuratorSection {
            transcript_classify_enabled: None,
            reflection_namespaces: None,
            confidence_decay_half_life_days: None,
            compaction: Some(CuratorCompactionSection {
                enabled: None,
                cosine_threshold: Some(0.9),
            }),
        }),
        ..AppConfig::default()
    };
    assert!(
        (cfg.resolve_compaction_cosine_threshold() - 0.9).abs() < f32::EPSILON,
        "config value honored"
    );

    // Out-of-range config value (> 1.0) falls through to default.
    let bad = AppConfig {
        curator: Some(CuratorSection {
            transcript_classify_enabled: None,
            reflection_namespaces: None,
            confidence_decay_half_life_days: None,
            compaction: Some(CuratorCompactionSection {
                enabled: None,
                cosine_threshold: Some(1.5),
            }),
        }),
        ..AppConfig::default()
    };
    assert!(
        (bad.resolve_compaction_cosine_threshold()
            - crate::curator::cluster::DEFAULT_COSINE_THRESHOLD)
            .abs()
            < f32::EPSILON,
        "out-of-range config → default"
    );
}

/// #1604 — rerank sequence-cap ladder: env >
/// `[reranker].max_seq_tokens` > compiled default, with zero /
/// unparseable / above-model-ceiling values falling through.
#[test]
fn resolve_reranker_1604_max_seq_ladder() {
    let _g = env_var_lock();
    unsafe { std::env::remove_var(ENV_RERANK_MAX_SEQ) };

    // Compiled default when nothing is configured.
    let cfg = AppConfig::default();
    assert_eq!(
        cfg.resolve_reranker().max_seq_tokens,
        crate::reranker::RERANK_MAX_SEQ_DEFAULT
    );

    // Config layer wins over the compiled default.
    let mut cfg = AppConfig::default();
    cfg.reranker = Some(RerankerSection {
        max_seq_tokens: Some(128),
        ..RerankerSection::default()
    });
    assert_eq!(cfg.resolve_reranker().max_seq_tokens, 128);

    // Env wins over config.
    unsafe { std::env::set_var(ENV_RERANK_MAX_SEQ, "192") };
    assert_eq!(cfg.resolve_reranker().max_seq_tokens, 192);

    // Garbage env falls through to config.
    unsafe { std::env::set_var(ENV_RERANK_MAX_SEQ, "not-a-number") };
    assert_eq!(cfg.resolve_reranker().max_seq_tokens, 128);

    // Zero env falls through to config.
    unsafe { std::env::set_var(ENV_RERANK_MAX_SEQ, "0") };
    assert_eq!(cfg.resolve_reranker().max_seq_tokens, 128);

    // Above the model ceiling falls through to config.
    unsafe {
        std::env::set_var(
            ENV_RERANK_MAX_SEQ,
            (crate::reranker::CROSS_ENCODER_MAX_SEQ + 1).to_string(),
        );
    }
    assert_eq!(cfg.resolve_reranker().max_seq_tokens, 128);

    // Above-ceiling CONFIG value falls through to the compiled
    // default (no admissible layer remains).
    unsafe { std::env::remove_var(ENV_RERANK_MAX_SEQ) };
    let mut cfg = AppConfig::default();
    cfg.reranker = Some(RerankerSection {
        max_seq_tokens: Some(crate::reranker::CROSS_ENCODER_MAX_SEQ + 1),
        ..RerankerSection::default()
    });
    assert_eq!(
        cfg.resolve_reranker().max_seq_tokens,
        crate::reranker::RERANK_MAX_SEQ_DEFAULT
    );

    unsafe { std::env::remove_var(ENV_RERANK_MAX_SEQ) };
}

#[test]
fn resolved_llm_1146_debug_redacts_api_key() {
    let resolved = ResolvedLlm {
        backend: "xai".into(),
        model: "grok-4.3".into(),
        base_url: "https://api.x.ai/v1".into(),
        api_key: Some("SUPER-SECRET-DONT-LEAK".into()),
        api_key_source: KeySource::ProcessEnv,
        source: ConfigSource::Env,
    };
    let dbg = format!("{resolved:?}");
    assert!(
        !dbg.contains("SUPER-SECRET-DONT-LEAK"),
        "Debug impl must redact the api_key: {dbg}"
    );
    assert!(
        dbg.contains("<redacted>"),
        "Debug impl must show <redacted> placeholder: {dbg}"
    );
}

/// #1454 (SEC, LOW) — a `{:?}` of an `AppConfig` carrying the HTTP
/// `api_key` MUST NOT echo the secret. `skip_serializing` only
/// guarded the serde JSON path; the derived `Debug` leaked it. The
/// manual `Debug` impl redacts the field while preserving the rest.
#[test]
fn app_config_1454_debug_redacts_api_key() {
    let cfg = AppConfig {
        tier: Some("autonomous".into()),
        api_key: Some("HTTP-BEARER-SUPER-SECRET".into()),
        ..AppConfig::default()
    };
    let dbg = format!("{cfg:?}");
    assert!(
        !dbg.contains("HTTP-BEARER-SUPER-SECRET"),
        "AppConfig Debug must redact api_key: {dbg}"
    );
    assert!(
        dbg.contains("<redacted>"),
        "AppConfig Debug must show <redacted> placeholder: {dbg}"
    );
    // Non-secret fields still render so the impl stays useful.
    assert!(
        dbg.contains("autonomous"),
        "AppConfig Debug must still render non-secret fields: {dbg}"
    );
}

/// #1454 (SEC, LOW) — a `{:?}` of an `LlmSection` carrying an
/// inline (parse-time-rejected, but still constructable in-memory)
/// `api_key` MUST redact it; the env-var-name / file-path reference
/// fields stay verbatim because they are not secrets.
#[test]
fn llm_section_1454_debug_redacts_api_key() {
    let section = LlmSection {
        backend: Some("xai".into()),
        api_key: Some("LLM-INLINE-SUPER-SECRET".into()),
        api_key_env: Some("XAI_API_KEY".into()),
        ..LlmSection::default()
    };
    let dbg = format!("{section:?}");
    assert!(
        !dbg.contains("LLM-INLINE-SUPER-SECRET"),
        "LlmSection Debug must redact api_key: {dbg}"
    );
    assert!(
        dbg.contains("<redacted>"),
        "LlmSection Debug must show <redacted> placeholder: {dbg}"
    );
    assert!(
        dbg.contains("XAI_API_KEY"),
        "api_key_env (a name, not a secret) must stay verbatim: {dbg}"
    );
}
