// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(deprecated)]
#![allow(unsafe_code)]
use super::sections_tests::{empty_app_config, scrub_embed_env, scrub_llm_env};
use super::*;

fn env_var_lock() -> std::sync::MutexGuard<'static, ()> {
    super::test_env_lock()
}

#[test]

fn resolve_llm_explicit_url_precedence_and_generic_no_default_3811() {
    let _g = env_var_lock();
    scrub_llm_env();
    let cfg: AppConfig =
        toml::from_str("[llm]\nbackend = 'vllm'\nbase_url = 'https://configured.invalid/v1'\n")
            .unwrap();
    assert_eq!(
        cfg.resolve_llm(None, None, None).base_url,
        "https://configured.invalid/v1"
    );
    assert_eq!(
        cfg.resolve_llm(None, None, Some("https://cli.invalid/v1"))
            .base_url,
        "https://cli.invalid/v1"
    );
    let generic: AppConfig = toml::from_str("[llm]\nbackend = 'openai-compatible'\n").unwrap();
    assert!(generic.resolve_llm(None, None, None).base_url.is_empty());
    assert_eq!(
        generic
            .resolve_llm(None, None, Some("https://generic.invalid/v1"))
            .base_url,
        "https://generic.invalid/v1"
    );
}

#[test]
fn resolve_llm_1146_compiled_default_when_nothing_configured() {
    let _g = env_var_lock();
    scrub_llm_env();
    let cfg = empty_app_config();
    let resolved = cfg.resolve_llm(None, None, None);
    assert_eq!(resolved.backend, "ollama");
    assert_eq!(resolved.model, "gemma3:4b");
    assert_eq!(resolved.base_url, "http://localhost:11434");
    assert_eq!(resolved.source, ConfigSource::CompiledDefault);
    assert_eq!(resolved.api_key_source, KeySource::None);
    assert!(resolved.api_key().is_none());
}

#[test]
fn resolve_llm_1146_env_overrides_config_section() {
    let _g = env_var_lock();
    scrub_llm_env();
    unsafe {
        std::env::set_var("AI_MEMORY_LLM_BACKEND", "xai");
        std::env::set_var("AI_MEMORY_LLM_MODEL", "grok-99");
        std::env::set_var("AI_MEMORY_LLM_API_KEY", "env-key");
    }
    let mut cfg = empty_app_config();
    cfg.llm = Some(LlmSection {
        backend: Some("openai".into()),
        model: Some("gpt-4".into()),
        ..LlmSection::default()
    });
    let resolved = cfg.resolve_llm(None, None, None);
    assert_eq!(resolved.backend, "xai", "env must beat config");
    assert_eq!(resolved.model, "grok-99");
    assert_eq!(resolved.source, ConfigSource::Env);
    assert_eq!(resolved.api_key_source, KeySource::ProcessEnv);
    assert_eq!(resolved.api_key(), Some("env-key"));
    scrub_llm_env();
}

#[test]
fn resolve_llm_1146_cli_overrides_env() {
    let _g = env_var_lock();
    scrub_llm_env();
    unsafe {
        std::env::set_var("AI_MEMORY_LLM_BACKEND", "ollama");
        std::env::set_var("AI_MEMORY_LLM_MODEL", "ollama-model");
    }
    let cfg = empty_app_config();
    let resolved = cfg.resolve_llm(Some("xai"), Some("grok-4.3"), Some("https://x"));
    assert_eq!(resolved.backend, "xai", "CLI flag must beat env");
    assert_eq!(resolved.model, "grok-4.3");
    assert_eq!(resolved.base_url, "https://x");
    assert_eq!(resolved.source, ConfigSource::Cli);
    scrub_llm_env();
}

#[test]
fn resolve_llm_1146_config_section_when_no_env() {
    let _g = env_var_lock();
    scrub_llm_env();
    let mut cfg = empty_app_config();
    cfg.llm = Some(LlmSection {
        backend: Some("xai".into()),
        model: Some("grok-4.3".into()),
        ..LlmSection::default()
    });
    let resolved = cfg.resolve_llm(None, None, None);
    assert_eq!(resolved.backend, "xai");
    assert_eq!(resolved.model, "grok-4.3");
    assert_eq!(
        resolved.base_url, "https://api.x.ai/v1",
        "vendor-default base_url applied"
    );
    assert_eq!(resolved.source, ConfigSource::Config);
}

#[test]
fn resolve_llm_1146_tier_model_override_clobbers_config_model_1440() {
    // #1440 regression: the pre-fix curator `--daemon` path passed
    // the feature-tier's default (local-Ollama) model id as the
    // CLI-arm model override. Because the CLI arm is highest
    // precedence, it clobbered the operator's configured
    // `[llm].model`, sending the local default to OpenRouter ->
    // fast HTTP 400 on every curator call. This test pins BOTH
    // halves of the RCA so the bug can't silently return:
    //   1. With no override (the `--once` / fixed `--daemon` path),
    //      the configured model wins.
    //   2. Passing the tier-default id as the override DOES clobber
    //      it — which is exactly why the daemon must never do so.
    let _g = env_var_lock();
    scrub_llm_env();

    // Each value is bound once to a named variable (no repeated
    // literals, no magic strings in assertions). The tier-default
    // model is derived from the enum so the test tracks the single
    // source of truth rather than asserting against a copy.
    let configured_backend = "openrouter";
    let configured_model = "google/gemma-4-26b-a4b-it";
    let tier_default_model = crate::config::FeatureTier::Autonomous.config().llm_model;

    let mut cfg = empty_app_config();
    cfg.llm = Some(LlmSection {
        backend: Some(configured_backend.into()),
        model: Some(configured_model.into()),
        ..LlmSection::default()
    });

    // 1. No override -> configured model is honored.
    let resolved = cfg.resolve_llm(None, None, None);
    assert_eq!(resolved.backend, configured_backend);
    assert_eq!(resolved.model, configured_model);

    // 2. Tier-default id as CLI-arm override clobbers it (the bug):
    //    the override wins over the configured model, which is
    //    exactly why the daemon must never manufacture one.
    let tier_override = tier_default_model.expect("autonomous tier has a default llm_model");
    let clobbered = cfg.resolve_llm(None, Some(tier_override.as_str()), None);
    assert_eq!(
        clobbered.model, tier_override,
        "tier-default override wins over configured model — the #1440 daemon defect"
    );
    assert_ne!(
        clobbered.model, configured_model,
        "the override must differ from the configured model for this regression to be meaningful"
    );
    scrub_llm_env();
}

#[test]
fn resolve_llm_1146_alias_fallback_key_for_xai() {
    let _g = env_var_lock();
    scrub_llm_env();
    unsafe {
        std::env::set_var("AI_MEMORY_LLM_BACKEND", "xai");
        std::env::set_var("XAI_API_KEY", "alias-fallback-key");
    }
    let cfg = empty_app_config();
    let resolved = cfg.resolve_llm(None, None, None);
    assert_eq!(resolved.backend, "xai");
    assert_eq!(resolved.api_key(), Some("alias-fallback-key"));
    match &resolved.api_key_source {
        KeySource::AliasFallback(name) => assert_eq!(name, "XAI_API_KEY"),
        other => crate::test_support::key_panic("AliasFallback(XAI_API_KEY)", other),
    }
    scrub_llm_env();
}

#[test]
fn resolve_llm_1146_legacy_llm_model_feeds_resolver() {
    let _g = env_var_lock();
    scrub_llm_env();
    let cfg = AppConfig {
        llm_model: Some("gemma4:e4b".into()),
        ollama_url: Some("http://localhost:11434".into()),
        ..AppConfig::default()
    };
    let resolved = cfg.resolve_llm(None, None, None);
    assert_eq!(resolved.backend, "ollama");
    assert_eq!(resolved.model, "gemma4:e4b");
    assert_eq!(resolved.source, ConfigSource::Legacy);
}

#[test]
fn validate_secret_handling_1146_rejects_inline_api_key() {
    let mut cfg = empty_app_config();
    cfg.llm = Some(LlmSection {
        backend: Some("xai".into()),
        api_key: Some("xai-INLINE-SECRET".into()),
        ..LlmSection::default()
    });
    let err = cfg
        .validate_secret_handling()
        .expect_err("inline api_key must be rejected");
    assert!(
        err.contains("api_key") && err.contains("forbidden"),
        "error must name the field and the policy: {err}"
    );
}

#[test]
fn validate_secret_handling_1146_rejects_env_and_file_both_set() {
    let mut cfg = empty_app_config();
    cfg.llm = Some(LlmSection {
        backend: Some("xai".into()),
        api_key_env: Some("XAI_API_KEY".into()),
        api_key_file: Some("/etc/key".into()),
        ..LlmSection::default()
    });
    let err = cfg
        .validate_secret_handling()
        .expect_err("env+file mutex must be enforced");
    assert!(
        err.contains("api_key_env") && err.contains("api_key_file"),
        "error must call out the mutex: {err}"
    );
}

#[test]
fn validate_3823_refuses_offhost_plaintext_inference_endpoint_naming_the_key() {
    // #3823 — a NON-LOOPBACK plaintext `http` inference endpoint configured in
    // [llm]/[embeddings] ships memory content in cleartext off the host. Refuse
    // it at config-load time, naming the key and the scheme, never the
    // credential. Loopback is the PINNED allowed-path control.
    // [llm].base_url off-host plaintext -> REFUSED, names the key.
    let mut cfg = empty_app_config();
    cfg.llm = Some(LlmSection {
        backend: Some("openai-compatible".into()),
        base_url: Some("http://gpu.internal:11434".into()),
        ..LlmSection::default()
    });
    let err = cfg
        .validate_secret_handling()
        .expect_err("off-host plaintext [llm].base_url must be refused");
    assert!(err.contains("base_url"), "error names the key: {err}");
    assert!(err.contains("plaintext"), "error names the scheme: {err}");
    assert!(err.contains("https"), "error names the fix: {err}");
    // Names the KEY, never echoes the endpoint VALUE (which could carry userinfo).
    assert!(
        !err.contains("gpu.internal"),
        "must not echo the endpoint value: {err}"
    );

    // [embeddings].base_url off-host plaintext -> REFUSED.
    let mut cfg = empty_app_config();
    cfg.embeddings = Some(EmbeddingsSection {
        backend: Some("openai-compatible".into()),
        base_url: Some("http://chat.internal:1234/v1".into()),
        ..EmbeddingsSection::default()
    });
    cfg.validate_secret_handling()
        .expect_err("off-host plaintext [embeddings].base_url must be refused");

    // Loopback plaintext -> PINNED accepted (local models over http).
    let mut cfg = empty_app_config();
    cfg.llm = Some(LlmSection {
        backend: Some("ollama".into()),
        base_url: Some("http://127.0.0.1:11434".into()),
        ..LlmSection::default()
    });
    cfg.validate_secret_handling()
        .expect("loopback plaintext [llm].base_url is the allowed-path control");

    // Off-host HTTPS -> accepted (encrypted in transit).
    let mut cfg = empty_app_config();
    cfg.llm = Some(LlmSection {
        backend: Some("openai".into()),
        base_url: Some("https://api.openai.com/v1".into()),
        ..LlmSection::default()
    });
    cfg.validate_secret_handling()
        .expect("https off-host endpoint is encrypted and permitted");
}

#[test]
fn resolve_llm_1146_api_key_env_reads_named_env_var() {
    let _g = env_var_lock();
    scrub_llm_env();
    unsafe {
        std::env::set_var("MY_CUSTOM_LLM_KEY", "via-config-env-var");
    }
    let mut cfg = empty_app_config();
    cfg.llm = Some(LlmSection {
        backend: Some("xai".into()),
        model: Some("grok-4.3".into()),
        api_key_env: Some("MY_CUSTOM_LLM_KEY".into()),
        ..LlmSection::default()
    });
    let resolved = cfg.resolve_llm(None, None, None);
    assert_eq!(resolved.api_key(), Some("via-config-env-var"));
    match &resolved.api_key_source {
        KeySource::ConfigEnvVar(name) => assert_eq!(name, "MY_CUSTOM_LLM_KEY"),
        other => crate::test_support::key_panic("ConfigEnvVar(MY_CUSTOM_LLM_KEY)", other),
    }
    unsafe {
        std::env::remove_var("MY_CUSTOM_LLM_KEY");
    }
}

#[test]
#[cfg(unix)]
fn resolve_llm_1146_api_key_file_accepts_0400() {
    use std::os::unix::fs::PermissionsExt;
    let _g = env_var_lock();
    scrub_llm_env();
    let base = crate::workspace_paths::workspace_local_runs().join(format!(
        "test-1146-perms-ok-{}",
        super::env_consts::test_pid()
    ));
    std::fs::create_dir_all(&base).unwrap();
    let key_path = base.join("xai.key");
    std::fs::write(&key_path, "the-actual-key\n").unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o400)).unwrap();

    let mut cfg = empty_app_config();
    cfg.llm = Some(LlmSection {
        backend: Some("xai".into()),
        api_key_file: Some(key_path.display().to_string()),
        ..LlmSection::default()
    });
    let resolved = cfg.resolve_llm(None, None, None);
    assert_eq!(
        resolved.api_key(),
        Some("the-actual-key"),
        "first line is the key"
    );
    assert!(matches!(resolved.api_key_source, KeySource::ConfigFile(_)));

    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_dir(&base);
}

#[test]
fn resolve_embeddings_1146_legacy_alias_canonicalised() {
    let _g = env_var_lock();
    scrub_llm_env();
    let cfg = AppConfig {
        embedding_model: Some("nomic_embed_v15".into()),
        ..AppConfig::default()
    };
    let resolved = cfg.resolve_embeddings();
    assert_eq!(
        resolved.model, "nomic-embed-text-v1.5",
        "legacy alias must be canonicalised"
    );
    assert_eq!(resolved.source, ConfigSource::Legacy);
    assert_eq!(resolved.backfill_batch, 100, "compiled default applied");
}

#[test]
fn resolve_embeddings_1146_backfill_batch_env_overrides_config() {
    let _g = env_var_lock();
    scrub_llm_env();
    unsafe {
        std::env::set_var("AI_MEMORY_EMBED_BACKFILL_BATCH", "500");
    }
    let mut cfg = empty_app_config();
    cfg.embeddings = Some(EmbeddingsSection {
        backfill_batch: Some(50),
        ..EmbeddingsSection::default()
    });
    let resolved = cfg.resolve_embeddings();
    assert_eq!(resolved.backfill_batch, 500, "env must beat config");
    scrub_llm_env();
}

// ── #1598 — API-wired embeddings resolver ladder ──────────────────

#[test]
fn resolve_embeddings_1598_compiled_defaults() {
    let _g = env_var_lock();
    scrub_llm_env();
    scrub_embed_env();
    let cfg = empty_app_config();
    let resolved = cfg.resolve_embeddings();
    assert_eq!(
        resolved.backend,
        crate::config::backend_models::BACKEND_OLLAMA
    );
    assert_eq!(
        resolved.url,
        crate::config::backend_models::DEFAULT_OLLAMA_URL
    );
    assert_eq!(resolved.model, DEFAULT_EMBED_MODEL);
    assert_eq!(resolved.source, ConfigSource::CompiledDefault);
    assert_eq!(resolved.api_key(), None);
    assert_eq!(resolved.key_source, KeySource::None);
}

#[test]
fn resolve_embeddings_1598_env_beats_section() {
    let _g = env_var_lock();
    scrub_llm_env();
    scrub_embed_env();
    unsafe {
        std::env::set_var(ENV_EMBED_BACKEND, "openai-compatible");
        std::env::set_var(ENV_EMBED_BASE_URL, "http://tei.internal:8080/v1");
        std::env::set_var(
            ENV_EMBED_MODEL,
            "ibm-granite/granite-embedding-125m-english",
        );
    }
    let mut cfg = empty_app_config();
    cfg.embeddings = Some(EmbeddingsSection {
        backend: Some("ollama".into()),
        url: Some("http://section-url:11434".into()),
        model: Some("nomic-embed-text-v1.5".into()),
        ..EmbeddingsSection::default()
    });
    let resolved = cfg.resolve_embeddings();
    assert_eq!(resolved.backend, "openai-compatible");
    assert_eq!(resolved.url, "http://tei.internal:8080/v1");
    assert_eq!(resolved.model, "ibm-granite/granite-embedding-125m-english");
    assert_eq!(resolved.source, ConfigSource::Env);
    assert_eq!(
        resolved.embedding_dim,
        Some(768),
        "granite dim comes from the known-dims table"
    );
    scrub_embed_env();
}

#[test]
fn resolve_embeddings_1598_section_beats_legacy() {
    let _g = env_var_lock();
    scrub_llm_env();
    scrub_embed_env();
    let mut cfg = empty_app_config();
    cfg.embed_url = Some("http://legacy-embed:11434".into());
    cfg.embedding_model = Some("mini_lm_l6_v2".into());
    cfg.embeddings = Some(EmbeddingsSection {
        url: Some("http://section:11434".into()),
        model: Some("nomic-embed-text-v1.5".into()),
        ..EmbeddingsSection::default()
    });
    let resolved = cfg.resolve_embeddings();
    assert_eq!(resolved.url, "http://section:11434");
    assert_eq!(resolved.model, "nomic-embed-text-v1.5");
    assert_eq!(resolved.source, ConfigSource::Config);
}

#[test]
fn resolve_embeddings_1598_base_url_wins_over_url_synonym() {
    let _g = env_var_lock();
    scrub_llm_env();
    scrub_embed_env();
    let mut cfg = empty_app_config();
    cfg.embeddings = Some(EmbeddingsSection {
        base_url: Some("http://base-url-wins:8080/v1".into()),
        url: Some("http://url-loses:11434".into()),
        ..EmbeddingsSection::default()
    });
    let resolved = cfg.resolve_embeddings();
    assert_eq!(resolved.url, "http://base-url-wins:8080/v1");
}

#[test]
fn resolve_embeddings_1598_api_alias_default_base_url() {
    let _g = env_var_lock();
    scrub_llm_env();
    scrub_embed_env();
    let mut cfg = empty_app_config();
    cfg.embeddings = Some(EmbeddingsSection {
        backend: Some("openrouter".into()),
        model: Some("google/gemini-embedding-2".into()),
        ..EmbeddingsSection::default()
    });
    let resolved = cfg.resolve_embeddings();
    assert_eq!(
        resolved.url, "https://openrouter.ai/api/v1",
        "API alias with no URL configured must fall back to the \
         vendor default from llm.rs"
    );
    assert_eq!(resolved.embedding_dim, Some(3072), "gemini-embedding-2 dim");
}

/// v0.8.0 #1709 §11.4.C — the dedicated `vllm` LLM alias is shared
/// by the embeddings resolver for free: `AI_MEMORY_EMBED_BACKEND=vllm`
/// classifies as an API backend (`is_api_embed_backend` — everything
/// but `ollama`) and falls back to the same per-alias vendor default
/// (`http://localhost:8000/v1`) declared once in `llm.rs`. This pins
/// the embed-surface parity for the new alias.
#[test]
fn resolve_embeddings_1709_vllm_alias_default_base_url() {
    let _g = env_var_lock();
    scrub_llm_env();
    scrub_embed_env();
    unsafe {
        std::env::set_var(
            ENV_EMBED_BACKEND,
            crate::config::backend_models::BACKEND_VLLM,
        );
    }
    let cfg = empty_app_config();
    let resolved = cfg.resolve_embeddings();
    // Restore env before asserting so a failed assertion cannot leak
    // ENV_EMBED_BACKEND into sibling tests sharing `env_var_lock()`.
    unsafe {
        std::env::remove_var(ENV_EMBED_BACKEND);
    }
    assert_eq!(
        resolved.backend,
        crate::config::backend_models::BACKEND_VLLM,
        "AI_MEMORY_EMBED_BACKEND=vllm must resolve the vllm backend"
    );
    assert_eq!(
        resolved.url, "http://localhost:8000/v1",
        "#1709 §11.4.C: the vllm embed alias must fall back to the \
         vendor default base URL from llm.rs (port 8000 /v1)"
    );
    assert!(
        is_api_embed_backend(&resolved.backend),
        "#1709: vllm must classify as an API embed backend, not ollama-native"
    );
}

#[test]
fn resolve_embeddings_1598_dim_override_beats_table() {
    let _g = env_var_lock();
    scrub_llm_env();
    scrub_embed_env();
    let mut cfg = empty_app_config();
    cfg.embeddings = Some(EmbeddingsSection {
        model: Some("nomic-embed-text-v1.5".into()),
        dim: Some(512),
        ..EmbeddingsSection::default()
    });
    let resolved = cfg.resolve_embeddings();
    assert_eq!(
        resolved.embedding_dim,
        Some(512),
        "[embeddings].dim override must beat the known-dims table"
    );
    // Non-positive override is ignored — table wins again.
    cfg.embeddings = Some(EmbeddingsSection {
        model: Some("nomic-embed-text-v1.5".into()),
        dim: Some(0),
        ..EmbeddingsSection::default()
    });
    assert_eq!(cfg.resolve_embeddings().embedding_dim, Some(768));
}

/// #1598 fleet follow-up — `requested_dim` carries ONLY the
/// explicit `[embeddings].dim` (the wire `dimensions` request for
/// Matryoshka-capable API models); a table-derived dim must never
/// populate it, and non-positive overrides are ignored.
#[test]
fn resolve_embeddings_1598_requested_dim_explicit_only() {
    let _g = env_var_lock();
    scrub_llm_env();
    scrub_embed_env();
    let mut cfg = empty_app_config();
    // Table-known model, no explicit dim → requested_dim None.
    cfg.embeddings = Some(EmbeddingsSection {
        model: Some("nomic-embed-text-v1.5".into()),
        ..EmbeddingsSection::default()
    });
    let resolved = cfg.resolve_embeddings();
    assert_eq!(resolved.embedding_dim, Some(768), "table dim resolves");
    assert_eq!(
        resolved.requested_dim, None,
        "table-derived dim must not become a wire dimensions request"
    );
    // Explicit dim → both embedding_dim and requested_dim.
    cfg.embeddings = Some(EmbeddingsSection {
        model: Some("google/gemini-embedding-2".into()),
        dim: Some(768),
        ..EmbeddingsSection::default()
    });
    let resolved = cfg.resolve_embeddings();
    assert_eq!(resolved.embedding_dim, Some(768));
    assert_eq!(resolved.requested_dim, Some(768));
    // Non-positive explicit dim is ignored on both fields.
    cfg.embeddings = Some(EmbeddingsSection {
        model: Some("google/gemini-embedding-2".into()),
        dim: Some(0),
        ..EmbeddingsSection::default()
    });
    let resolved = cfg.resolve_embeddings();
    assert_eq!(resolved.embedding_dim, Some(3072), "table dim again");
    assert_eq!(resolved.requested_dim, None);
}

#[test]
fn resolve_embed_api_key_1598_process_env_wins() {
    let _g = env_var_lock();
    scrub_llm_env();
    scrub_embed_env();
    unsafe {
        std::env::set_var(ENV_EMBED_API_KEY, "embed-process-env-key");
        std::env::set_var("OPENROUTER_API_KEY", "alias-key-loses");
    }
    let mut cfg = empty_app_config();
    cfg.embeddings = Some(EmbeddingsSection {
        backend: Some("openrouter".into()),
        ..EmbeddingsSection::default()
    });
    let resolved = cfg.resolve_embeddings();
    assert_eq!(resolved.api_key(), Some("embed-process-env-key"));
    assert_eq!(resolved.key_source, KeySource::ProcessEnv);
    scrub_embed_env();
}

#[test]
fn resolve_embed_api_key_1598_alias_fallback() {
    let _g = env_var_lock();
    scrub_llm_env();
    scrub_embed_env();
    unsafe {
        std::env::set_var("OPENROUTER_API_KEY", "alias-fallback-embed-key");
    }
    let mut cfg = empty_app_config();
    cfg.embeddings = Some(EmbeddingsSection {
        backend: Some("openrouter".into()),
        ..EmbeddingsSection::default()
    });
    let resolved = cfg.resolve_embeddings();
    assert_eq!(resolved.api_key(), Some("alias-fallback-embed-key"));
    match &resolved.key_source {
        KeySource::AliasFallback(name) => assert_eq!(name, "OPENROUTER_API_KEY"),
        other => crate::test_support::key_panic("AliasFallback(OPENROUTER_API_KEY)", other),
    }
    scrub_embed_env();
}

#[test]
fn resolve_embed_api_key_1598_config_env_var() {
    let _g = env_var_lock();
    scrub_llm_env();
    scrub_embed_env();
    unsafe {
        std::env::set_var("MY_CUSTOM_EMBED_KEY", "via-embed-config-env-var");
    }
    let mut cfg = empty_app_config();
    cfg.embeddings = Some(EmbeddingsSection {
        backend: Some("openai-compatible".into()),
        api_key_env: Some("MY_CUSTOM_EMBED_KEY".into()),
        ..EmbeddingsSection::default()
    });
    let resolved = cfg.resolve_embeddings();
    assert_eq!(resolved.api_key(), Some("via-embed-config-env-var"));
    match &resolved.key_source {
        KeySource::ConfigEnvVar(name) => assert_eq!(name, "MY_CUSTOM_EMBED_KEY"),
        other => crate::test_support::key_panic("ConfigEnvVar(MY_CUSTOM_EMBED_KEY)", other),
    }
    unsafe {
        std::env::remove_var("MY_CUSTOM_EMBED_KEY");
    }
}
