// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::config::sections_tests` (#10749 Phase 3c security test-ref
//! reduction): cross-crate tests exercising `AppConfig::resolve_pg_pool`
//! against `ai_memory::store::PoolConfig` and `AppConfig::resolve_llm` against
//! `ai_memory::llm::OllamaClient::build_from_resolved*`.

use ai_memory::config::AppConfig;
use ai_memory::llm::OllamaClient;

use crate::common::MultiEnvVarGuard;

#[cfg(feature = "sal")]
const PG_POOL_CLEAN_ENV: &[(&str, Option<&str>)] = &[
    ("AI_MEMORY_PG_POOL_MAX", None),
    ("AI_MEMORY_PG_POOL_MIN", None),
    ("AI_MEMORY_PG_ACQUIRE_TIMEOUT_SECS", None),
];

const LLM_CLEAN_ENV: &[(&str, Option<&str>)] = &[
    ("AI_MEMORY_LLM_BACKEND", None),
    ("AI_MEMORY_LLM_MODEL", None),
    ("AI_MEMORY_LLM_BASE_URL", None),
    ("AI_MEMORY_LLM_API_KEY", None),
    ("XAI_API_KEY", None),
    ("OPENAI_API_KEY", None),
    ("ANTHROPIC_API_KEY", None),
    ("GEMINI_API_KEY", None),
    ("GOOGLE_API_KEY", None),
    ("AI_MEMORY_EMBED_BACKFILL_BATCH", None),
    ("AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS", None),
];

#[cfg(feature = "sal")]
#[test]
fn resolve_pg_pool_compiled_default_when_nothing_configured() {
    let _g = MultiEnvVarGuard::apply(PG_POOL_CLEAN_ENV);
    let cfg = AppConfig::default();
    let r = cfg.resolve_pg_pool();
    assert_eq!(r, ai_memory::store::PoolConfig::default());
}

#[cfg(feature = "sal")]
#[test]
fn resolve_pg_pool_zero_and_garbage_fall_through() {
    let _g = MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_PG_POOL_MAX", Some("0")),
        ("AI_MEMORY_PG_POOL_MIN", Some("not-a-number")),
        ("AI_MEMORY_PG_ACQUIRE_TIMEOUT_SECS", None),
    ]);
    // A zero config value must also fall through, never clamp the pool.
    let cfg = AppConfig {
        postgres_acquire_timeout_secs: Some(0),
        ..AppConfig::default()
    };
    let r = cfg.resolve_pg_pool();
    // every stray value falls through to the compiled default.
    assert_eq!(r, ai_memory::store::PoolConfig::default());
}

#[tokio::test]
async fn resolve_llm_unknown_has_no_default_and_builders_refuse_3860() {
    let candidates = {
        let _g = MultiEnvVarGuard::apply(LLM_CLEAN_ENV);
        let cfg: AppConfig =
            toml::from_str("[llm]\nbackend = 'opena1'\n[llm.auto_tag]\nbackend = 'vlln'\n")
                .unwrap();
        let parent = cfg.resolve_llm(None, None, None);
        let auto_tag = cfg.resolve_llm_auto_tag();
        assert!(parent.base_url.is_empty());
        assert!(auto_tag.base_url.is_empty());
        let explicit = cfg.resolve_llm(None, None, Some("https://example.invalid/v1"));
        assert_eq!(explicit.base_url, "https://example.invalid/v1");
        [parent, auto_tag, explicit]
    };
    for resolved in candidates {
        let err = OllamaClient::build_from_resolved(&resolved)
            .err()
            .expect("unknown backend must be refused");
        assert!(err.to_string().contains("not a recognized backend alias"));
        let err = OllamaClient::build_from_resolved_async(&resolved)
            .await
            .err()
            .expect("unknown backend must be refused");
        assert!(err.to_string().contains("not a recognized backend alias"));
    }
}
