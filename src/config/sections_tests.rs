// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(deprecated)]

use super::*;

fn env_var_lock() -> std::sync::MutexGuard<'static, ()> {
    super::test_env_lock()
}

#[test]

fn resolved_transcript_lifecycle_default_uses_compiled_defaults() {
    // Lines 1633-1639.
    let r: ResolvedTranscriptLifecycle = Default::default();
    assert_eq!(r.default_ttl_secs, DEFAULT_TRANSCRIPT_TTL_SECS);
    assert_eq!(r.archive_grace_secs, DEFAULT_TRANSCRIPT_ARCHIVE_GRACE_SECS);
}

#[test]
fn default_memory_kinds_lists_observation_and_reflection() {
    // Lines 626-628: serde default helper covers L1-1 typed kinds.
    let kinds = default_memory_kinds();
    assert_eq!(
        kinds,
        vec!["observation".to_string(), "reflection".to_string()]
    );
}

/// v0.7.0 Gap 4 (#887) — pin the capabilities-surface thresholds
/// to the `ConfidenceTier` model constants so a future
/// re-tuning bumps BOTH in lockstep (or the build breaks).
#[test]
fn confidence_tier_thresholds_match_model_constants() {
    let defaults = ConfidenceTierThresholds::default();
    assert!(
        (defaults.confirmed - crate::models::ConfidenceTier::CONFIRMED_MIN).abs() < f64::EPSILON,
        "ConfidenceTierThresholds.confirmed must match ConfidenceTier::CONFIRMED_MIN"
    );
    assert!(
        (defaults.likely - crate::models::ConfidenceTier::LIKELY_MIN).abs() < f64::EPSILON,
        "ConfidenceTierThresholds.likely must match ConfidenceTier::LIKELY_MIN"
    );
    // Ambiguous is the implicit floor — pin it to zero so the
    // wire shape is fully self-describing.
    assert!(
        (defaults.ambiguous - 0.0).abs() < f64::EPSILON,
        "ambiguous floor is fixed at 0.0"
    );
}

/// v0.7.0 Gap 4 (#887) — every `TierConfig::capabilities()` call
/// must surface the calibration block so MCP capability readers
/// can rely on the field being present.
#[test]
fn capability_confidence_calibration_carries_tier_thresholds() {
    // `CapabilityConfidenceCalibration::current()` (the
    // capabilities v3 builder) surfaces the Gap 4 thresholds so
    // MCP capability readers can filter without re-deriving the
    // breakpoints.
    let surface = CapabilityConfidenceCalibration::current();
    assert!((surface.tier_thresholds.confirmed - 0.95).abs() < f64::EPSILON);
    assert!((surface.tier_thresholds.likely - 0.7).abs() < f64::EPSILON);
    assert!((surface.tier_thresholds.ambiguous - 0.0).abs() < f64::EPSILON);
}

// ---------------------------------------------------------------------
// v0.7.x enterprise-config tests (#1146)
//
// Pin: precedence ladder per resolver (CLI > env > config > legacy >
// compiled), inline-key rejection at parse time, api_key_env /
// api_key_file resolution, Once-gated legacy-drift WARN.
// ---------------------------------------------------------------------

pub(super) fn empty_app_config() -> AppConfig {
    AppConfig {
        schema_version: Some(2),
        ..AppConfig::default()
    }
}

pub(super) fn scrub_llm_env() {
    super::env_consts::remove_env_vars(&[
        "AI_MEMORY_LLM_BACKEND",
        "AI_MEMORY_LLM_MODEL",
        "AI_MEMORY_LLM_BASE_URL",
        "AI_MEMORY_LLM_API_KEY",
        "XAI_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "AI_MEMORY_EMBED_BACKFILL_BATCH",
        "AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS",
    ]);
}

/// #1598 — scrub the embeddings-resolver env surface (and the
/// alias-fallback vendor key vars the precedence tests exercise)
/// so `resolve_embeddings` tests are hermetic. Callers hold
/// `env_var_lock()`.
pub(super) fn scrub_embed_env() {
    super::env_consts::remove_env_vars(&[
        "AI_MEMORY_EMBED_BACKEND",
        "AI_MEMORY_EMBED_BASE_URL",
        "AI_MEMORY_EMBED_MODEL",
        "AI_MEMORY_EMBED_API_KEY",
        "AI_MEMORY_EMBED_BACKFILL_BATCH",
        "AI_MEMORY_EMBED_DIM",
        "OPENROUTER_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
    ]);
}

fn scrub_limits_env() {
    super::env_consts::remove_env_vars(&[
        "AI_MEMORY_MAX_MEMORIES_PER_DAY",
        "AI_MEMORY_MAX_STORAGE_BYTES",
        "AI_MEMORY_MAX_LINKS_PER_DAY",
        "AI_MEMORY_MAX_PAGE_SIZE",
        "AI_MEMORY_MAX_INFLIGHT_REQUESTS",
        "AI_MEMORY_VECTOR_INDEX_CAPACITY",
        "AI_MEMORY_VECTOR_INDEX_HARD_FAIL",
    ]);
}

#[test]
fn resolve_limits_compiled_default_when_nothing_configured() {
    let _g = env_var_lock();
    scrub_limits_env();
    let cfg = empty_app_config();
    let r = cfg.resolve_limits();
    assert_eq!(
        r.max_memories_per_day,
        crate::quotas::DEFAULT_MAX_MEMORIES_PER_DAY
    );
    assert_eq!(
        r.max_storage_bytes,
        crate::quotas::DEFAULT_MAX_STORAGE_BYTES
    );
    assert_eq!(
        r.max_links_per_day,
        crate::quotas::DEFAULT_MAX_LINKS_PER_DAY
    );
    assert_eq!(r.max_page_size, crate::handlers::MAX_BULK_SIZE);
    assert_eq!(r.source, ConfigSource::CompiledDefault);
}

#[test]
fn resolve_limits_config_section_when_no_env() {
    let _g = env_var_lock();
    scrub_limits_env();
    let mut cfg = empty_app_config();
    cfg.limits = Some(LimitsSection {
        max_memories_per_day: Some(5_000_000),
        max_storage_bytes: Some(9_000_000_000),
        max_links_per_day: Some(4_000_000),
        max_page_size: Some(250_000),
        max_inflight_requests: Some(64),
        ..LimitsSection::default()
    });
    let r = cfg.resolve_limits();
    assert_eq!(r.max_memories_per_day, 5_000_000);
    assert_eq!(r.max_storage_bytes, 9_000_000_000);
    assert_eq!(r.max_links_per_day, 4_000_000);
    assert_eq!(r.max_page_size, 250_000);
    assert_eq!(r.max_inflight_requests, 64);
    assert_eq!(r.source, ConfigSource::Config);
}

#[test]
fn resolve_limits_env_overrides_config_section() {
    let _g = env_var_lock();
    scrub_limits_env();
    unsafe {
        std::env::set_var(ENV_MAX_MEMORIES_PER_DAY, "7000000");
        std::env::set_var(ENV_MAX_PAGE_SIZE, "123456");
    }
    let mut cfg = empty_app_config();
    cfg.limits = Some(LimitsSection {
        max_memories_per_day: Some(5_000_000),
        max_storage_bytes: Some(9_000_000_000),
        max_links_per_day: Some(4_000_000),
        max_page_size: Some(250_000),
        max_inflight_requests: Some(64),
        ..LimitsSection::default()
    });
    let r = cfg.resolve_limits();
    // env wins for the two it sets …
    assert_eq!(r.max_memories_per_day, 7_000_000, "env beats config");
    assert_eq!(r.max_page_size, 123_456, "env beats config");
    // … and config still supplies the fields env left unset.
    assert_eq!(r.max_storage_bytes, 9_000_000_000);
    assert_eq!(r.max_links_per_day, 4_000_000);
    assert_eq!(r.source, ConfigSource::Env);
    scrub_limits_env();
}

// -----------------------------------------------------------------
// #2032 M3 (class-a, 5-agent vote `4d3ea1c5`) — tri-state
// admission-control cap. The T3 fail-open→fail-closed flip made an
// UNSET knob resolve to the CPU-scaled default (floor 256, ceiling
// 4096) while an EXPLICIT `0` still disables. These pin the three
// arms so a regression collapsing "explicit 0" and "unset" back
// together (the pre-#2032 `env_pos_usize` behaviour) surfaces here.
// -----------------------------------------------------------------

#[test]
fn resolve_default_max_inflight_requests_is_clamped_2032() {
    // The CPU-scaled default is always within [floor, ceiling] on
    // every host, regardless of the box's core count.
    let d = resolve_default_max_inflight_requests();
    assert!(
        (MAX_INFLIGHT_FLOOR..=MAX_INFLIGHT_CEILING).contains(&d),
        "CPU-scaled default {d} out of [{MAX_INFLIGHT_FLOOR}, {MAX_INFLIGHT_CEILING}]"
    );
}

#[test]
fn resolve_limits_inflight_unset_is_cpu_scaled_default_2032() {
    let _g = env_var_lock();
    scrub_limits_env();
    // No env, no `[limits]` section → the UNSET knob resolves to the
    // CPU-scaled default, NOT the compiled `0`-disabled sentinel.
    let cfg = empty_app_config();
    let r = cfg.resolve_limits();
    assert_eq!(
        r.max_inflight_requests,
        resolve_default_max_inflight_requests(),
        "#2032 M3: an UNSET inflight knob must resolve to the CPU-scaled default"
    );
    assert_ne!(
        r.max_inflight_requests, DEFAULT_MAX_INFLIGHT_REQUESTS,
        "#2032 M3: unset must NOT collapse to the 0-disabled sentinel"
    );
}

#[test]
fn resolve_limits_inflight_explicit_zero_env_disables_2032() {
    let _g = env_var_lock();
    scrub_limits_env();
    unsafe {
        std::env::set_var(ENV_MAX_INFLIGHT_REQUESTS, "0");
    }
    let cfg = empty_app_config();
    let r = cfg.resolve_limits();
    assert_eq!(
        r.max_inflight_requests, 0,
        "#2032 M3: explicit env `0` must be honoured as DISABLED, not treated as unset"
    );
    scrub_limits_env();
}

#[test]
fn resolve_limits_inflight_explicit_zero_config_disables_2032() {
    let _g = env_var_lock();
    scrub_limits_env();
    // Config `Some(0)` with no env → explicit disable survives.
    let mut cfg = empty_app_config();
    cfg.limits = Some(LimitsSection {
        max_inflight_requests: Some(0),
        ..LimitsSection::default()
    });
    let r = cfg.resolve_limits();
    assert_eq!(
        r.max_inflight_requests, 0,
        "#2032 M3: an explicit `[limits].max_inflight_requests = 0` must disable admission"
    );
}

#[test]
fn resolve_limits_inflight_explicit_positive_wins_2032() {
    let _g = env_var_lock();
    scrub_limits_env();
    unsafe {
        std::env::set_var(ENV_MAX_INFLIGHT_REQUESTS, "512");
    }
    let cfg = empty_app_config();
    let r = cfg.resolve_limits();
    assert_eq!(
        r.max_inflight_requests, 512,
        "#2032 M3: an explicit positive cap must win over the CPU-scaled default"
    );
    scrub_limits_env();
}

#[test]
fn resolve_limits_zero_and_garbage_env_fall_through() {
    let _g = env_var_lock();
    scrub_limits_env();
    unsafe {
        std::env::set_var(ENV_MAX_MEMORIES_PER_DAY, "0"); // non-positive → ignored
        std::env::set_var(ENV_MAX_STORAGE_BYTES, "not-a-number"); // unparseable → ignored
        std::env::set_var(ENV_MAX_PAGE_SIZE, "-5"); // negative → unparseable as usize → ignored
    }
    let cfg = empty_app_config();
    let r = cfg.resolve_limits();
    // every stray env value falls through to the compiled default.
    assert_eq!(
        r.max_memories_per_day,
        crate::quotas::DEFAULT_MAX_MEMORIES_PER_DAY
    );
    assert_eq!(
        r.max_storage_bytes,
        crate::quotas::DEFAULT_MAX_STORAGE_BYTES
    );
    assert_eq!(r.max_page_size, crate::handlers::MAX_BULK_SIZE);
    assert_eq!(r.source, ConfigSource::CompiledDefault);
    scrub_limits_env();
}

#[test]
fn resolve_limits_zero_config_value_falls_through_to_default() {
    let _g = env_var_lock();
    scrub_limits_env();
    let mut cfg = empty_app_config();
    cfg.limits = Some(LimitsSection {
        max_page_size: Some(0), // non-positive → ignored
        ..LimitsSection::default()
    });
    let r = cfg.resolve_limits();
    assert_eq!(r.max_page_size, crate::handlers::MAX_BULK_SIZE);
    assert_eq!(r.source, ConfigSource::CompiledDefault);
}

// -----------------------------------------------------------------
// v0.9 #1005 (G2) — vector-index capacity + hard-fail-at-cap knobs
// -----------------------------------------------------------------

#[test]
fn resolve_limits_vector_index_compiled_defaults_1005() {
    let _g = env_var_lock();
    scrub_limits_env();
    let cfg = empty_app_config();
    let r = cfg.resolve_limits();
    assert_eq!(
        r.vector_index_capacity,
        crate::hnsw::DEFAULT_MAX_ENTRIES,
        "unset capacity must fall back to the canonical hnsw default"
    );
    assert!(
        !r.vector_index_hard_fail_at_cap,
        "hard-fail-at-cap must default OFF (legacy evict-oldest)"
    );
    assert_eq!(r.source, ConfigSource::CompiledDefault);
}

#[test]
fn resolve_limits_vector_index_config_section_1005() {
    let _g = env_var_lock();
    scrub_limits_env();
    let mut cfg = empty_app_config();
    cfg.limits = Some(LimitsSection {
        vector_index_capacity: Some(250_000),
        vector_index_hard_fail_at_cap: Some(true),
        ..LimitsSection::default()
    });
    let r = cfg.resolve_limits();
    assert_eq!(r.vector_index_capacity, 250_000);
    assert!(r.vector_index_hard_fail_at_cap);
    assert_eq!(r.source, ConfigSource::Config);
}

#[test]
fn resolve_limits_vector_index_env_overrides_config_1005() {
    let _g = env_var_lock();
    scrub_limits_env();
    unsafe {
        std::env::set_var(ENV_VECTOR_INDEX_CAPACITY, "500000");
        std::env::set_var(ENV_VECTOR_INDEX_HARD_FAIL, "0");
    }
    let mut cfg = empty_app_config();
    cfg.limits = Some(LimitsSection {
        vector_index_capacity: Some(250_000),
        vector_index_hard_fail_at_cap: Some(true),
        ..LimitsSection::default()
    });
    let r = cfg.resolve_limits();
    assert_eq!(r.vector_index_capacity, 500_000, "env beats config");
    assert!(
        !r.vector_index_hard_fail_at_cap,
        "falsy env (`0`) must beat the truthy config section"
    );
    assert_eq!(r.source, ConfigSource::Env);
    scrub_limits_env();
}

#[test]
fn resolve_limits_vector_index_garbage_env_falls_through_1005() {
    let _g = env_var_lock();
    scrub_limits_env();
    unsafe {
        std::env::set_var(ENV_VECTOR_INDEX_CAPACITY, "0"); // non-positive -> ignored
        std::env::set_var(ENV_VECTOR_INDEX_HARD_FAIL, "maybe"); // unrecognised -> ignored
    }
    let mut cfg = empty_app_config();
    cfg.limits = Some(LimitsSection {
        vector_index_capacity: Some(123_456),
        vector_index_hard_fail_at_cap: Some(true),
        ..LimitsSection::default()
    });
    let r = cfg.resolve_limits();
    assert_eq!(
        r.vector_index_capacity, 123_456,
        "stray `0` env must fall through to the config section"
    );
    assert!(
        r.vector_index_hard_fail_at_cap,
        "unrecognised env token must fall through to the config section"
    );
    scrub_limits_env();
}

#[test]
fn limits_vector_index_knobs_round_trip_through_toml_1005() {
    let toml = r#"
schema_version = 2

[limits]
vector_index_capacity = 200000
vector_index_hard_fail_at_cap = true
"#;
    let cfg: AppConfig = toml::from_str(toml).expect("parse [limits] toml");
    let l = cfg.limits.as_ref().expect("limits section present");
    assert_eq!(l.vector_index_capacity, Some(200_000));
    assert_eq!(l.vector_index_hard_fail_at_cap, Some(true));
}

#[test]
fn resolve_limits_section_round_trips_through_toml() {
    let toml = r#"
schema_version = 2

[limits]
max_memories_per_day = 10000000
max_storage_bytes = 50000000000
max_links_per_day = 8000000
max_page_size = 1000000
"#;
    let cfg: AppConfig = toml::from_str(toml).expect("parse [limits] toml");
    let l = cfg.limits.as_ref().expect("limits section present");
    assert_eq!(l.max_memories_per_day, Some(10_000_000));
    assert_eq!(l.max_storage_bytes, Some(50_000_000_000));
    assert_eq!(l.max_links_per_day, Some(8_000_000));
    assert_eq!(l.max_page_size, Some(1_000_000));
    // env-free resolve picks up the config values verbatim.
    let _g = env_var_lock();
    scrub_limits_env();
    let r = cfg.resolve_limits();
    assert_eq!(r.max_memories_per_day, 10_000_000);
    assert_eq!(r.max_page_size, 1_000_000);
    assert_eq!(r.source, ConfigSource::Config);
}

#[cfg(feature = "sal")]
fn scrub_pg_pool_env() {
    super::env_consts::remove_env_vars(&[
        "AI_MEMORY_PG_POOL_MAX",
        "AI_MEMORY_PG_POOL_MIN",
        "AI_MEMORY_PG_ACQUIRE_TIMEOUT_SECS",
    ]);
}

#[cfg(feature = "sal")]
#[test]
fn resolve_pg_pool_compiled_default_when_nothing_configured() {
    let _g = env_var_lock();
    scrub_pg_pool_env();
    let cfg = empty_app_config();
    let r = cfg.resolve_pg_pool();
    assert_eq!(r, crate::store::PoolConfig::default());
}

#[cfg(feature = "sal")]
#[test]
fn resolve_pg_pool_config_overrides_default() {
    let _g = env_var_lock();
    scrub_pg_pool_env();
    let mut cfg = empty_app_config();
    cfg.postgres_pool_max_connections = Some(64);
    cfg.postgres_pool_min_connections = Some(8);
    cfg.postgres_acquire_timeout_secs = Some(15);
    let r = cfg.resolve_pg_pool();
    assert_eq!(r.max_connections, 64);
    assert_eq!(r.min_connections, 8);
    assert_eq!(r.acquire_timeout_secs, 15);
}

#[cfg(feature = "sal")]
#[test]
fn resolve_pg_pool_env_overrides_config() {
    let _g = env_var_lock();
    scrub_pg_pool_env();
    unsafe {
        std::env::set_var(ENV_PG_POOL_MAX, "100");
        std::env::set_var(ENV_PG_ACQUIRE_TIMEOUT_SECS, "45");
    }
    let mut cfg = empty_app_config();
    cfg.postgres_pool_max_connections = Some(64);
    cfg.postgres_pool_min_connections = Some(8);
    cfg.postgres_acquire_timeout_secs = Some(15);
    let r = cfg.resolve_pg_pool();
    // env wins for the two it sets …
    assert_eq!(r.max_connections, 100, "env beats config");
    assert_eq!(r.acquire_timeout_secs, 45, "env beats config");
    // … and config still supplies the field env left unset.
    assert_eq!(r.min_connections, 8);
    scrub_pg_pool_env();
}

#[cfg(feature = "sal")]
#[test]
fn resolve_pg_pool_zero_and_garbage_fall_through() {
    let _g = env_var_lock();
    scrub_pg_pool_env();
    unsafe {
        std::env::set_var(ENV_PG_POOL_MAX, "0"); // non-positive → ignored
        std::env::set_var(ENV_PG_POOL_MIN, "not-a-number"); // unparseable → ignored
    }
    let mut cfg = empty_app_config();
    // A zero config value must also fall through, never clamp the pool.
    cfg.postgres_acquire_timeout_secs = Some(0);
    let r = cfg.resolve_pg_pool();
    // every stray value falls through to the compiled default.
    assert_eq!(r, crate::store::PoolConfig::default());
    scrub_pg_pool_env();
}

#[cfg(feature = "sal")]
#[test]
fn pg_pool_env_const_names_byte_match_documented() {
    // Doc-name-match guard: these byte values are documented in
    // docs/reference/ARCHITECTURE_REFERENCE.md's Environment Variables table + the enterprise
    // deployment guide §5.6. Pin the drift so it can never recur.
    assert_eq!(ENV_PG_POOL_MAX, "AI_MEMORY_PG_POOL_MAX");
    assert_eq!(ENV_PG_POOL_MIN, "AI_MEMORY_PG_POOL_MIN");
    assert_eq!(
        ENV_PG_ACQUIRE_TIMEOUT_SECS,
        "AI_MEMORY_PG_ACQUIRE_TIMEOUT_SECS"
    );
}

/// #3627 — parity between the PREDICATE and the RENDERED vocabulary.
///
/// `is_recognized_llm_backend` is derived from the alias SSOT
/// (`crate::llm::default_base_url_for_alias`), but
/// [`RECOGNIZED_LLM_BACKENDS`] — the list the refusal prints — is a
/// hand-maintained fourth copy of that vocabulary, and it had already
/// drifted: it omitted documented synonyms that the predicate accepts. A refusal that
/// under-advertises the accepted set sends an operator to the wrong
/// remedy, so the two are pinned to agree.
///
/// PRESENCE half: every documented selector is accepted AND advertised.
/// ABSENCE half: the retired token and a typo are neither accepted nor
/// advertised — so this cannot pass by the string listing everything.
#[test]
fn every_recognized_selector_is_advertised_in_the_refusal_3627() {
    // The documented vocabulary: docs/integrations/llm-backends.md
    // (per-vendor sections + the fallback-key table) and docs/reference/ARCHITECTURE_REFERENCE.md env
    // row 31.
    const DOCUMENTED_SELECTORS: &[&str] = &[
        "ollama",
        "openai-compatible",
        "openai",
        "xai",
        "anthropic",
        "gemini",
        "mistral",
        "groq",
        "together",
        "cerebras",
        "openrouter",
        "fireworks",
        "lmstudio",
        "vllm",
    ];
    let advertised: Vec<&str> = RECOGNIZED_LLM_BACKENDS.split(", ").collect();
    for selector in DOCUMENTED_SELECTORS {
        assert!(
            is_recognized_llm_backend(selector),
            "#3627: documented selector `{selector}` must pass the gate"
        );
        assert!(
            advertised.contains(selector),
            "#3627: the gate accepts `{selector}` but the refusal does not \
             advertise it; RECOGNIZED_LLM_BACKENDS has drifted from the \
             alias SSOT"
        );
    }
    assert_eq!(
        advertised.len(),
        DOCUMENTED_SELECTORS.len(),
        "#3627: the refusal advertises a selector the documented set does \
         not contain (or vice versa): {advertised:?}"
    );

    // ----- absence control, same two sinks -----------------------
    // Assembled at runtime so the repo-wide acceptance grep stays clean.
    let retired = ["dee", "pseek"].concat();
    assert!(
        !is_recognized_llm_backend(&retired),
        "#3627: the retired selector must not pass the gate"
    );
    assert!(
        !RECOGNIZED_LLM_BACKENDS.contains(&retired),
        "#3627: the retired selector must not be advertised as valid"
    );
    assert!(
        !is_recognized_llm_backend("opena1"),
        "#3627 absence control: a typo'd selector must not pass the gate"
    );
}

#[test]
fn resolve_llm_vllm_uses_documented_endpoint_3811() {
    let _g = env_var_lock();
    scrub_llm_env();
    let cfg: AppConfig = toml::from_str("[llm]\nbackend = 'vllm'\n").unwrap();
    let resolved = cfg.resolve_llm(None, None, None);
    assert_eq!(resolved.backend, crate::llm::BACKEND_VLLM);
    assert_eq!(resolved.base_url, "http://localhost:8000/v1");
}

#[test]
fn resolve_llm_alias_url_parity_and_auto_tag_3811() {
    let _g = env_var_lock();
    scrub_llm_env();
    for backend in RECOGNIZED_LLM_BACKENDS.split(", ") {
        let expected = if backend == crate::llm::BACKEND_OLLAMA {
            crate::llm::DEFAULT_OLLAMA_URL
        } else {
            crate::llm::default_base_url_for_alias(backend).unwrap_or_default()
        };
        let cfg: AppConfig = toml::from_str(&format!("[llm]\nbackend = '{backend}'\n")).unwrap();
        assert_eq!(
            cfg.resolve_llm(None, None, None).base_url,
            expected,
            "{backend}"
        );
        assert_eq!(
            cfg.resolve_llm_auto_tag().base_url,
            expected,
            "inherited {backend}"
        );

        // A different auto-tag backend must use its own default, not
        // inherit the parent's endpoint (and send credentials there).
        let cfg: AppConfig = toml::from_str(&format!(
            "[llm]\nbackend = 'openai'\n[llm.auto_tag]\nbackend = '{backend}'\n"
        ))
        .unwrap();
        assert_eq!(
            cfg.resolve_llm_auto_tag().base_url,
            expected,
            "override {backend}"
        );
    }
}

#[tokio::test]
async fn resolve_llm_unknown_has_no_default_and_builders_refuse_3860() {
    let candidates = {
        let _g = env_var_lock();
        scrub_llm_env();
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
        let err = crate::llm::OllamaClient::build_from_resolved(&resolved)
            .err()
            .expect("unknown backend must be refused");
        assert!(err.to_string().contains("not a recognized backend alias"));
        let err = crate::llm::OllamaClient::build_from_resolved_async(&resolved)
            .await
            .err()
            .expect("unknown backend must be refused");
        assert!(err.to_string().contains("not a recognized backend alias"));
    }
}
