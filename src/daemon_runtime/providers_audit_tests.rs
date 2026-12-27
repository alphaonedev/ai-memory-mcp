// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! LLM/embedder provider and audit-trail unit tests extracted from `src/daemon_runtime.rs`.

#![allow(
    clippy::await_holding_lock,
    clippy::field_reassign_with_default,
    clippy::needless_update
)]
use super::unit_tests::prb_args;
use super::*;

/// v0.7.x (#1169) — operator picks a model that's NOT in
/// [`crate::config::KNOWN_EMBEDDING_DIMS`] AND uses the new
/// `[embeddings]` block (so the legacy flat field is absent).
/// The resolver returns `None`; the legacy arm can't parse the
/// model into the enum; the tier-preset arm wins as the final
/// fallback. Pins the back-compat invariant for unrecognised
/// model ids: pre-#1169 callers who relied on a number being
/// present continue to see one.
#[cfg(feature = "sal")]
#[test]
fn resolve_configured_embedding_dim_unknown_model_falls_to_tier_preset() {
    use crate::config::{AppConfig, EmbeddingsSection, FeatureTier};

    let cfg = AppConfig {
        embeddings: Some(EmbeddingsSection {
            backend: Some("ollama".to_string()),
            model: Some("my-private-fork-v0.1".to_string()),
            ..EmbeddingsSection::default()
        }),
        ..AppConfig::default()
    };
    let tier_config = FeatureTier::Autonomous.config();
    let dim = resolve_configured_embedding_dim(&cfg, &tier_config);
    // Autonomous tier preset (NomicEmbedV15) → 768, Defaulted (#9933).
    assert_eq!(dim, Some(Edi::Defaulted(768)));
}

// ===========================================================================
// FX-F1 (2026-05-27) — coverage uplift for the FX-D1 `build_llm_client`
// overhaul. The pre-FX-F1 surface had two thin async tests
// (Keyword early-return + Smart unreachable URL). FX-F1 adds the
// missing branches: explicit operator-intent (Legacy / Config /
// Env source via `ollama_url` or `llm.backend`), the Semantic
// early-return path, every LLM backend's no-key Err arm, and an
// Ollama happy-path through `build_from_resolved_async` against a
// wiremock-backed `/api/tags` endpoint. Target floor for the file:
// 85% (was 83.83% pre-FX-F1 per FX-F1 dispatch — the +1.17pp gap
// closes by exercising the async ladder end-to-end).
//
// The env-mutating tests below serialise on the module-canonical
// `env_var_lock()` defined above (line 4505) — the same mutex the
// pre-existing env-touching tests (`test_anonymize_unchanged_when_env_already_set`,
// `test_anonymize_unchanged_when_config_false`, etc.) already hold.
// FX-F1 first added a parallel `FX_F1_ENV_GUARD` mutex for these
// tests; that turned out to race the pre-existing tests because
// independent mutexes don't serialise against each other (issue
// surfaced by the QC pass on the FX-F1 patch, 2026-05-27).

/// SAFETY: env-var mutation is unsynchronised across threads at
/// the OS level. `env_var_lock` serialises mutation across this
/// test region so the unsafe is sound for the duration of each
/// test that holds the guard. The cleared keys match every
/// resolver ingress that `build_llm_client` and
/// `build_from_resolved_async` consult.
pub(super) fn fx_f1_clear_llm_env() {
    for k in [
        "AI_MEMORY_LLM_BACKEND",
        "AI_MEMORY_LLM_MODEL",
        "AI_MEMORY_LLM_BASE_URL",
        "AI_MEMORY_LLM_API_KEY",
        "OLLAMA_BASE_URL",
        "XAI_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "MISTRAL_API_KEY",
        "GROQ_API_KEY",
        "TOGETHER_API_KEY",
        "CEREBRAS_API_KEY",
        "OPENROUTER_API_KEY",
        "FIREWORKS_API_KEY",
    ] {
        // SAFETY: guarded by env_var_lock at call sites.
        unsafe { std::env::remove_var(k) };
    }
}
// ===========================================================================

/// FX-F1 — Semantic tier has `llm_model = None` (per tier preset),
/// so when `source = CompiledDefault` the early-return arm fires.
/// Pins the second of the two "tier has no llm_model + no operator
/// intent" arms; the Keyword variant is pinned above.
#[tokio::test]
async fn test_build_llm_client_semantic_tier_compiled_default_returns_none() {
    let _guard = env_var_lock();
    fx_f1_clear_llm_env();
    let cfg = AppConfig::default();
    let res = build_llm_client(
        FeatureTier::Semantic,
        &cfg,
        std::path::Path::new(DEFAULT_DB),
    )
    .await;
    assert!(
        res.is_none(),
        "semantic tier with no operator config must short-circuit to None"
    );
}

/// FX-F1 — Autonomous tier with no operator config and unreachable
/// Ollama URL → resolver winds up with `Legacy` source (because
/// `ollama_url` is set), bypasses the early-return arm, and falls
/// through to the async constructor which returns Err (treated as
/// None). Exercises the `Err(_)` match arm of `build_llm_client`.
#[tokio::test]
async fn test_build_llm_client_autonomous_tier_unreachable_ollama_returns_none() {
    let _guard = env_var_lock();
    fx_f1_clear_llm_env();
    let mut cfg = AppConfig::default();
    cfg.ollama_url = Some("http://127.0.0.1:1".to_string());
    let res = build_llm_client(
        FeatureTier::Autonomous,
        &cfg,
        std::path::Path::new(DEFAULT_DB),
    )
    .await;
    // Unreachable endpoint → Err from new_with_url_async → None.
    assert!(
        res.is_none(),
        "autonomous tier against unreachable ollama must surface as None"
    );
}

/// FX-F1 — Smart tier with an `llm.backend = "xai"` config section
/// (no API key available) drives the resolver to `Config` source
/// → bypasses the early-return → `build_from_resolved_async`
/// returns the missing-API-key Err → mapped to None. Pins the
/// non-Ollama-no-key path in build_llm_client.
#[tokio::test]
async fn test_build_llm_client_xai_backend_without_api_key_returns_none() {
    let _guard = env_var_lock();
    fx_f1_clear_llm_env();
    use crate::config::LlmSection;
    let mut cfg = AppConfig::default();
    cfg.llm = Some(LlmSection {
        backend: Some("xai".to_string()),
        model: Some("grok-4.3".to_string()),
        api_key_env: Some("AI_MEMORY_FX_F1_NEVER_SET_XAI_KEY".to_string()),
        ..LlmSection::default()
    });
    let res = build_llm_client(FeatureTier::Smart, &cfg, std::path::Path::new(DEFAULT_DB)).await;
    assert!(
        res.is_none(),
        "xai backend without API key MUST map to None (Err path)"
    );
}

/// FX-F1 — Happy-path: Smart tier with `ollama_url` pointed at a
/// wiremock-backed `/api/tags` endpoint. Resolver lands on the
/// `Legacy` source (operator set `ollama_url`), bypasses the
/// early-return, calls `build_from_resolved_async` which calls
/// `new_with_url_async` against the mock — the health probe
/// returns 200, so the constructor returns Ok(Some). The
/// `Ok(Some(_))` arm of build_llm_client is exercised.
#[tokio::test(flavor = "multi_thread")]
async fn test_build_llm_client_ollama_happy_path_against_wiremock() {
    let _guard = env_var_lock();
    fx_f1_clear_llm_env();
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"models":[]}"#))
        .mount(&server)
        .await;
    let mut cfg = AppConfig::default();
    cfg.ollama_url = Some(server.uri());
    cfg.llm_model = Some("test-model".to_string());
    let res = build_llm_client(FeatureTier::Smart, &cfg, std::path::Path::new(DEFAULT_DB)).await;
    assert!(
        res.is_some(),
        "wiremock-backed /api/tags must drive build_llm_client to Some"
    );
}

/// FX-F1 — `build_from_resolved_async` Ollama arm directly. Mirrors
/// the sync test in `llm::tests::*` but exercises the FX-D1 async
/// sibling against a wiremock-backed endpoint. Pins the happy path.
#[tokio::test(flavor = "multi_thread")]
async fn test_build_from_resolved_async_ollama_happy_path() {
    let _guard = env_var_lock();
    fx_f1_clear_llm_env();
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"models":[]}"#))
        .mount(&server)
        .await;
    let mut cfg = AppConfig::default();
    cfg.ollama_url = Some(server.uri());
    cfg.llm_model = Some("test-model".to_string());
    let resolved = cfg.resolve_llm(None, None, None);
    let client = crate::llm::OllamaClient::build_from_resolved_async(&resolved)
        .await
        .expect("build_from_resolved_async must succeed against healthy /api/tags");
    assert!(client.is_some());
    assert!(client.unwrap().is_ollama_native());
}

/// FX-F1 — `build_from_resolved_async` Ollama arm against an
/// unreachable URL (TCP RST). Pins the Err return path so the
/// caller's `Ok(Some)/Ok(None)/Err` match still routes the failure
/// without a panic.
#[tokio::test(flavor = "multi_thread")]
async fn test_build_from_resolved_async_ollama_unreachable_errs() {
    let _guard = env_var_lock();
    fx_f1_clear_llm_env();
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut cfg = AppConfig::default();
    cfg.ollama_url = Some(format!("http://127.0.0.1:{port}"));
    cfg.llm_model = Some("test-model".to_string());
    let resolved = cfg.resolve_llm(None, None, None);
    let res = crate::llm::OllamaClient::build_from_resolved_async(&resolved).await;
    assert!(
        res.is_err(),
        "unreachable Ollama endpoint MUST surface as Err"
    );
}

/// FX-F1 — `build_from_resolved_async` non-Ollama branch where the
/// resolver could not produce an API key. Pins the missing-key Err
/// arm with the canonical error-message pattern.
#[tokio::test(flavor = "multi_thread")]
async fn test_build_from_resolved_async_non_ollama_missing_key_errs() {
    let _guard = env_var_lock();
    fx_f1_clear_llm_env();
    use crate::config::LlmSection;
    let mut cfg = AppConfig::default();
    cfg.llm = Some(LlmSection {
        backend: Some("anthropic".to_string()),
        model: Some("claude-opus-4.7".to_string()),
        api_key_env: Some("AI_MEMORY_FX_F1_NEVER_SET_ANTHROPIC_KEY".to_string()),
        ..LlmSection::default()
    });
    let resolved = cfg.resolve_llm(None, None, None);
    let res = crate::llm::OllamaClient::build_from_resolved_async(&resolved).await;
    let err = match res {
        Err(e) => e,
        Ok(_) => panic!("anthropic backend without API key MUST Err"),
    };
    let msg = format!("{err}");
    assert!(
        msg.contains("requires an API key"),
        "missing-key error must cite the API key requirement; got: {msg}"
    );
}

/// FX-F1 — `build_from_resolved_async` non-Ollama branch with an
/// API key resolves to `Ok(Some)` because
/// `new_openai_compatible` does no I/O at construct time. Pins
/// the happy path on the OpenAI-compatible arm.
#[tokio::test(flavor = "multi_thread")]
async fn test_build_from_resolved_async_non_ollama_with_key_returns_some() {
    let _guard = env_var_lock();
    fx_f1_clear_llm_env();
    use crate::config::LlmSection;
    // Use a private env var that no other test touches; set it just
    // long enough for the resolver to pick it up, then unset.
    let env_name = "AI_MEMORY_FX_F1_OPENAI_KEY";
    // SAFETY: env mutation guarded by env_var_lock; restored below.
    unsafe { std::env::set_var(env_name, "sk-test-fx-f1-fake-key") };
    let mut cfg = AppConfig::default();
    cfg.llm = Some(LlmSection {
        backend: Some("openai".to_string()),
        model: Some("gpt-5".to_string()),
        api_key_env: Some(env_name.to_string()),
        ..LlmSection::default()
    });
    let resolved = cfg.resolve_llm(None, None, None);
    let res = crate::llm::OllamaClient::build_from_resolved_async(&resolved).await;
    unsafe { std::env::remove_var(env_name) };
    let client = res.expect("openai backend with key MUST return Ok");
    assert!(
        client.is_some(),
        "build_from_resolved_async with key MUST produce Some(client)"
    );
    assert!(
        !client.unwrap().is_ollama_native(),
        "openai backend must NOT report ollama-native"
    );
}

/// FX-F1 — exercises the `Env` source bypass of the
/// `build_llm_client` early-return arm: operator sets
/// `AI_MEMORY_LLM_BACKEND=ollama` + `AI_MEMORY_LLM_BASE_URL`
/// pointing at an unreachable endpoint. Resolver source = Env →
/// no early-return → constructor errors → mapped to None
/// (Err→None arm in build_llm_client).
#[tokio::test]
async fn test_build_llm_client_env_backend_unreachable_returns_none() {
    let _guard = env_var_lock();
    fx_f1_clear_llm_env();
    // SAFETY: env mutation guarded by env_var_lock; cleared below.
    unsafe {
        std::env::set_var("AI_MEMORY_LLM_BACKEND", "ollama");
        std::env::set_var("AI_MEMORY_LLM_BASE_URL", "http://127.0.0.1:1");
    }
    let cfg = AppConfig::default();
    let res = build_llm_client(FeatureTier::Keyword, &cfg, std::path::Path::new(DEFAULT_DB)).await;
    unsafe {
        std::env::remove_var("AI_MEMORY_LLM_BACKEND");
        std::env::remove_var("AI_MEMORY_LLM_BASE_URL");
    }
    // Env source bypasses the early return → constructor errors on
    // unreachable endpoint → mapped to None.
    assert!(
        res.is_none(),
        "env-source backend against unreachable URL MUST map to None"
    );
}

// ===========================================================================
// FX-F1 — additional helper-function coverage uplift.
// The build_llm_client tests above close the FX-D1 gap; these tests
// pin the smaller helper surfaces (`apply_anonymize_default`,
// `resolve_admin_agent_ids`) that previously had narrow branches
// uncovered. Each closes one or two uncovered lines so the file
// floor (85%) clears comfortably.
// ===========================================================================

/// FX-F1 / #10749 — `apply_anonymize_default` activates the in-memory
/// anonymize fallback without mutating the process environment.
#[test]
fn test_apply_anonymize_default_sets_env_when_unset() {
    let _guard = env_var_lock();
    // SAFETY: serialised through env_var_lock.
    let prev = std::env::var("AI_MEMORY_ANONYMIZE").ok();
    unsafe { std::env::remove_var("AI_MEMORY_ANONYMIZE") };
    let mut cfg = AppConfig::default();
    cfg.identity = Some(crate::config::IdentityConfig {
        anonymize_default: true,
        ..crate::config::IdentityConfig::default()
    });
    apply_anonymize_default(&cfg);
    let enabled = crate::identity::anonymize_default_enabled();
    let env_got = std::env::var("AI_MEMORY_ANONYMIZE").ok();
    crate::identity::set_config_anonymize_default(false);
    // Restore env before asserting so a failure doesn't leak.
    match prev {
        Some(v) => unsafe { std::env::set_var("AI_MEMORY_ANONYMIZE", v) },
        None => unsafe { std::env::remove_var("AI_MEMORY_ANONYMIZE") },
    }
    assert!(
        enabled,
        "anonymize_default=true with env unset MUST enable anonymize_default_enabled()"
    );
    assert_eq!(
        env_got, None,
        "apply_anonymize_default must not mutate process env (#10749)"
    );
}

/// FX-F1 / #10749 — `apply_anonymize_default` leaves an explicit env var
/// in control ("env wins over config" precedence rule).
#[test]
fn test_apply_anonymize_default_preserves_existing_env() {
    let _guard = env_var_lock();
    let prev = std::env::var("AI_MEMORY_ANONYMIZE").ok();
    unsafe { std::env::set_var("AI_MEMORY_ANONYMIZE", "0") };
    let mut cfg = AppConfig::default();
    cfg.identity = Some(crate::config::IdentityConfig {
        anonymize_default: true,
        ..crate::config::IdentityConfig::default()
    });
    apply_anonymize_default(&cfg);
    let enabled = crate::identity::anonymize_default_enabled();
    let got = std::env::var("AI_MEMORY_ANONYMIZE").ok();
    crate::identity::set_config_anonymize_default(false);
    match prev {
        Some(v) => unsafe { std::env::set_var("AI_MEMORY_ANONYMIZE", v) },
        None => unsafe { std::env::remove_var("AI_MEMORY_ANONYMIZE") },
    }
    assert_eq!(
        got.as_deref(),
        Some("0"),
        "env-var precedence: pre-set AI_MEMORY_ANONYMIZE MUST survive apply_anonymize_default"
    );
    assert!(
        !enabled,
        "explicit AI_MEMORY_ANONYMIZE=0 MUST override config anonymize_default=true"
    );
}

/// FX-F1 — `resolve_admin_agent_ids` empty-entry handling.
/// `AI_MEMORY_ADMIN_AGENT_IDS="alice,,bob"` should drop the empty
/// entry without erroring. Pins the `continue` branch on line
/// 1882 of the env-csv walker.
#[test]
fn test_resolve_admin_agent_ids_skips_empty_entries() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let prev = std::env::var("AI_MEMORY_ADMIN_AGENT_IDS").ok();
    unsafe { std::env::set_var("AI_MEMORY_ADMIN_AGENT_IDS", "alice,,bob,,") };
    let ids = resolve_admin_agent_ids(None);
    match prev {
        Some(v) => unsafe { std::env::set_var("AI_MEMORY_ADMIN_AGENT_IDS", v) },
        None => unsafe { std::env::remove_var("AI_MEMORY_ADMIN_AGENT_IDS") },
    }
    assert_eq!(
        ids,
        vec!["alice".to_string(), "bob".to_string()],
        "empty entries between commas MUST be skipped, not surface as agent_ids"
    );
}

/// FX-F1 — `resolve_admin_agent_ids` rejects malformed entries
/// with a warn-log, preserving the valid ones. Pins the Err arm
/// of `validate_agent_id` on line 1901-1905.
#[test]
fn test_resolve_admin_agent_ids_drops_malformed_entries() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let prev = std::env::var("AI_MEMORY_ADMIN_AGENT_IDS").ok();
    // `bad id with spaces` fails `validate_agent_id`'s shape
    // check; `alice` passes; `*` is the post-#980 reject.
    unsafe { std::env::set_var("AI_MEMORY_ADMIN_AGENT_IDS", "alice,bad id,*,bob") };
    let ids = resolve_admin_agent_ids(None);
    match prev {
        Some(v) => unsafe { std::env::set_var("AI_MEMORY_ADMIN_AGENT_IDS", v) },
        None => unsafe { std::env::remove_var("AI_MEMORY_ADMIN_AGENT_IDS") },
    }
    assert!(ids.contains(&"alice".to_string()));
    assert!(ids.contains(&"bob".to_string()));
    assert!(
        !ids.iter().any(|s| s.contains(' ')),
        "malformed entries MUST be dropped"
    );
    assert!(
        !ids.contains(&"*".to_string()),
        "wildcard `*` MUST be dropped (post-#980)"
    );
}

/// FX-F1 — `resolve_admin_agent_ids` falls through to the config
/// when the env var is unset/empty. Pins the
/// `admin_cfg.map(...).unwrap_or_default()` tail.
#[test]
fn test_resolve_admin_agent_ids_falls_back_to_config() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let prev = std::env::var("AI_MEMORY_ADMIN_AGENT_IDS").ok();
    unsafe { std::env::remove_var("AI_MEMORY_ADMIN_AGENT_IDS") };
    // Empty env → fall through to config.
    let ids = resolve_admin_agent_ids(None);
    // Restore env before asserting.
    if let Some(v) = prev {
        unsafe { std::env::set_var("AI_MEMORY_ADMIN_AGENT_IDS", v) };
    }
    assert!(
        ids.is_empty(),
        "no env + no config MUST resolve to empty allowlist (secure default)"
    );
}

/// FX-F1 — `resolve_admin_agent_ids` honours a whitespace-only
/// `AI_MEMORY_ADMIN_AGENT_IDS` value as "unset" (the
/// `!raw.trim().is_empty()` guard). Pins the guard arm.
#[test]
fn test_resolve_admin_agent_ids_whitespace_env_falls_to_config() {
    let _guard = crate::identity::agent_id_env_test_lock();
    let prev = std::env::var("AI_MEMORY_ADMIN_AGENT_IDS").ok();
    unsafe { std::env::set_var("AI_MEMORY_ADMIN_AGENT_IDS", "   ") };
    let ids = resolve_admin_agent_ids(None);
    match prev {
        Some(v) => unsafe { std::env::set_var("AI_MEMORY_ADMIN_AGENT_IDS", v) },
        None => unsafe { std::env::remove_var("AI_MEMORY_ADMIN_AGENT_IDS") },
    }
    assert!(
        ids.is_empty(),
        "whitespace-only env MUST be treated as unset"
    );
}

// ===========================================================================
// FX-F2 (coverage, #1432) — close the daemon_runtime.rs floor regression
// observed on the Per-Module Coverage Thresholds CI gate after the
// post-FX-F1 churn (HEADER_AGENT_ID SSOT migration #19eddac9, L1-L4
// capture-turn #49e04daf, etc.) shifted branch-hit counts and dropped
// measured coverage from 85.00% (pinned by 197640745) to 84.89% (-0.11pp).
// These tests cover the `build_store_handle` URL-scheme dispatch arms
// and `resolve_configured_embedding_dim` resolution-ladder arms — every
// branch in both helpers is exercised under `cfg(feature = "sal")` test
// builds with no live Postgres needed.
// ===========================================================================

/// FX-F2 — `build_store_handle` defaults to SqliteStore at the
/// `--db` path when `--store-url` is absent. Pins the `None` arm
/// at lines 2708-2715.
#[cfg(feature = "sal")]
#[tokio::test]
async fn fx_f2_build_store_handle_no_url_falls_through_to_db_path() {
    // "Absent --store-url" means no arg AND no env channel. Take the
    // shared store-url env lock and clear the #1927 env vars so a
    // concurrent sibling test can't leak a postgres:// URL into this
    // fallthrough assertion (the pollution race this pins closed).
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    // SAFETY: env mutation serialised by the StoreUrlEnvGuard.
    unsafe {
        std::env::remove_var(STORE_URL_ENV);
        std::env::remove_var(STORE_URL_FILE_ENV);
    }
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("fallthrough.db");
    let (backend, _store) = build_store_handle(
        None,
        &db,
        None,
        None,
        false,
        crate::store::PoolConfig::default(),
    )
    .await
    .expect("absent --store-url MUST resolve to SqliteStore via --db");
    assert!(matches!(backend, crate::handlers::StorageBackend::Sqlite));
}

/// FX-F2 — `resolve_configured_embedding_dim` returns the canonical
/// dim from the resolver when the model id is in
/// `KNOWN_EMBEDDING_DIMS`. Pins the first arm of the resolution
/// ladder (line 2615-2616).
#[cfg(feature = "sal")]
#[test]
fn fx_f2_resolve_configured_embedding_dim_canonical_lookup_wins() {
    let _g = env_var_lock();
    let mut cfg = AppConfig::default();
    // `nomic-embed-text-v1.5` is in KNOWN_EMBEDDING_DIMS at 768.
    cfg.embeddings = Some(crate::config::EmbeddingsSection {
        model: Some("nomic-embed-text-v1.5".to_string()),
        ..crate::config::EmbeddingsSection::default()
    });
    let tier_cfg = FeatureTier::Semantic.config();
    let dim = resolve_configured_embedding_dim(&cfg, &tier_cfg);
    assert!(
        dim == Some(Edi::Configured(768)),
        "canonical lookup MUST return 768 for nomic-embed-text-v1.5; got: {dim:?}"
    );
}

/// FX-F2 — `resolve_configured_embedding_dim` falls through to the
/// legacy flat-field arm when the resolver yields no dim. Pins the
/// `or_else(|| app_config.embedding_model...)` arm (line 2617-2623).
/// The legacy `EmbeddingModel::from_str` accepts the underscore
/// variant `mini_lm_l6_v2`; canonical lookup goes through the
/// `[embeddings]` section, which we omit here so the resolver
/// returns `embedding_dim = None` and the legacy parse arm fires.
#[cfg(feature = "sal")]
#[test]
fn fx_f2_resolve_configured_embedding_dim_legacy_flat_field_path() {
    let _g = env_var_lock();
    let mut cfg = AppConfig::default();
    // No [embeddings] section → resolver returns None for dim.
    // Legacy flat-field `embedding_model` parses as the 2-family enum.
    cfg.embedding_model = Some("mini_lm_l6_v2".to_string());
    let tier_cfg = FeatureTier::Semantic.config();
    let dim = resolve_configured_embedding_dim(&cfg, &tier_cfg);
    assert!(
        dim == Some(Edi::Configured(384)),
        "legacy flat-field path MUST resolve mini_lm_l6_v2 to 384; got: {dim:?}"
    );
}

/// FX-F2 — `resolve_configured_embedding_dim` falls all the way
/// through to the tier-preset arm when neither resolver nor legacy
/// flat-field yields a dim. Pins the final `or_else(|| preset...)`
/// arm (line 2624).
#[cfg(feature = "sal")]
#[test]
fn fx_f2_resolve_configured_embedding_dim_preset_fallback() {
    let _g = env_var_lock();
    let cfg = AppConfig::default();
    // Default config: no [embeddings] section + no legacy
    // embedding_model field. Semantic tier preset HAS an embedding
    // model so the preset arm fires (Some(_)). Keyword tier preset
    // is None so we'd get None — but Semantic is the load-bearing
    // case for the postgres-schema-bootstrap path documented at the
    // function comment.
    let tier_cfg = FeatureTier::Semantic.config();
    let dim = resolve_configured_embedding_dim(&cfg, &tier_cfg);
    assert_eq!(
        dim,
        Some(Edi::Defaulted(384)),
        "Semantic tier preset MUST yield a Defaulted dim via the fallback arm"
    );
}

/// FX-F2 — `resolve_configured_embedding_dim` passes a parse-error
/// in the legacy flat-field arm through to the next arm
/// (`.and_then(|raw| raw.parse(...).ok())`). The function returns
/// the resolver-supplied dim (whatever
/// `AppConfig::resolve_embeddings()` produced from defaults) when
/// the operator's malformed flat-field is dropped. Pins the
/// `.and_then(..., .ok())` None-on-parse-fail arm at line 2621.
#[cfg(feature = "sal")]
#[test]
fn fx_f2_resolve_configured_embedding_dim_malformed_legacy_drops_silently() {
    let _g = env_var_lock();
    let mut cfg = AppConfig::default();
    // Unparseable value — `EmbeddingModel::from_str` rejects it
    // and the `.ok()` swallows the error, falling through to the
    // preset arm.
    cfg.embedding_model = Some("not-a-real-model".to_string());
    let tier_cfg = FeatureTier::Semantic.config();
    let dim = resolve_configured_embedding_dim(&cfg, &tier_cfg);
    // The resolver+preset combination still yields a Some (default
    // semantic tier has an embedding model preset). The test pins
    // the silent-drop behaviour: the function does NOT panic /
    // bail on an unparseable legacy override.
    assert_eq!(
        dim,
        Some(Edi::Defaulted(384)),
        "unparseable legacy embedding_model MUST be dropped silently \
         (the .ok() arm), preset fallback fires, Defaulted (#9933)"
    );
}

// -----------------------------------------------------------------
// FUPC — body-exercising sweep-loop tests. The pre-existing
// spawn-and-abort smoke tests use a 60s interval, so the loop body
// (the actual db::gc / sweep / checkpoint calls + their info-log
// branches) never fires inside the 20ms abort window. These drive a
// 1ms interval against seeded state so the body runs at least once.
// -----------------------------------------------------------------

// ── v1.0.0 pg-parity PR-B — verify-audit-trail --store-url dispatch ──

#[tokio::test]
async fn prb_run_verify_audit_trail_sqlite_paths() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    // SAFETY: the store-url env lock serialises every store-url env test;
    // clearing the channels here makes the argv store-url authoritative.
    unsafe {
        std::env::remove_var(STORE_URL_ENV);
        std::env::remove_var(STORE_URL_FILE_ENV);
    }
    let env = TestEnv::fresh();
    drop(crate::db::open(&env.db_path).expect("init sqlite db for read-only verify"));
    let cfg = crate::config::AppConfig::default();
    // No `--store-url` → the local `--db` sqlite branch.
    let code = run_verify_audit_trail(&env.db_path, &prb_args(None), &cfg, None)
        .await
        .expect("sqlite None branch verifies");
    assert!(code == 0 || code == 1, "sqlite verify returns an exit code");
    // A `sqlite://<path>` store-url strips to that path (same db here).
    let url = format!("sqlite://{}", env.db_path.to_string_lossy());
    run_verify_audit_trail(&env.db_path, &prb_args(Some(&url)), &cfg, None)
        .await
        .expect("sqlite:// branch verifies");
}

#[tokio::test]
async fn prb_run_verify_audit_trail_unrecognised_scheme_errs() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    // SAFETY: serialised by the store-url env lock (see sibling test).
    unsafe {
        std::env::remove_var(STORE_URL_ENV);
        std::env::remove_var(STORE_URL_FILE_ENV);
    }
    let env = TestEnv::fresh();
    drop(crate::db::open(&env.db_path).expect("init sqlite db for read-only verify"));
    let cfg = crate::config::AppConfig::default();
    let res =
        run_verify_audit_trail(&env.db_path, &prb_args(Some("mysql://h/db")), &cfg, None).await;
    assert!(res.is_err(), "an unrecognised store-url scheme is refused");
}

/// The postgres DISPATCH arm of `run_verify_audit_trail`
/// (`Some(url) if is_postgres_url(url)` → the pg twin) — driven through
/// the dispatcher (not `verify_audit_trail_postgres` directly) so the
/// `is_postgres_url` match-arm is exercised; an unreachable endpoint
/// surfaces the connect error. The sqlite / None / unrecognised arms
/// are pinned by the sibling tests above. (Per-Module Coverage: the
/// `assert_cmd` integration test spawns a subprocess llvm-cov does not
/// instrument, so these in-process unit tests are what cover the
/// dispatcher's arms.)
#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn prb_run_verify_audit_trail_postgres_dispatch_errs() {
    let store_url_outer_env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire();
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
    // SAFETY: serialised by the store-url env lock (see sibling tests).
    unsafe {
        std::env::remove_var(STORE_URL_ENV);
        std::env::remove_var(STORE_URL_FILE_ENV);
    }
    let env = TestEnv::fresh();
    drop(crate::db::open(&env.db_path).expect("init sqlite db for read-only verify"));
    let cfg = crate::config::AppConfig::default();
    let res = run_verify_audit_trail(
        &env.db_path,
        &prb_args(Some("postgres://prb:prb@127.0.0.1:1/nodb")),
        &cfg,
        None,
    )
    .await;
    assert!(
        res.is_err(),
        "a postgres --store-url to an unreachable endpoint is a connect error"
    );
}
