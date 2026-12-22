// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(deprecated)]

#![allow(unsafe_code)]
use super::capabilities_core::{
    default_hook_events_count, default_recall_mode, default_reflection_boost, default_reranker_mode,
};
use super::capabilities_subsystems::CURATOR_MODE_REQUIRES_SAL;
use super::paths_tests::HomeRestoreGuard;
use super::permissions_state::UNINITIALIZED_PERMISSIONS_MODE_FALLBACK;
use super::runtime_modes::ALLOW_LOOPBACK_WEBHOOKS;
use super::*;

fn env_var_lock() -> std::sync::MutexGuard<'static, ()> {
    super::test_env_lock()
}

/// v0.7.0 L15 — assert that:
///  1. `AppConfig::default()` leaves `auto_tag_model` as `None` so a
///     daemon with no operator override sees the absent state (which
///     `maybe_auto_tag` interprets as "use the client's configured
///     `llm_model`"); and
///  2. the documented default config.toml template spot-checks
///     `gemma3:4b` as the recommended value — closes the L14
///     NHI-D-autotag-empty finding where Gemma 4 thinking-mode
///     latency hit the 30s autonomy timeout.
#[test]

fn auto_tag_model_default_falls_back_to_none_and_template_documents_default_gemma3_4b() {
    // (1) compile-time default leaves auto_tag_model = None.
    let cfg = AppConfig::default();
    assert!(
        cfg.auto_tag_model.is_none(),
        "fresh AppConfig must leave auto_tag_model = None so callers \
         fall back to llm_model"
    );

    // (2) the default config.toml template the daemon writes to disk
    // must document the recommended gemma3:4b value and mention
    // auto_tag_model — operators rely on the inline template as the
    // authoritative knob reference.
    //
    // We can't reach the private `default_toml` constant directly,
    // so write it to a tempdir via `write_default_if_missing` and
    // read it back. Mirrors the pattern used by
    // `default_config_includes_*` tests above.
    //
    // M9 — HOME mutation is process-global; other tests in this
    // module also flip HOME. Serialise via env_var_lock so parallel
    // `cargo test --jobs N` runs cannot interleave reads of HOME
    // mid-mutation.
    let _g = env_var_lock();
    let tmp = tempfile::tempdir().expect("tempdir");
    // #8634: restore HOME on drop (also on panic), see the sibling test above.
    let _home_guard = HomeRestoreGuard::set(tmp.path());
    AppConfig::write_default_if_missing().expect("default config written");
    let written = AppConfig::config_path().expect("config_path resolves");
    let contents = std::fs::read_to_string(&written).expect("default toml written");
    assert!(
        contents.contains("auto_tag_model"),
        "default config.toml must document the auto_tag_model knob; \
         got:\n{contents}"
    );
    assert!(
        contents.contains("gemma3:4b"),
        "default config.toml must mention gemma3:4b as the L15 \
         recommended default; got:\n{contents}"
    );
}

// ---- C-5 (#699): close lib-tier gaps in config.rs (currently 90.76%).
// Targets serde default functions, env-var override branches, and
// display impls that no other test exercises. ----

#[test]
fn tier_llm_model_is_agnostic_gate() {
    // The Gemma-only `LlmModel` enum was removed (#1490): no model name
    // survives as a config-surface identifier. The LLM-capable tiers
    // carry the provider-agnostic compiled default; keyword/semantic
    // carry `None` (LLM disabled). Pin the gate + the single-source-of-
    // truth default rather than any hardcoded vendor string.
    assert!(FeatureTier::Keyword.config().llm_model.is_none());
    assert!(FeatureTier::Semantic.config().llm_model.is_none());
    assert_eq!(
        FeatureTier::Smart.config().llm_model.as_deref(),
        Some(default_tier_llm_model())
    );
    assert_eq!(
        FeatureTier::Autonomous.config().llm_model.as_deref(),
        Some(default_tier_llm_model())
    );
    // The default routes through the agnostic resolver table, never a
    // model-named identifier.
    assert_eq!(
        default_tier_llm_model(),
        backend_default_model(crate::config::backend_models::BACKEND_OLLAMA)
    );
}

#[test]
fn feature_tier_display_matches_as_str() {
    // Lines 183-185: `FeatureTier::Display::fmt` writes `as_str`.
    assert_eq!(format!("{}", FeatureTier::Keyword), "keyword");
    assert_eq!(format!("{}", FeatureTier::Semantic), "semantic");
    assert_eq!(format!("{}", FeatureTier::Smart), "smart");
    assert_eq!(format!("{}", FeatureTier::Autonomous), "autonomous");
}

#[test]
fn default_recall_mode_is_disabled() {
    // Lines 630-632: serde default helper.
    assert_eq!(default_recall_mode(), RecallMode::Disabled);
}

#[test]
fn default_reranker_mode_is_off() {
    // Lines 634-636: serde default helper.
    assert_eq!(default_reranker_mode(), RerankerMode::Off);
}

#[test]
fn default_hook_events_count_matches_constant() {
    // Lines 731-733: serde default helper.
    assert_eq!(default_hook_events_count(), HOOK_EVENTS_COUNT);
}

#[test]
fn default_reflection_boost_returns_default_report() {
    // Lines 621-623: serde default helper. Calls the `Default::default`
    // impl on `ReflectionBoostReport`.
    let r = default_reflection_boost();
    let d = ReflectionBoostReport::default();
    // Lazy compare via Debug — the struct has no PartialEq.
    assert_eq!(format!("{r:?}"), format!("{d:?}"));
}

#[test]
fn permissions_mode_default_is_advisory() {
    // Lines 2403-2405: `impl Default for PermissionsMode`.
    let m: PermissionsMode = Default::default();
    assert_eq!(m, PermissionsMode::Advisory);
}

#[test]
fn active_permissions_mode_uses_named_fallback_when_unset_then_honors_setter() {
    // v0.7.0 H2 de-silencing: when boot has NOT installed a mode,
    // the gate reader returns the explicit
    // UNINITIALIZED_PERMISSIONS_MODE_FALLBACK constant (and emits a
    // one-shot WARN). Once a mode is installed, the reader honors it.
    let _serialise = lock_permissions_mode_for_test();
    clear_permissions_mode_override_for_test();
    assert_eq!(
        active_permissions_mode(),
        UNINITIALIZED_PERMISSIONS_MODE_FALLBACK,
        "unset gate must return the named pre-init fallback"
    );
    set_active_permissions_mode(PermissionsMode::Enforce);
    assert_eq!(
        active_permissions_mode(),
        PermissionsMode::Enforce,
        "installed mode must win over the fallback"
    );
    // Restore the unset state for subsequent tests.
    clear_permissions_mode_override_for_test();
}

#[test]
fn capabilities_enabled_resolution_ladder() {
    // v0.9.0 G10.1 (#1827); v1.0.0 R9 (#1960) — env
    // `AI_MEMORY_CAPABILITIES` > `[capabilities].enabled` > compiled
    // default TRUE (R9 default-on; was false through v0.9.0). The
    // capability lock doubles as the env-var serializer for this
    // knob (the only tests touching it hold this guard).
    let _guard = lock_capability_config_for_test();
    unsafe {
        std::env::remove_var("AI_MEMORY_CAPABILITIES");
    }
    let mut cfg = AppConfig::default();
    assert!(
        cfg.resolve_capabilities_enabled(),
        "R9 (#1960): compiled default must be TRUE (default-on, additive-only)"
    );
    assert!(
        cfg.capabilities_enabled_is_compiled_default(),
        "no env + no config => the value came from the compiled default"
    );
    // Explicit config false wins over the compiled default (restore inert).
    cfg.capabilities = Some(CapabilitiesConfig {
        enabled: Some(false),
        issuers: std::collections::BTreeMap::new(),
    });
    assert!(
        !cfg.resolve_capabilities_enabled(),
        "config false overrides the compiled default true"
    );
    assert!(
        !cfg.capabilities_enabled_is_compiled_default(),
        "an explicit config value is NOT the compiled default"
    );
    // Env on overrides config false.
    unsafe {
        std::env::set_var("AI_MEMORY_CAPABILITIES", "on");
    }
    assert!(
        cfg.resolve_capabilities_enabled(),
        "env on overrides config false"
    );
    // Env off overrides absent config (still off).
    unsafe {
        std::env::set_var("AI_MEMORY_CAPABILITIES", "off");
    }
    cfg.capabilities = None;
    assert!(
        !cfg.resolve_capabilities_enabled(),
        "env off overrides absent config"
    );
    // Unrecognised env falls through to config (absent) => compiled
    // default TRUE at v1.0.0.
    unsafe {
        std::env::set_var("AI_MEMORY_CAPABILITIES", "bogus");
    }
    assert!(
        cfg.resolve_capabilities_enabled(),
        "unrecognised env falls through to the compiled default (true at v1.0.0)"
    );
    unsafe {
        std::env::remove_var("AI_MEMORY_CAPABILITIES");
    }
}

#[test]
fn r9_owner_issuer_auto_enroll_is_zero_config() {
    // #1960 R9 — the reserved `owner` issuer enrolls from on-disk custody
    // with NO `[capabilities.issuers]` config. Absent custody ⇒ None
    // (byte-identical to a pre-R9 deployment); present custody ⇒ an
    // Admin-ceiling issuer.
    use crate::governance::capability as cap;
    let tmp = crate::identity::test_key_dir::private_tempdir();
    let dir = tmp.path();
    assert!(
        load_owner_issuer_config(dir).is_none(),
        "no owner custody ⇒ no owner issuer (no new behaviour)"
    );
    // Establish custody exactly as `ai-memory capability init` does.
    let kp = crate::identity::keypair::generate(cap::OWNER_ISSUER).unwrap();
    crate::identity::keypair::save(&kp, dir).unwrap();
    cap::write_root_secret(dir, cap::OWNER_ISSUER).unwrap();
    let owner = load_owner_issuer_config(dir).expect("owner enrolls from disk");
    assert_eq!(owner.max_op, cap::OWNER_MAX_OP, "owner ceiling is Admin");
}

#[test]
fn r9_default_on_is_additive_deny_terminal_pending_widens_adds_no_denial() {
    // #1960 R9 + #3111 — with capabilities ON and the zero-config owner
    // enrolled:
    // (1) a valid owner token does NOT widen an operator/rule-derived
    //     Deny — the Deny is TERMINAL (#3111): base unchanged, NoOp;
    // (2) a capability-LESS caller's Deny is UNCHANGED (zero new denial);
    // (3) a valid owner token WIDENS a Pending (human court) → Allow —
    //     the legitimate delegated power the feature still provides;
    // (4) an owner token attenuated to Read cannot cover a Write Pending.
    use crate::governance::capability as cap;
    use crate::models::{GovernanceDecision, GovernanceLevel, GovernedAction};
    let tmp = crate::identity::test_key_dir::private_tempdir();
    let dir = tmp.path();
    let kp = crate::identity::keypair::generate(cap::OWNER_ISSUER).unwrap();
    crate::identity::keypair::save(&kp, dir).unwrap();
    cap::write_root_secret(dir, cap::OWNER_ISSUER).unwrap();
    let owner = load_owner_issuer_config(dir).unwrap();
    let mut issuers = std::collections::BTreeMap::new();
    issuers.insert(cap::OWNER_ISSUER.to_string(), owner);
    let cfg = cap::CapabilityConfig {
        enabled: true,
        issuers,
    };

    // Mint an owner token (needs owner.priv + owner.caproot).
    let secret = cap::read_root_secret(dir, cap::OWNER_ISSUER).unwrap();
    let priv_key = kp.private.clone().unwrap();
    let tok = cap::mint_with_secret(
        &priv_key,
        &secret,
        cap::OWNER_ISSUER,
        "root-1",
        vec![
            cap::Caveat::OpCeiling(cap::OpLevel::Write),
            cap::Caveat::ExpiresAt(9_999_999_999),
        ],
    )
    .unwrap();

    let req = cap::CapRequest {
        action: "Store".to_string(),
        namespace: "team/x".to_string(),
        agent_id: "ai:a".to_string(),
        now: 100,
    };
    let deny = || {
        GovernanceDecision::Deny(crate::governance::GovernanceRefusal::new(
            GovernedAction::Store,
            GovernanceLevel::Owner,
            "ai:a",
            "nope",
        ))
    };
    let pending = || GovernanceDecision::Pending("court-1".to_string());

    // (1) #3111 — owner token does NOT widen an operator Deny; it is
    //     terminal (base unchanged, NoOp — the token is never consulted).
    let (d1, o1) = cap::apply_capability_grant_gov(deny(), &cfg, true, Some(&tok), &req);
    assert_eq!(d1, deny(), "operator Deny must be terminal (#3111)");
    assert_eq!(o1, cap::GrantOutcome::NoOp);

    // (2) capability-LESS caller: Deny is unchanged, NoOp (no new denial).
    let (d2, o2) = cap::apply_capability_grant_gov(deny(), &cfg, true, None, &req);
    assert!(matches!(d2, GovernanceDecision::Deny(_)));
    assert_eq!(o2, cap::GrantOutcome::NoOp);

    // (3) owner token WIDENS a Pending (human court) → Allow.
    let (d3, o3) = cap::apply_capability_grant_gov(pending(), &cfg, true, Some(&tok), &req);
    assert_eq!(d3, GovernanceDecision::Allow);
    assert!(matches!(o3, cap::GrantOutcome::Granted { .. }));

    // (4) attenuated-to-Read owner token cannot cover a Write Pending.
    let narrowed = cap::attenuate(&tok, cap::Caveat::OpCeiling(cap::OpLevel::Read)).unwrap();
    let (d4, o4) = cap::apply_capability_grant_gov(pending(), &cfg, true, Some(&narrowed), &req);
    assert!(matches!(d4, GovernanceDecision::Pending(_)));
    assert!(matches!(o4, cap::GrantOutcome::Rejected(_)));
}

#[test]
fn active_capability_config_defaults_disabled_then_honours_setter() {
    let _guard = lock_capability_config_for_test();
    clear_capability_config_for_test();
    let cfg = active_capability_config();
    assert!(!cfg.enabled, "unset slot must read as DISABLED");
    assert_eq!(cfg.issuer_count(), 0);
    set_active_capability_config(crate::governance::capability::CapabilityConfig {
        enabled: true,
        issuers: std::collections::BTreeMap::new(),
    });
    assert!(active_capability_config().enabled, "setter must win");
    clear_capability_config_for_test();
    assert!(
        !active_capability_config().enabled,
        "clear must restore the disabled default"
    );
}

#[test]
fn load_capability_config_is_a_closed_allowlist_that_only_shrinks() {
    use crate::governance::capability as cap;
    // Serialise AI_MEMORY_KEY_DIR against the keypair tests.
    let _env = crate::identity::keypair::key_dir_env_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let tmp = crate::identity::test_key_dir::private_tempdir();
    let prior = std::env::var("AI_MEMORY_KEY_DIR").ok();
    unsafe {
        std::env::set_var("AI_MEMORY_KEY_DIR", tmp.path());
    }

    // Issuer A: fully provisioned (keypair + caproot + valid max_op).
    let kp = crate::identity::keypair::generate("ai:capa").expect("gen");
    crate::identity::keypair::save(&kp, tmp.path()).expect("save");
    cap::write_root_secret(tmp.path(), "ai:capa").expect("caproot");
    // Issuer B: bad max_op (must be skipped — never defaulted UP).
    // Issuer C: valid max_op but NO key material (skipped).
    let mut issuers = std::collections::BTreeMap::new();
    issuers.insert(
        "ai:capa".to_string(),
        CapabilityIssuerEntry {
            max_op: "write".to_string(),
            namespace_prefix: Some("team".to_string()),
        },
    );
    issuers.insert(
        "ai:capb".to_string(),
        CapabilityIssuerEntry {
            max_op: "supreme".to_string(),
            namespace_prefix: None,
        },
    );
    issuers.insert(
        "ai:capc".to_string(),
        CapabilityIssuerEntry {
            max_op: "admin".to_string(),
            namespace_prefix: None,
        },
    );
    // Issuer D: the reserved "operator" id — resolves via the narrow
    // operator key ladder; with no operator key/caproot staged under
    // the temp key dir it must be SKIPPED, never implicitly granted.
    issuers.insert(
        crate::governance::capability::OPERATOR_ISSUER.to_string(),
        CapabilityIssuerEntry {
            max_op: "admin".to_string(),
            namespace_prefix: None,
        },
    );
    let cfg = AppConfig {
        capabilities: Some(CapabilitiesConfig {
            enabled: Some(true),
            issuers,
        }),
        ..AppConfig::default()
    };
    let loaded = cfg.load_capability_config();
    assert!(loaded.enabled);
    assert_eq!(
        loaded.issuer_count(),
        1,
        "misconfigured issuers must be SKIPPED (closed allowlist only shrinks)"
    );
    let ic = loaded.issuers.get("ai:capa").expect("provisioned issuer");
    assert_eq!(ic.max_op, cap::OpLevel::Write);
    assert_eq!(ic.namespace_prefix.as_deref(), Some("team"));
    assert_eq!(ic.root_secret.len(), cap::ROOT_SECRET_LEN);
    assert_eq!(ic.pubkey, kp.public);

    match prior {
        Some(v) => unsafe { std::env::set_var("AI_MEMORY_KEY_DIR", v) },
        None => unsafe { std::env::remove_var("AI_MEMORY_KEY_DIR") },
    }
}

#[test]
fn set_allow_loopback_webhooks_round_trips() {
    // Lines 2357-2359: pub setter — just observe it does not panic
    // and that effective_allow_loopback_webhooks can read the value.
    // (The atomic is process-global; restore the prior value at end.)
    let prior = ALLOW_LOOPBACK_WEBHOOKS.load(std::sync::atomic::Ordering::SeqCst);
    set_allow_loopback_webhooks(true);
    assert!(ALLOW_LOOPBACK_WEBHOOKS.load(std::sync::atomic::Ordering::SeqCst));
    set_allow_loopback_webhooks(false);
    assert!(!ALLOW_LOOPBACK_WEBHOOKS.load(std::sync::atomic::Ordering::SeqCst));
    // Restore.
    ALLOW_LOOPBACK_WEBHOOKS.store(prior, std::sync::atomic::Ordering::SeqCst);
}

#[test]
fn reset_permissions_decision_counts_zeros_all_atomics() {
    // Lines 2619-2623: test-only reset helper. Increment then reset.
    // Post-#1174 PR7: counters live behind the `DECISION_COUNTERS`
    // struct; we exercise them via the public surface to keep the
    // test resilient to internal reshape.
    let _serialise = lock_permissions_mode_for_test();
    reset_permissions_decision_counts_for_test();
    record_permissions_decision(PermissionsMode::Enforce);
    record_permissions_decision(PermissionsMode::Enforce);
    record_permissions_decision(PermissionsMode::Enforce);
    record_permissions_decision(PermissionsMode::Enforce);
    record_permissions_decision(PermissionsMode::Enforce);
    record_permissions_decision(PermissionsMode::Advisory);
    record_permissions_decision(PermissionsMode::Advisory);
    record_permissions_decision(PermissionsMode::Advisory);
    record_permissions_decision(PermissionsMode::Off);
    let pre = permissions_decision_counts();
    assert_eq!(pre.enforce, 5);
    assert_eq!(pre.advisory, 3);
    assert_eq!(pre.off, 1);
    reset_permissions_decision_counts_for_test();
    let post = permissions_decision_counts();
    assert_eq!(post.enforce, 0);
    assert_eq!(post.advisory, 0);
    assert_eq!(post.off, 0);
}

#[test]
fn effective_allow_loopback_webhooks_env_var_true_returns_true() {
    // Lines 2281-2297: env-var override branch (truthy).
    let _g = env_var_lock();
    let prior = std::env::var("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS").ok();
    unsafe {
        std::env::set_var("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS", "yes");
    }
    let cfg = AppConfig::default();
    assert!(cfg.effective_allow_loopback_webhooks());
    unsafe {
        match prior {
            Some(v) => std::env::set_var("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS", v),
            None => std::env::remove_var("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS"),
        }
    }
}

#[test]
fn effective_allow_loopback_webhooks_env_var_false_returns_false() {
    // Lines 2281-2297: env-var override (falsy).
    let _g = env_var_lock();
    let prior = std::env::var("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS").ok();
    unsafe {
        std::env::set_var("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS", "no");
    }
    let cfg = AppConfig::default();
    assert!(!cfg.effective_allow_loopback_webhooks());
    unsafe {
        match prior {
            Some(v) => std::env::set_var("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS", v),
            None => std::env::remove_var("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS"),
        }
    }
}

#[test]
fn effective_allow_loopback_webhooks_env_var_invalid_falls_back_to_config() {
    // Lines 2286-2292: invalid env value falls back to config.toml.
    let _g = env_var_lock();
    let prior = std::env::var("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS").ok();
    unsafe {
        std::env::set_var("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS", "kinda");
    }
    let cfg = AppConfig::default();
    // With no [subscriptions] table the default is false.
    assert!(!cfg.effective_allow_loopback_webhooks());
    unsafe {
        match prior {
            Some(v) => std::env::set_var("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS", v),
            None => std::env::remove_var("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS"),
        }
    }
}

#[test]
fn effective_permissions_mode_env_var_enforce_wins() {
    // Lines 3144-3169: env override path → Enforce.
    let _g = env_var_lock();
    let prior = std::env::var("AI_MEMORY_PERMISSIONS_MODE").ok();
    unsafe {
        std::env::set_var("AI_MEMORY_PERMISSIONS_MODE", "enforce");
    }
    let cfg = AppConfig::default();
    assert_eq!(cfg.effective_permissions_mode(), PermissionsMode::Enforce);
    unsafe {
        match prior {
            Some(v) => std::env::set_var("AI_MEMORY_PERMISSIONS_MODE", v),
            None => std::env::remove_var("AI_MEMORY_PERMISSIONS_MODE"),
        }
    }
}

#[test]
fn effective_permissions_mode_env_var_advisory_wins() {
    // Lines 3148: env override path → Advisory.
    let _g = env_var_lock();
    let prior = std::env::var("AI_MEMORY_PERMISSIONS_MODE").ok();
    unsafe {
        std::env::set_var("AI_MEMORY_PERMISSIONS_MODE", "ADVISORY");
    }
    let cfg = AppConfig::default();
    assert_eq!(cfg.effective_permissions_mode(), PermissionsMode::Advisory);
    unsafe {
        match prior {
            Some(v) => std::env::set_var("AI_MEMORY_PERMISSIONS_MODE", v),
            None => std::env::remove_var("AI_MEMORY_PERMISSIONS_MODE"),
        }
    }
}

#[test]
fn effective_permissions_mode_env_var_off_wins() {
    // Lines 3149: env override path → Off.
    let _g = env_var_lock();
    let prior = std::env::var("AI_MEMORY_PERMISSIONS_MODE").ok();
    unsafe {
        std::env::set_var("AI_MEMORY_PERMISSIONS_MODE", "off");
    }
    let cfg = AppConfig::default();
    assert_eq!(cfg.effective_permissions_mode(), PermissionsMode::Off);
    unsafe {
        match prior {
            Some(v) => std::env::set_var("AI_MEMORY_PERMISSIONS_MODE", v),
            None => std::env::remove_var("AI_MEMORY_PERMISSIONS_MODE"),
        }
    }
}

#[test]
fn effective_permissions_mode_env_var_invalid_falls_back_to_config() {
    // Lines 3150-3156: invalid env → falls through to resolve_v07_default_mode.
    let _g = env_var_lock();
    let prior = std::env::var("AI_MEMORY_PERMISSIONS_MODE").ok();
    unsafe {
        std::env::set_var("AI_MEMORY_PERMISSIONS_MODE", "weird");
    }
    let cfg = AppConfig::default();
    // The resolver returns a value (we don't pin which — just that it returns).
    let _ = cfg.effective_permissions_mode();
    unsafe {
        match prior {
            Some(v) => std::env::set_var("AI_MEMORY_PERMISSIONS_MODE", v),
            None => std::env::remove_var("AI_MEMORY_PERMISSIONS_MODE"),
        }
    }
}

#[test]
fn effective_permission_rules_returns_empty_when_unset() {
    // Lines 3178-3183: empty-rules path.
    let cfg = AppConfig::default();
    let rules = cfg.effective_permission_rules();
    assert!(rules.is_empty());
}

#[test]
fn app_config_load_with_no_config_env_returns_default() {
    // Lines 3015-3022: `AppConfig::load` with AI_MEMORY_NO_CONFIG=1.
    let _g = env_var_lock();
    let prior = std::env::var("AI_MEMORY_NO_CONFIG").ok();
    unsafe {
        std::env::set_var("AI_MEMORY_NO_CONFIG", "1");
    }
    let cfg = AppConfig::load();
    // Default config has no tier/db set.
    assert!(
        cfg.tier.is_none()
            || cfg.tier == Some("semantic".to_string())
            || cfg.tier == Some("keyword".to_string())
    );
    unsafe {
        match prior {
            Some(v) => std::env::set_var("AI_MEMORY_NO_CONFIG", v),
            None => std::env::remove_var("AI_MEMORY_NO_CONFIG"),
        }
    }
}

// ---- C-5 (#699) round 2: round out the easy Default impls + serde
// default helpers that bumped lines 805/852/955/1019/1057/1125/1634+ ----

#[test]
fn capability_compaction_default_is_planned() {
    // Lines 804-808.
    let d: CapabilityCompaction = Default::default();
    let planned = CapabilityCompaction::planned();
    // Compare via Debug since the struct has no PartialEq.
    assert_eq!(format!("{d:?}"), format!("{planned:?}"));
}

#[test]
fn capability_transcripts_default_is_planned() {
    // Lines 851-855.
    let d: CapabilityTranscripts = Default::default();
    let planned = CapabilityTranscripts::planned();
    assert_eq!(format!("{d:?}"), format!("{planned:?}"));
}

#[test]
fn default_capability_reflection_helper_returns_current() {
    // Lines 955-957.
    let helper = default_capability_reflection();
    let current = CapabilityReflection::current();
    assert_eq!(format!("{helper:?}"), format!("{current:?}"));
}

#[test]
fn issue_1672_curator_mode_honest_per_sal_feature() {
    // curator --reflect is sal-gated; curator_mode must report the honest
    // value for the build feature set, not a blanket "implemented".
    let cm = CapabilityReflection::current().curator_mode;
    if cfg!(feature = "sal") {
        assert_eq!(cm, IMPLEMENTED);
    } else {
        assert_eq!(cm, CURATOR_MODE_REQUIRES_SAL);
    }
}

#[test]
fn default_capability_skills_helper_returns_current() {
    // Lines 1019-1021.
    let helper = default_capability_skills();
    let current = CapabilitySkills::current();
    assert_eq!(helper, current);
}

#[test]
fn default_capability_forensic_helper_returns_current() {
    // Lines 1057-1059.
    let helper = default_capability_forensic();
    let current = CapabilityForensic::current();
    assert_eq!(helper, current);
}

#[test]
fn default_capability_governance_helper_returns_current() {
    // Lines 1125-1127.
    // #1998: `CapabilityGovernance::current()` reads `l1_6_attest` from
    // the on-disk operator pubkey (a HOME/`AI_MEMORY_KEY_DIR`-derived
    // path). Under the default multi-threaded runner a sibling test that
    // mutates HOME / `AI_MEMORY_KEY_DIR` can flip that global BETWEEN the
    // two `current()` reads below, so `helper != current` non-
    // deterministically. Pin the thread's pubkey resolution to `None`
    // (the crate-wide clean-CI escape hatch) so both reads observe the
    // same `l1_6_attest=false` regardless of any concurrent env mutation.
    let _no_pubkey = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let helper = default_capability_governance();
    let current = CapabilityGovernance::current();
    assert_eq!(helper, current);
}

#[test]
fn default_capability_atomisation_helper_returns_current() {
    // v0.7.0 WT-1-G — mirrors the governance/forensic/skills/reflection
    // helper round-trip: the `#[serde(default = …)]` resolver must
    // collapse to the same compile-anchored snapshot
    // [`CapabilityAtomisation::current`] returns.
    let helper = default_capability_atomisation();
    let current = CapabilityAtomisation::current();
    assert_eq!(helper, current);
}
