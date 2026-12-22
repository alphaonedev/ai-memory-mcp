// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(deprecated)]

use super::*;
use crate::models::Tier;

#[test]
fn tier_roundtrip() {
    for tier in [
        FeatureTier::Keyword,
        FeatureTier::Semantic,
        FeatureTier::Smart,
        FeatureTier::Autonomous,
    ] {
        assert_eq!(FeatureTier::from_str(tier.as_str()), Some(tier));
    }
}

#[test]
fn budget_selection() {
    assert_eq!(FeatureTier::from_memory_budget(0), FeatureTier::Keyword);
    assert_eq!(FeatureTier::from_memory_budget(128), FeatureTier::Keyword);
    assert_eq!(FeatureTier::from_memory_budget(256), FeatureTier::Semantic);
    assert_eq!(FeatureTier::from_memory_budget(512), FeatureTier::Semantic);
    assert_eq!(FeatureTier::from_memory_budget(1024), FeatureTier::Smart);
    assert_eq!(FeatureTier::from_memory_budget(2048), FeatureTier::Smart);
    assert_eq!(
        FeatureTier::from_memory_budget(4096),
        FeatureTier::Autonomous
    );
    assert_eq!(
        FeatureTier::from_memory_budget(8192),
        FeatureTier::Autonomous
    );
}

#[test]
fn embedding_dimensions() {
    assert_eq!(EmbeddingModel::MiniLmL6V2.dim(), 384);
    assert_eq!(EmbeddingModel::NomicEmbedV15.dim(), 768);
}

/// L2 fix — `AppConfig.embedding_model` is an `Option<String>` we
/// must parse before handing it to `build_embedder`. This test
/// pins the wire form (snake_case, matches serde rename_all),
/// confirms case-insensitive + trim-tolerant parsing, and that
/// garbage input produces an actionable Err rather than panicking.
#[test]
fn embedding_model_from_str() {
    use std::str::FromStr;
    assert_eq!(
        EmbeddingModel::from_str("mini_lm_l6_v2").unwrap(),
        EmbeddingModel::MiniLmL6V2
    );
    assert_eq!(
        EmbeddingModel::from_str("nomic_embed_v15").unwrap(),
        EmbeddingModel::NomicEmbedV15
    );
    // Case-insensitive: operators copy/paste from docs in any case.
    assert_eq!(
        EmbeddingModel::from_str("MINI_LM_L6_V2").unwrap(),
        EmbeddingModel::MiniLmL6V2
    );
    assert_eq!(
        EmbeddingModel::from_str("Nomic_Embed_V15").unwrap(),
        EmbeddingModel::NomicEmbedV15
    );
    // Trim whitespace — common TOML editing artifact.
    assert_eq!(
        EmbeddingModel::from_str("  mini_lm_l6_v2  ").unwrap(),
        EmbeddingModel::MiniLmL6V2
    );
    // Invalid input -> Err with a useful message naming the bad value.
    let err = EmbeddingModel::from_str("garbage").unwrap_err();
    assert!(err.contains("garbage"), "err message lost the input: {err}");
    assert!(
        err.contains("mini_lm_l6_v2") && err.contains("nomic_embed_v15"),
        "err message should list valid options: {err}"
    );
}

/// #1521 — `from_canonical_id` must accept every form an operator
/// might write in `[embeddings].model`: the snake wire form, the HF
/// id (the `canonicalise_embedding_model` output), the unprefixed
/// shortname, and the Ollama tag. This is what lets the sectioned
/// config block drive the daemon embedder.
#[test]
fn embedding_model_from_canonical_id_accepts_all_forms() {
    // nomic family — snake, canonical HF id, Ollama tag, prefixed id.
    for id in [
        "nomic_embed_v15",
        "nomic-embed-text-v1.5",
        "nomic-embed-text",
        "nomic-ai/nomic-embed-text-v1.5",
    ] {
        assert_eq!(
            EmbeddingModel::from_canonical_id(id),
            Some(EmbeddingModel::NomicEmbedV15),
            "nomic alias {id:?} must resolve"
        );
    }
    // MiniLM family — snake, canonical HF id, shortname, Ollama tag.
    for id in [
        "mini_lm_l6_v2",
        "sentence-transformers/all-MiniLM-L6-v2",
        "all-MiniLM-L6-v2",
        "all-minilm",
    ] {
        assert_eq!(
            EmbeddingModel::from_canonical_id(id),
            Some(EmbeddingModel::MiniLmL6V2),
            "minilm alias {id:?} must resolve"
        );
    }
    // The canonicalised output of a legacy alias must round-trip.
    assert_eq!(
        EmbeddingModel::from_canonical_id(&canonicalise_embedding_model(
            "nomic_embed_v15".to_string()
        )),
        Some(EmbeddingModel::NomicEmbedV15)
    );
    // Case-insensitive + whitespace-trimmed.
    assert_eq!(
        EmbeddingModel::from_canonical_id("  NOMIC-EMBED-TEXT-V1.5  "),
        Some(EmbeddingModel::NomicEmbedV15)
    );
    // Models the 2-model daemon embedder cannot construct → None
    // (caller falls back to the tier preset), and empty → None.
    assert_eq!(EmbeddingModel::from_canonical_id("bge-large-en"), None);
    assert_eq!(EmbeddingModel::from_canonical_id("mxbai-embed-large"), None);
    assert_eq!(EmbeddingModel::from_canonical_id(""), None);
    assert_eq!(EmbeddingModel::from_canonical_id("   "), None);
}

#[test]
fn autonomous_has_cross_encoder() {
    let cfg = FeatureTier::Autonomous.config();
    assert!(cfg.cross_encoder);
    let caps = cfg.capabilities();
    assert!(caps.features.cross_encoder_reranking);
    // v0.7.0 recursive-learning (issue #655): Tasks 1-6 shipped
    // the primitive, so the planned-feature object is now
    // `planned=false, enabled=true, version="v0.7.0"`. The
    // pre-v0.6.3.1 honesty contract still uses the
    // `PlannedFeature` shape so the v1 bool projection
    // collapses cleanly back to `true`.
    assert!(!caps.features.memory_reflection.planned);
    assert!(caps.features.memory_reflection.enabled);
    assert_eq!(caps.features.memory_reflection.version, "v0.7.0");
}

#[test]
fn keyword_has_no_models() {
    let cfg = FeatureTier::Keyword.config();
    assert!(cfg.embedding_model.is_none());
    assert!(cfg.llm_model.is_none());
    assert!(!cfg.cross_encoder);
    assert_eq!(cfg.max_memory_mb, 0);
}

#[test]
fn capabilities_serialize() {
    let caps = FeatureTier::Smart.config().capabilities();
    let json = serde_json::to_string_pretty(&caps).unwrap();
    assert!(json.contains("\"tier\": \"smart\""));
    assert!(json.contains("nomic"));
    // The smart tier surfaces the provider-agnostic compiled default
    // model tag — asserted against the single source of truth, not a
    // copied literal, so no vendor/model string is pinned in the test.
    assert!(json.contains(default_tier_llm_model()));
}

/// v0.6.3.1 (capabilities schema v2, P1 honesty patch).
/// Round-trip the new struct through serde_json and assert the v2
/// honesty contract: dropped fields absent, planned-feature blocks
/// shaped correctly, runtime-state defaults conservative.
#[test]
fn capabilities_v2_zero_state_round_trip() {
    let _gate = lock_permissions_mode_for_test();
    // K3 default is `advisory` — clear any override that a
    // sibling test might have left behind so the
    // `permissions.mode` field reflects the documented zero-state.
    clear_permissions_mode_override_for_test();
    let caps = FeatureTier::Keyword.config().capabilities();
    let val: serde_json::Value = serde_json::to_value(&caps).unwrap();

    assert_eq!(val["schema_version"], "2");

    // permissions zero-state: mode="advisory" (was "ask" in v1),
    // active_rules=0. `rule_summary` dropped from v2.
    assert_eq!(val["permissions"]["mode"], "advisory");
    assert_eq!(val["permissions"]["active_rules"], 0);
    assert!(
        val["permissions"].get("rule_summary").is_none(),
        "v2 honesty patch drops `permissions.rule_summary` (no per-rule serializer)"
    );
    // v0.6.3.1 (P4, audit G1): inheritance posture surfaced.
    assert_eq!(val["permissions"]["inheritance"], "enforced");

    // hooks zero-state: 0 registered. `by_event` dropped from v2.
    assert_eq!(val["hooks"]["registered_count"], 0);
    assert!(
        val["hooks"].get("by_event").is_none(),
        "v2 honesty patch drops `hooks.by_event` (no event registry)"
    );

    // hooks zero-state: 0 registered, by_event dropped (P1 honesty)
    assert_eq!(val["hooks"]["registered_count"], 0);
    assert!(
        val["hooks"].get("by_event").is_none(),
        "v2 drops hooks.by_event (no event registry)"
    );
    // P5 (G9): webhook_events must always surface the canonical
    // lifecycle events so integrators can pin a subscribe filter
    // against them.
    //
    // v0.7.0 K4 — `approval_requested` joined the list.
    // v0.7 J4 / G14 — `memory_link_invalidated` also joined.
    // Total: seven canonical event types.
    let events = val["hooks"]["webhook_events"].as_array().unwrap();
    assert_eq!(events.len(), 7);
    for expected in [
        "memory_store",
        "memory_promote",
        "memory_delete",
        "memory_link_created",
        "memory_link_invalidated",
        "memory_consolidated",
        "approval_requested",
    ] {
        assert!(
            events.iter().any(|v| v.as_str() == Some(expected)),
            "webhook_events missing {expected}"
        );
    }

    // compaction zero-state (#2400): SHIPPED (v0.8.0 #1749), not enabled,
    // optional fields omitted. planned=false at the current package version.
    assert_eq!(val["compaction"]["planned"], false);
    assert_eq!(val["compaction"]["enabled"], false);
    assert_eq!(val["compaction"]["version"], env!("CARGO_PKG_VERSION"));
    assert!(
        val["compaction"].get("interval_minutes").is_none(),
        "Option::None values must be skipped in serialization"
    );
    assert!(val["compaction"].get("last_run_at").is_none());
    assert!(val["compaction"].get("last_run_stats").is_none());

    // approval zero-state: 0 pending. `subscribers` and
    // `default_timeout_seconds` dropped from v2.
    assert_eq!(val["approval"]["pending_requests"], 0);
    assert!(
        val["approval"].get("subscribers").is_none(),
        "v2 honesty patch drops `approval.subscribers` (no subscription API)"
    );
    assert!(
        val["approval"].get("default_timeout_seconds").is_none(),
        "v2 honesty patch drops `approval.default_timeout_seconds` (no sweeper)"
    );

    // v0.7.0 #1324 — substrate ships at v0.7.0; capability flag
    // reads `planned: false, enabled: false` at zero-state (no rows
    // in `memory_transcripts`, no operator-wired R5 hook yet). The
    // live MCP / HTTP overlay flips `enabled: true` when the
    // transcripts row count is non-zero.
    assert_eq!(val["transcripts"]["planned"], false);
    assert_eq!(val["transcripts"]["enabled"], false);
    assert_eq!(val["transcripts"]["version"], env!("CARGO_PKG_VERSION"));

    // memory_reflection: planned-feature object (was bool).
    // v0.7.0 recursive-learning (issue #655) Tasks 1-6 shipped the
    // primitive, so the flag is `planned=false, enabled=true,
    // version="v0.7.0"`.
    assert_eq!(val["features"]["memory_reflection"]["planned"], false);
    assert_eq!(val["features"]["memory_reflection"]["enabled"], true);
    assert_eq!(val["features"]["memory_reflection"]["version"], "v0.7.0");

    // Runtime-state defaults are conservative — they get overlaid
    // at the handler boundary based on the live embedder + reranker
    // handles. With no overlays, the keyword-tier daemon reports
    // `disabled` / `off`.
    assert_eq!(val["features"]["recall_mode_active"], "disabled");
    assert_eq!(val["features"]["reranker_active"], "off");

    // v0.7 J1 — kg_backend zero-state: no SAL adapter wired yet,
    // so the field is None and elided from the JSON wire. Older
    // clients that don't know the field round-trip cleanly.
    assert!(
        val.get("kg_backend").is_none(),
        "kg_backend must be skipped from JSON when None (pre-J2 zero-state)"
    );

    // Round-trip back to a typed Capabilities and confirm field
    // identity (proves Deserialize works for all reshaped structs).
    let restored: Capabilities = serde_json::from_value(val).unwrap();
    assert_eq!(restored.schema_version, "2");
    assert_eq!(restored.permissions.mode, "advisory");
    // #2400 — compaction SHIPPED at v0.8.0 (#1749 `ConsolidationPass`); the
    // round-trip now pins `planned: false` (shipped-not-planned) at the
    // current package version, consistent with the live capabilities report.
    // Was `planned: true` / `version: "v0.8+"` pre-#2400 (an under-claim).
    assert!(!restored.compaction.status.planned);
    assert_eq!(
        restored.compaction.status.version,
        env!("CARGO_PKG_VERSION")
    );
    // v0.7.0 #1324 — transcripts substrate ships at v0.7.0; the
    // capability flag was `planned: true` pre-#1324 (mis-advertised
    // the substrate as roadmap-only). Round-trip now pins
    // `planned: false`.
    assert!(!restored.transcripts.status.planned);
    assert_eq!(restored.features.recall_mode_active, RecallMode::Disabled);
    assert_eq!(restored.features.reranker_active, RerankerMode::Off);
    assert!(restored.kg_backend.is_none());
}

/// v0.7 J1 — when a SAL adapter populates `kg_backend`, the wire
/// shape must serialise the literal snake-case tag and round-trip
/// cleanly. Operators read this through `ai-memory doctor` and
/// `memory_capabilities` to verify which traversal path their
/// daemon actually runs.
#[test]
fn capabilities_kg_backend_serialises_when_set() {
    let mut caps = FeatureTier::Keyword.config().capabilities();
    caps.kg_backend = Some("age".to_string());
    let val: serde_json::Value = serde_json::to_value(&caps).unwrap();
    assert_eq!(val["kg_backend"], "age");

    caps.kg_backend = Some("cte".to_string());
    let val: serde_json::Value = serde_json::to_value(&caps).unwrap();
    assert_eq!(val["kg_backend"], "cte");

    // Round-trip the populated field for Deserialize coverage.
    let restored: Capabilities = serde_json::from_value(val).unwrap();
    assert_eq!(restored.kg_backend.as_deref(), Some("cte"));
}

/// P1 honesty patch: legacy v1 projection preserves the old shape
/// for clients that opt in via `Accept-Capabilities: v1`.
#[test]
fn capabilities_v1_projection_preserves_legacy_shape() {
    let caps = FeatureTier::Autonomous.config().capabilities();
    let v1 = caps.to_v1();
    let val: serde_json::Value = serde_json::to_value(&v1).unwrap();

    // v1: no schema_version, no v2-only blocks
    assert!(
        val.get("schema_version").is_none(),
        "v1 has no schema_version"
    );
    assert!(
        val.get("permissions").is_none(),
        "v1 has no permissions block"
    );
    assert!(val.get("hooks").is_none());
    assert!(val.get("compaction").is_none());
    assert!(val.get("approval").is_none());
    assert!(val.get("transcripts").is_none());

    // v1 keeps the four legacy top-level keys
    assert!(val["tier"].is_string());
    assert!(val["version"].is_string());
    assert!(val["features"].is_object());
    assert!(val["models"].is_object());

    // v1 features.memory_reflection collapses to a bool. v0.7.0
    // recursive-learning (issue #655) Tasks 1-6 shipped the
    // primitive, so the v2 planned-feature object now has
    // `enabled = true` and the v1 bool projection is `true`.
    assert!(val["features"]["memory_reflection"].is_boolean());
    assert_eq!(val["features"]["memory_reflection"], true);

    // v1 features carry no recall_mode_active / reranker_active
    assert!(val["features"].get("recall_mode_active").is_none());
    assert!(val["features"].get("reranker_active").is_none());
}

#[test]
fn config_default_is_empty() {
    let cfg = AppConfig::default();
    assert!(cfg.tier.is_none());
    assert!(cfg.db.is_none());
    assert!(cfg.ollama_url.is_none());
}

#[test]
fn config_parse_toml() {
    let toml_str = r#"
        tier = "smart"
        db = "/tmp/test.db"
        ollama_url = "http://localhost:11434"
        cross_encoder = true
    "#;
    let cfg: AppConfig = toml::from_str(toml_str).unwrap();
    assert_eq!(cfg.tier.as_deref(), Some("smart"));
    assert_eq!(cfg.db.as_deref(), Some("/tmp/test.db"));
    assert!(cfg.cross_encoder.unwrap());
}

#[test]
fn resolved_ttl_defaults_match_hardcoded() {
    let resolved = ResolvedTtl::default();
    assert_eq!(resolved.short_ttl_secs, Some(6 * crate::SECS_PER_HOUR));
    assert_eq!(resolved.mid_ttl_secs, Some(crate::SECS_PER_WEEK));
    assert_eq!(resolved.long_ttl_secs, None);
    assert_eq!(resolved.short_extend_secs, crate::SECS_PER_HOUR);
    assert_eq!(resolved.mid_extend_secs, crate::SECS_PER_DAY);
}

#[test]
fn resolved_ttl_from_partial_config() {
    let cfg = TtlConfig {
        mid_ttl_secs: Some(90 * crate::SECS_PER_DAY), // ~3 months
        ..Default::default()
    };
    let resolved = ResolvedTtl::from_config(Some(&cfg));
    assert_eq!(resolved.short_ttl_secs, Some(6 * crate::SECS_PER_HOUR)); // unchanged
    assert_eq!(resolved.mid_ttl_secs, Some(90 * crate::SECS_PER_DAY)); // overridden
    assert_eq!(resolved.long_ttl_secs, None); // unchanged
}

#[test]
fn resolved_ttl_zero_means_no_expiry() {
    let cfg = TtlConfig {
        short_ttl_secs: Some(0),
        mid_ttl_secs: Some(0),
        ..Default::default()
    };
    let resolved = ResolvedTtl::from_config(Some(&cfg));
    assert_eq!(resolved.short_ttl_secs, None); // 0 → no expiry
    assert_eq!(resolved.mid_ttl_secs, None);
}

#[test]
fn resolved_ttl_clamps_overflow() {
    let cfg = TtlConfig {
        mid_ttl_secs: Some(i64::MAX),
        short_extend_secs: Some(-crate::SECS_PER_HOUR),
        ..Default::default()
    };
    let resolved = ResolvedTtl::from_config(Some(&cfg));
    // i64::MAX should be clamped to MAX_TTL_SECS (10 years)
    assert_eq!(resolved.mid_ttl_secs, Some(super::MAX_TTL_SECS));
    // negative extend should be clamped to 0
    assert_eq!(resolved.short_extend_secs, 0);
}

#[test]
fn ttl_config_parse_toml() {
    let toml_str = r#"
        tier = "semantic"
        archive_on_gc = false
        [ttl]
        mid_ttl_secs = 7776000
        short_extend_secs = 7200
    "#;
    let cfg: AppConfig = toml::from_str(toml_str).unwrap();
    assert_eq!(cfg.ttl.as_ref().unwrap().mid_ttl_secs, Some(7776000));
    assert_eq!(cfg.ttl.as_ref().unwrap().short_extend_secs, Some(7200));
    assert!(!cfg.effective_archive_on_gc());
}

#[test]
fn resolved_ttl_tier_methods() {
    let resolved = ResolvedTtl::default();
    assert_eq!(
        resolved.ttl_for_tier(&Tier::Short),
        Some(6 * crate::SECS_PER_HOUR)
    );
    assert_eq!(
        resolved.ttl_for_tier(&Tier::Mid),
        Some(crate::SECS_PER_WEEK)
    );
    assert_eq!(resolved.ttl_for_tier(&Tier::Long), None);
    assert_eq!(
        resolved.extend_for_tier(&Tier::Short),
        Some(crate::SECS_PER_HOUR)
    );
    assert_eq!(
        resolved.extend_for_tier(&Tier::Mid),
        Some(crate::SECS_PER_DAY)
    );
    assert_eq!(resolved.extend_for_tier(&Tier::Long), None);
}

#[test]
fn config_effective_tier() {
    let cfg = AppConfig {
        tier: Some("smart".to_string()),
        ..Default::default()
    };
    // CLI override wins
    assert_eq!(
        cfg.effective_tier(Some("autonomous")),
        FeatureTier::Autonomous
    );
    // Config value used when no CLI
    assert_eq!(cfg.effective_tier(None), FeatureTier::Smart);
}

// --- v0.6.0.0 recall scoring (time-decay half-life) ---

#[test]
fn scoring_defaults_match_spec() {
    let s = ResolvedScoring::default();
    assert!((s.half_life_days_short - 7.0).abs() < f64::EPSILON);
    assert!((s.half_life_days_mid - 30.0).abs() < f64::EPSILON);
    assert!((s.half_life_days_long - 365.0).abs() < f64::EPSILON);
    assert!(!s.legacy_scoring);
}

#[test]
fn scoring_from_config_overrides() {
    let cfg = RecallScoringConfig {
        half_life_days_short: Some(3.5),
        half_life_days_mid: Some(14.0),
        half_life_days_long: Some(730.0),
        legacy_scoring: false,
    };
    let s = ResolvedScoring::from_config(Some(&cfg));
    assert!((s.half_life_days_short - 3.5).abs() < f64::EPSILON);
    assert!((s.half_life_days_mid - 14.0).abs() < f64::EPSILON);
    assert!((s.half_life_days_long - 730.0).abs() < f64::EPSILON);
}

#[test]
fn scoring_clamps_out_of_range() {
    let cfg = RecallScoringConfig {
        half_life_days_short: Some(-10.0),
        half_life_days_mid: Some(0.0),
        half_life_days_long: Some(1_000_000.0),
        legacy_scoring: false,
    };
    let s = ResolvedScoring::from_config(Some(&cfg));
    assert!(s.half_life_days_short >= ResolvedScoring::MIN_HALF_LIFE);
    assert!(s.half_life_days_mid >= ResolvedScoring::MIN_HALF_LIFE);
    assert!(s.half_life_days_long <= ResolvedScoring::MAX_HALF_LIFE);
}

#[test]
fn scoring_decay_at_half_life_is_half() {
    let s = ResolvedScoring::default();
    // Short tier half-life is 7 days → at age=7d, decay=0.5
    let d = s.decay_multiplier(&Tier::Short, 7.0);
    assert!((d - 0.5).abs() < 1e-9);
    let d = s.decay_multiplier(&Tier::Mid, 30.0);
    assert!((d - 0.5).abs() < 1e-9);
    let d = s.decay_multiplier(&Tier::Long, 365.0);
    assert!((d - 0.5).abs() < 1e-9);
}

#[test]
fn scoring_decay_monotonic() {
    let s = ResolvedScoring::default();
    let d_new = s.decay_multiplier(&Tier::Mid, 1.0);
    let d_old = s.decay_multiplier(&Tier::Mid, 60.0);
    // Older memories decay more (lower multiplier).
    assert!(d_new > d_old);
    assert!(d_new < 1.0);
    assert!(d_old > 0.0);
}

#[test]
fn scoring_decay_zero_age_is_one() {
    let s = ResolvedScoring::default();
    assert!((s.decay_multiplier(&Tier::Short, 0.0) - 1.0).abs() < f64::EPSILON);
    // Negative ages (clock skew, future timestamps) are also treated as fresh.
    assert!((s.decay_multiplier(&Tier::Short, -5.0) - 1.0).abs() < f64::EPSILON);
}

#[test]
fn scoring_legacy_disables_decay() {
    let cfg = RecallScoringConfig {
        legacy_scoring: true,
        ..Default::default()
    };
    let s = ResolvedScoring::from_config(Some(&cfg));
    // No decay regardless of age.
    assert!((s.decay_multiplier(&Tier::Short, 100.0) - 1.0).abs() < f64::EPSILON);
    assert!((s.decay_multiplier(&Tier::Mid, 1000.0) - 1.0).abs() < f64::EPSILON);
    assert!((s.decay_multiplier(&Tier::Long, 10_000.0) - 1.0).abs() < f64::EPSILON);
}

#[test]
fn effective_scoring_on_empty_config() {
    let cfg = AppConfig::default();
    let s = cfg.effective_scoring();
    assert_eq!(s.half_life_days_short, 7.0);
    assert!(!s.legacy_scoring);
}

#[test]
fn scoring_roundtrip_through_toml() {
    let toml_src = r"
[scoring]
half_life_days_short = 5.0
half_life_days_mid = 25.0
legacy_scoring = false
";
    let cfg: AppConfig = toml::from_str(toml_src).expect("parses");
    let s = cfg.effective_scoring();
    assert!((s.half_life_days_short - 5.0).abs() < f64::EPSILON);
    assert!((s.half_life_days_mid - 25.0).abs() < f64::EPSILON);
    // Unset long defaults.
    assert!((s.half_life_days_long - 365.0).abs() < f64::EPSILON);
}

// ---- Wave 3 (Closer T) tests for uncovered effective_* helpers
// and write_default_if_missing. ----

#[test]
fn effective_tier_cli_overrides_config() {
    let cfg = AppConfig {
        tier: Some("smart".to_string()),
        ..AppConfig::default()
    };
    // CLI flag wins over config.
    assert_eq!(
        cfg.effective_tier(Some("autonomous")),
        FeatureTier::Autonomous
    );
    // No CLI flag → config used.
    assert_eq!(cfg.effective_tier(None), FeatureTier::Smart);
}

#[test]
fn effective_tier_unknown_falls_back_to_semantic() {
    let cfg = AppConfig::default();
    assert_eq!(
        cfg.effective_tier(Some("invalid-tier")),
        FeatureTier::Semantic
    );
    // No CLI, no config → default semantic.
    assert_eq!(cfg.effective_tier(None), FeatureTier::Semantic);
}

// ---- v0.6.4-001 — `effective_profile` resolution tests.
//
// Resolution order: CLI/env > [mcp].profile config > "core" default.
// Clap merges CLI and env into the same `Option<&str>` before this
// function sees it, so the function only needs to test "explicit
// override > config > default". Env-var precedence over CLI cannot
// happen by design (clap precedence is CLI > env), so it is not
// tested at this layer.

#[test]
fn effective_profile_cli_or_env_overrides_config() {
    let cfg = AppConfig {
        mcp: Some(McpConfig {
            profile: Some("graph".to_string()),
            allowlist: None,
            ..McpConfig::default()
        }),
        ..AppConfig::default()
    };
    // CLI/env value beats the config value.
    assert_eq!(
        cfg.effective_profile(Some("admin")).unwrap(),
        crate::profile::Profile::admin()
    );
    // No CLI/env → config used.
    assert_eq!(
        cfg.effective_profile(None).unwrap(),
        crate::profile::Profile::graph()
    );
}
