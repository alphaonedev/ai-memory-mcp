// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::corroboration`.

use super::*;

#[test]
fn status_wire_roundtrip_exhaustive() {
    let expected = [
        (CorroborationStatus::Asserted, "asserted", false),
        (CorroborationStatus::Corroborated, "corroborated", true),
        (CorroborationStatus::Established, "established", true),
    ];
    for (status, slug, corroborated_or_higher) in expected {
        assert_eq!(status.as_str(), slug);
        assert_eq!(status.to_string(), slug);
        assert_eq!(CorroborationStatus::from_str_opt(slug), Some(status));
        assert_eq!(status.is_corroborated_or_higher(), corroborated_or_higher);
    }
    assert_eq!(CorroborationStatus::from_str_opt("unknown"), None);
    assert_eq!(CorroborationStatus::from_str_opt(""), None);
    assert_eq!(CorroborationStatus::ALL_STATUSES.len(), 3);
}

#[test]
fn model_family_normalization_table() {
    let cases = [
        ("claude-3-5-sonnet", "claude"),
        ("anthropic/claude-opus-4", "claude"),
        ("CLAUDE", "claude"),
        ("gpt-4o", "gpt"),
        ("openai/gpt-5", "gpt"),
        ("o3-mini", "gpt"),
        ("gemini-2.5-pro", "gemini"),
        ("google/gemini-3-flash", "gemini"),
        ("grok-3", "grok"),
        ("xai/grok-beta", "grok"),
        ("meta-llama/llama-3.3-70b", "llama"),
        ("mixtral-8x22b", "mistral"),
        ("codestral-25.01", "mistral"),
        ("gemma-4:e2b", "gemma"),
        ("command-r-plus", "cohere"),
        ("custom-model-v1", "custom"),
    ];
    for (raw, want) in cases {
        assert_eq!(
            normalize_model_family(raw).as_deref(),
            Some(want),
            "input {raw}"
        );
    }
    assert_eq!(parse_model_family(None), Ok(None));
    assert_eq!(parse_model_family(Some("   ")), Ok(None));
    assert!(matches!(
        parse_model_family(Some("bad model!@#")),
        Err(CorroborationError::InvalidInput(_))
    ));
    let oversized = "a".repeat(MAX_MODEL_FAMILY_BYTES + 1);
    assert!(matches!(
        parse_model_family(Some(&oversized)),
        Err(CorroborationError::InvalidInput(_))
    ));
}

#[test]
fn self_corroboration_and_duplicate_writer_rejected() {
    let mut rec = CorroborationRecord::initial(Some("ai:alice"), Some("claude-3.5"), 2, 0.5);
    assert_eq!(rec.status, CorroborationStatus::Asserted);

    // Self-corroboration attempt 1 & 2 both fail; status stays Asserted.
    for _ in 0..2 {
        let err = rec
            .apply(
                Some("ai:alice"),
                "ai:alice",
                Some("gemini".into()),
                None,
                None,
                false,
                "2026-12-06T00:00:00Z".into(),
            )
            .expect_err("self-corroboration must fail");
        assert_eq!(err, CorroborationError::SelfCorroboration);
        assert_eq!(rec.status, CorroborationStatus::Asserted);
        assert_eq!(rec.distinct_writers, vec!["ai:alice".to_string()]);
    }

    // Bob corroborates once -> accepted; second time -> rejected.
    let (prev, next) = rec
        .apply(
            Some("ai:alice"),
            "ai:bob",
            Some("claude".into()),
            Some("checked".into()),
            None,
            false,
            "2026-12-06T00:01:00Z".into(),
        )
        .expect("bob first corroboration succeeds");
    assert_eq!(prev, CorroborationStatus::Asserted);
    assert_eq!(next, CorroborationStatus::Corroborated);

    let dup = rec
        .apply(
            Some("ai:alice"),
            "ai:bob",
            Some("gemini".into()),
            None,
            None,
            false,
            "2026-12-06T00:02:00Z".into(),
        )
        .expect_err("duplicate writer must fail");
    assert_eq!(dup, CorroborationError::DuplicateCorroboration);
    assert_eq!(rec.distinct_writers.len(), 2);
}

#[test]
fn same_model_family_discount_blocks_monoculture_established() {
    let mut rec = CorroborationRecord::initial(Some("ai:a1"), Some("claude-opus"), 2, 0.5);
    // CV-B1 / M-13: same-family corroborator adds 0.0 effective weight (1.0 + 0.0 = 1.0).
    let (_, s1) = rec
        .apply(
            Some("ai:a1"),
            "ai:a2",
            Some("claude".into()),
            None,
            None,
            false,
            "2026-12-06T00:01:00Z".into(),
        )
        .expect("a2 corroborates");
    assert_eq!(s1, CorroborationStatus::Corroborated);
    assert!((rec.effective_weight - 1.0).abs() < 1e-6);

    // Even a third same-family writer keeps weight 1.0 and distinct_model_families == 1.
    let (_, s2) = rec
        .apply(
            Some("ai:a1"),
            "ai:a3",
            Some("claude".into()),
            None,
            None,
            false,
            "2026-12-06T00:02:00Z".into(),
        )
        .expect("a3 corroborates");
    assert_eq!(s2, CorroborationStatus::Corroborated);
    assert!((rec.effective_weight - 1.0).abs() < 1e-6);
    assert_eq!(rec.distinct_model_families.len(), 1);

    // A distinct model family writer pushes distinct_model_families == 2 and weight 2.0 -> Established!
    let (prev, s3) = rec
        .apply(
            Some("ai:a1"),
            "ai:b1",
            Some("gemini".into()),
            None,
            None,
            false,
            "2026-12-06T00:03:00Z".into(),
        )
        .expect("b1 corroborates");
    assert_eq!(prev, CorroborationStatus::Corroborated);
    assert_eq!(s3, CorroborationStatus::Established);
    assert!((rec.effective_weight - 2.0).abs() < 1e-6);
    assert_eq!(rec.distinct_model_families.len(), 2);
}

#[test]
fn missing_author_model_family_earns_zero_weight_m13() {
    let init = CorroborationRecord::initial(Some("ai:no-fam"), None, 2, 0.5);
    assert_eq!(init.effective_weight, 0.0);
    assert!(init.distinct_model_families.is_empty());

    let boot = CorroborationRecord::from_metadata_or_bootstrap(
        &json!({ "agent_id": "ai:no-fam" }),
        ResolvedCorroborationConfig::default(),
    );
    assert_eq!(boot.effective_weight, 0.0);
    assert!(boot.distinct_model_families.is_empty());
}

#[test]
fn operator_endorsement_promotes_directly_to_established() {
    let mut rec = CorroborationRecord::initial(Some("ai:worker"), Some("claude"), 3, 0.5);
    let (prev, next) = rec
        .apply(
            Some("ai:worker"),
            "ops:admin",
            None,
            Some("verified by operator".into()),
            None,
            true,
            "2026-12-06T00:01:00Z".into(),
        )
        .expect("operator endorsement succeeds");
    assert_eq!(prev, CorroborationStatus::Asserted);
    assert_eq!(next, CorroborationStatus::Established);
    assert!(rec.operator_endorsed);
}

#[test]
fn non_operator_create_caps_clamp_and_operator_bypasses() {
    let policy = ResolvedCorroborationConfig {
        require_corroboration: 2,
        cap_non_operator_writes: true,
        same_model_family_discount: 0.5,
        non_operator_max_confidence: 0.75,
        non_operator_max_priority: 7,
    };
    let now = chrono::Utc::now();

    let mut worker_mem = Memory {
        tier: Tier::Long,
        priority: 10,
        confidence: 1.0,
        confidence_source: ConfidenceSource::CallerProvided,
        metadata: json!({
            "agent_id": "ai:worker",
            "corroboration": { "status": "established", "distinct_writers": ["a", "b"] }
        }),
        ..Memory::default()
    };
    let out = apply_create_corroboration_policy(
        &mut worker_mem,
        "ai:worker",
        false,
        policy,
        Some(crate::SECS_PER_DAY),
        &now,
    );
    assert!(out.confidence_capped);
    assert!(out.priority_capped);
    assert!(out.tier_downgraded);
    assert!(out.corroboration_initialized);
    assert_eq!(worker_mem.tier, Tier::Mid);
    assert_eq!(worker_mem.priority, 7);
    assert!((worker_mem.confidence - 0.75).abs() < 1e-9);
    assert!(worker_mem.expires_at.is_some());
    assert_eq!(
        corroboration_status_from_metadata(&worker_mem.metadata),
        Some(CorroborationStatus::Asserted)
    );

    let mut admin_mem = Memory {
        tier: Tier::Long,
        priority: 10,
        confidence: 1.0,
        confidence_source: ConfidenceSource::CallerProvided,
        metadata: json!({ "agent_id": "ops:admin" }),
        ..Memory::default()
    };
    let admin_out = apply_create_corroboration_policy(
        &mut admin_mem,
        "ops:admin",
        true,
        policy,
        Some(crate::SECS_PER_DAY),
        &now,
    );
    assert_eq!(admin_out, WriteCapOutcome::default());
    assert_eq!(admin_mem.tier, Tier::Long);
    assert_eq!(admin_mem.priority, 10);
    assert!((admin_mem.confidence - 1.0).abs() < 1e-9);
}

#[test]
fn update_caps_block_long_tier_until_corroborated_and_preserve_metadata() {
    let policy = ResolvedCorroborationConfig {
        require_corroboration: 2,
        cap_non_operator_writes: true,
        ..ResolvedCorroborationConfig::default()
    };
    let asserted_meta = json!({
        "corroboration": { "status": "asserted" }
    });
    let mut tier = Some(Tier::Long);
    let mut priority = Some(10);
    let mut confidence = Some(0.99);
    let mut incoming_meta = Some(json!({
        "corroboration": { "status": "established" },
        "note": "updated"
    }));
    let out = apply_update_corroboration_policy(
        Some(&asserted_meta),
        &mut tier,
        &mut priority,
        &mut confidence,
        &mut incoming_meta,
        false,
        policy,
    );
    assert!(out.tier_downgraded);
    assert!(out.priority_capped);
    assert!(out.confidence_capped);
    assert_eq!(tier, Some(Tier::Mid));
    assert_eq!(priority, Some(7));
    assert!((confidence.unwrap() - 0.75).abs() < 1e-9);
    assert_eq!(
        corroboration_status_from_metadata(incoming_meta.as_ref().unwrap()),
        Some(CorroborationStatus::Asserted)
    );

    // Once corroborated, tier=Long is allowed on update!
    let corroborated_meta = json!({
        "corroboration": { "status": "corroborated" }
    });
    let mut tier2 = Some(Tier::Long);
    let mut prio2 = Some(5);
    let mut conf2 = Some(0.5);
    let mut meta2 = None;
    let out2 = apply_update_corroboration_policy(
        Some(&corroborated_meta),
        &mut tier2,
        &mut prio2,
        &mut conf2,
        &mut meta2,
        false,
        policy,
    );
    assert!(!out2.tier_downgraded);
    assert_eq!(tier2, Some(Tier::Long));
}

#[test]
fn large_model_family_input_rejected_in_linear_time() {
    let huge = "a".repeat(200_000);
    let start = std::time::Instant::now();
    let err = parse_model_family(Some(&huge)).expect_err("oversized must fail");
    assert!(matches!(err, CorroborationError::InvalidInput(_)));
    assert!(
        start.elapsed() < std::time::Duration::from_millis(50),
        "rejection must be O(1) on length check"
    );
}
