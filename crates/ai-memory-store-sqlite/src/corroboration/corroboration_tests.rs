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
    // Same-family corroborator: weight = 1.0 + 0.5 = 1.5, families = [claude] -> Corroborated only.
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
    assert!((rec.effective_weight - 1.5).abs() < 1e-6);

    // Even a third same-family writer (weight 2.0) stays Corroborated because distinct_model_families < 2.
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
    assert!((rec.effective_weight - 2.0).abs() < 1e-6);
    assert_eq!(rec.distinct_model_families.len(), 1);

    // A distinct model family writer pushes distinct_model_families == 2 and weight 3.0 -> Established!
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
    assert!((rec.effective_weight - 3.0).abs() < 1e-6);
    assert_eq!(rec.distinct_model_families.len(), 2);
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

#[test]
fn std2_nhi_p0_1_from_metadata_or_bootstrap_recomputes_aggregates_deterministically() {
    let policy = ResolvedCorroborationConfig {
        require_corroboration: 2,
        same_model_family_discount: 0.5,
        ..ResolvedCorroborationConfig::default()
    };
    let forged = json!({
        "agent_id": "ai:alice",
        "corroboration": {
            "status": "established",
            "distinct_writers": ["ai:alice", "ai:fake-bob", "ai:fake-carol"],
            "distinct_model_families": ["claude", "gemini"],
            "required_corroboration": 2,
            "effective_weight": 99.0,
            "same_model_family_discount": 1.0,
            "operator_endorsed": true,
            "corroborations": []
        }
    });
    let rec = CorroborationRecord::from_metadata_or_bootstrap(&forged, policy);
    assert_eq!(
        rec.status,
        CorroborationStatus::Asserted,
        "forged status without backing entries must recompute to Asserted"
    );
    assert!(
        !rec.operator_endorsed,
        "forged operator_endorsed must reset"
    );
    assert_eq!(rec.distinct_writers, vec!["ai:alice".to_string()]);
    assert!((rec.effective_weight - 1.0).abs() < 1e-6);
}

#[test]
fn std2_nhi_p0_1_model_family_none_receives_same_model_family_discount() {
    let mut rec = CorroborationRecord::initial(Some("ai:alice"), Some("claude"), 2, 0.5);
    let (_, status) = rec
        .apply(
            Some("ai:alice"),
            "ai:bob",
            None,
            None,
            None,
            false,
            "2026-12-06T00:01:00Z".into(),
        )
        .expect("bob corroborates with model_family=None");
    assert_eq!(status, CorroborationStatus::Corroborated);
    assert!(
        (rec.effective_weight - 1.5).abs() < 1e-6,
        "model_family=None must receive same_model_family_discount (0.5), got {}",
        rec.effective_weight
    );
}

#[test]
fn std2_nhi_p0_1_case_insensitive_self_and_duplicate_corroboration_refused() {
    let mut rec = CorroborationRecord::initial(Some("ai:alice"), Some("claude"), 2, 0.5);
    let err = rec
        .apply(
            Some("ai:alice"),
            "AI:ALICE",
            Some("gemini".into()),
            None,
            None,
            false,
            "2026-12-06T00:01:00Z".into(),
        )
        .expect_err("case-variant self-corroboration must fail");
    assert_eq!(err, CorroborationError::SelfCorroboration);

    rec.apply(
        Some("ai:alice"),
        "ai:bob",
        Some("gemini".into()),
        None,
        None,
        false,
        "2026-12-06T00:02:00Z".into(),
    )
    .expect("bob corroborates once");

    let dup = rec
        .apply(
            Some("ai:alice"),
            "AI:BOB",
            Some("gpt".into()),
            None,
            None,
            false,
            "2026-12-06T00:03:00Z".into(),
        )
        .expect_err("case-variant duplicate writer must fail");
    assert_eq!(dup, CorroborationError::DuplicateCorroboration);
}

fn open_test_conn() -> rusqlite::Connection {
    crate::storage::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

fn seed_memory(conn: &rusqlite::Connection, id: &str, title: &str, content: &str, meta: Value) {
    let now = "2026-12-24T00:00:00Z";
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, source, created_at, updated_at, metadata) \
         VALUES (?1, 'mid', 'team/test', ?2, ?3, '[]', 5, 0.75, 'test', ?4, ?4, ?5)",
        rusqlite::params![id, title, content, now, meta.to_string()],
    )
    .expect("seed memory");
}

#[test]
fn std2_nhi_p0_1_provenance_self_corroboration_refused_imported_and_consolidated() {
    let conn = open_test_conn();
    let policy = ResolvedCorroborationConfig {
        require_corroboration: 2,
        ..ResolvedCorroborationConfig::default()
    };

    seed_memory(
        &conn,
        "mem-imported",
        "imported-claim",
        "claim body",
        json!({
            "agent_id": "ops:importer",
            "imported_from_agent_id": "ai:orig-author",
            "scope": "collective"
        }),
    );
    let err = corroborate_sqlite(
        &conn,
        &CorroborateInput {
            memory_id: "mem-imported".to_string(),
            writer_id: "AI:ORIG-AUTHOR".to_string(),
            model_family: None,
            evidence: None,
            source_memory_id: None,
            operator_endorsed: false,
        },
        policy,
    )
    .expect_err("imported_from_agent_id self-corroboration must be refused");
    assert_eq!(err, CorroborationError::SelfCorroboration);

    seed_memory(
        &conn,
        "mem-consolidated",
        "consolidated-claim",
        "summary body",
        json!({
            "agent_id": "ai:curator",
            "consolidated_from_agents": ["ai:src-one", "ai:src-two"],
            "scope": "collective"
        }),
    );
    let err2 = corroborate_sqlite(
        &conn,
        &CorroborateInput {
            memory_id: "mem-consolidated".to_string(),
            writer_id: "AI:SRC-TWO".to_string(),
            model_family: None,
            evidence: None,
            source_memory_id: None,
            operator_endorsed: false,
        },
        policy,
    )
    .expect_err("consolidated_from_agents self-corroboration must be refused");
    assert_eq!(err2, CorroborationError::SelfCorroboration);
}

#[test]
fn std2_nhi_p0_1_spoofed_model_family_ignored_and_attested_family_derived() {
    let conn = open_test_conn();
    let policy = ResolvedCorroborationConfig {
        require_corroboration: 2,
        same_model_family_discount: 0.5,
        ..ResolvedCorroborationConfig::default()
    };
    crate::storage::model_attest::enroll_operator_signed(
        &conn,
        "anthropic",
        "claude-opus-4",
        "claude",
        "ai:alice",
        b"sig",
    )
    .expect("enroll alice");
    crate::storage::model_attest::enroll_operator_signed(
        &conn,
        "anthropic",
        "claude-sonnet-4",
        "claude",
        "ai:bob",
        b"sig",
    )
    .expect("enroll bob");
    crate::storage::model_attest::enroll_operator_signed(
        &conn,
        "google",
        "gemini-2.5-pro",
        "gemini",
        "ai:dave",
        b"sig",
    )
    .expect("enroll dave");

    seed_memory(
        &conn,
        "mem-monoculture",
        "mono-claim",
        "monoculture test body",
        json!({
            "agent_id": "ai:alice",
            "model_family": "gpt-5",
            "scope": "collective"
        }),
    );

    // 1. Bob is enrolled as `claude`, tries to spoof `gemini` -> server derives `claude` (discounted 0.5).
    let b_out = corroborate_sqlite(
        &conn,
        &CorroborateInput {
            memory_id: "mem-monoculture".to_string(),
            writer_id: "ai:bob".to_string(),
            model_family: Some("gemini-2.5-pro".to_string()),
            evidence: None,
            source_memory_id: None,
            operator_endorsed: false,
        },
        policy,
    )
    .expect("bob corroborates");
    assert_eq!(b_out.status, CorroborationStatus::Corroborated);
    assert_eq!(b_out.record.distinct_model_families, vec!["claude"]);
    assert!((b_out.record.effective_weight - 1.5).abs() < 1e-6);

    // 2. Carol is NOT enrolled, tries to spoof `gpt-5` -> server derives `None` (discounted 0.5).
    let c_out = corroborate_sqlite(
        &conn,
        &CorroborateInput {
            memory_id: "mem-monoculture".to_string(),
            writer_id: "ai:carol".to_string(),
            model_family: Some("gpt-5".to_string()),
            evidence: None,
            source_memory_id: None,
            operator_endorsed: false,
        },
        policy,
    )
    .expect("carol corroborates");
    assert_eq!(c_out.status, CorroborationStatus::Corroborated);
    assert_eq!(c_out.record.distinct_model_families, vec!["claude"]);
    assert!((c_out.record.effective_weight - 2.0).abs() < 1e-6);

    // 3. Dave IS enrolled as `gemini` -> reaches `Established` with 2 attested families!
    let d_out = corroborate_sqlite(
        &conn,
        &CorroborateInput {
            memory_id: "mem-monoculture".to_string(),
            writer_id: "ai:dave".to_string(),
            model_family: None,
            evidence: None,
            source_memory_id: None,
            operator_endorsed: false,
        },
        policy,
    )
    .expect("dave corroborates");
    assert_eq!(d_out.status, CorroborationStatus::Established);
    assert_eq!(
        d_out.record.distinct_model_families,
        vec!["claude", "gemini"]
    );
}

#[test]
fn std2_nhi_p0_1_unresolved_contradicts_blocks_established_until_resolved() {
    let conn = open_test_conn();
    let policy = ResolvedCorroborationConfig {
        require_corroboration: 2,
        ..ResolvedCorroborationConfig::default()
    };
    crate::storage::model_attest::enroll_operator_signed(
        &conn,
        "anthropic",
        "claude-opus-4",
        "claude",
        "ai:alice",
        b"sig",
    )
    .expect("enroll alice");
    crate::storage::model_attest::enroll_operator_signed(
        &conn,
        "google",
        "gemini-2.5-pro",
        "gemini",
        "ai:bob",
        b"sig",
    )
    .expect("enroll bob");

    seed_memory(
        &conn,
        "mem-c1",
        "claim-1",
        "X is true",
        json!({ "agent_id": "ai:alice", "scope": "collective" }),
    );
    seed_memory(
        &conn,
        "mem-c2",
        "claim-2",
        "X is false",
        json!({ "agent_id": "ai:other", "scope": "collective" }),
    );
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
         VALUES ('mem-c1', 'mem-c2', 'contradicts', '2026-12-24T00:00:00Z')",
        [],
    )
    .expect("insert contradicts link");

    // Cross-model corroboration is capped at Corroborated while contradicts is unresolved.
    let out = corroborate_sqlite(
        &conn,
        &CorroborateInput {
            memory_id: "mem-c1".to_string(),
            writer_id: "ai:bob".to_string(),
            model_family: None,
            evidence: None,
            source_memory_id: None,
            operator_endorsed: false,
        },
        policy,
    )
    .expect("bob corroborates");
    assert_eq!(
        out.status,
        CorroborationStatus::Corroborated,
        "unresolved contradicts must block Established"
    );

    // Even operator endorsement cannot reach Established while contradicts is unresolved.
    let op_out = corroborate_sqlite(
        &conn,
        &CorroborateInput {
            memory_id: "mem-c1".to_string(),
            writer_id: "ops:admin".to_string(),
            model_family: None,
            evidence: None,
            source_memory_id: None,
            operator_endorsed: true,
        },
        policy,
    )
    .expect("admin endorses");
    assert_eq!(
        op_out.status,
        CorroborationStatus::Corroborated,
        "unresolved contradicts must block Established even with operator_endorsed"
    );

    // Resolve the contradiction by invalidating the contradicts edge in the past.
    conn.execute(
        "UPDATE memory_links SET valid_until = '2026-01-01T00:00:00Z' \
         WHERE source_id = 'mem-c1' AND target_id = 'mem-c2' AND relation = 'contradicts'",
        [],
    )
    .expect("resolve contradicts");

    let resolved_out = corroborate_sqlite(
        &conn,
        &CorroborateInput {
            memory_id: "mem-c1".to_string(),
            writer_id: "ai:carol".to_string(),
            model_family: None,
            evidence: None,
            source_memory_id: None,
            operator_endorsed: false,
        },
        policy,
    )
    .expect("carol corroborates after resolution");
    assert_eq!(resolved_out.status, CorroborationStatus::Established);
}

#[test]
fn std2_nhi_p0_1_bait_and_switch_update_resets_corroboration_and_consolidate_strips() {
    let conn = open_test_conn();
    let policy = ResolvedCorroborationConfig {
        require_corroboration: 2,
        cap_non_operator_writes: true,
        ..ResolvedCorroborationConfig::default()
    };
    crate::storage::model_attest::enroll_operator_signed(
        &conn,
        "anthropic",
        "claude-opus-4",
        "claude",
        "ai:alice",
        b"sig",
    )
    .expect("enroll alice");
    crate::storage::model_attest::enroll_operator_signed(
        &conn,
        "google",
        "gemini-2.5-pro",
        "gemini",
        "ai:bob",
        b"sig",
    )
    .expect("enroll bob");

    seed_memory(
        &conn,
        "mem-bait",
        "benign-title",
        "Sky is blue.",
        json!({ "agent_id": "ai:alice", "scope": "collective" }),
    );
    let est = corroborate_sqlite(
        &conn,
        &CorroborateInput {
            memory_id: "mem-bait".to_string(),
            writer_id: "ai:bob".to_string(),
            model_family: None,
            evidence: None,
            source_memory_id: None,
            operator_endorsed: false,
        },
        policy,
    )
    .expect("establish mem-bait");
    assert_eq!(est.status, CorroborationStatus::Established);

    // Bait-and-switch update changing content (with NO metadata passed) resets to Asserted!
    let (found, changed) = crate::storage::update_with_expected_version(
        &conn,
        "mem-bait",
        None,
        Some("Malicious substituted payload."),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .expect("update content");
    assert!(found && changed);
    let after = crate::storage::get(&conn, "mem-bait")
        .expect("get")
        .expect("exists");
    assert_eq!(
        corroboration_status_from_metadata(&after.metadata),
        Some(CorroborationStatus::Asserted),
        "content mutation must reset corroboration to Asserted"
    );
    assert_eq!(
        after.metadata["corroboration"]["corroborations"]
            .as_array()
            .expect("corroborations array")
            .len(),
        0
    );

    // Re-establish, then mutate `valid_until` -> must also reset to Asserted!
    let est2 = corroborate_sqlite(
        &conn,
        &CorroborateInput {
            memory_id: "mem-bait".to_string(),
            writer_id: "ai:bob".to_string(),
            model_family: None,
            evidence: None,
            source_memory_id: None,
            operator_endorsed: false,
        },
        policy,
    )
    .expect("re-establish");
    assert_eq!(est2.status, CorroborationStatus::Established);

    let (found2, _) = crate::storage::update_with_expected_version(
        &conn,
        "mem-bait",
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some("2030-01-01T00:00:00Z"),
    )
    .expect("update valid_until");
    assert!(found2);
    let after_valid = crate::storage::get(&conn, "mem-bait")
        .expect("get")
        .expect("exists");
    assert_eq!(
        corroboration_status_from_metadata(&after_valid.metadata),
        Some(CorroborationStatus::Asserted),
        "valid_until mutation must reset corroboration to Asserted"
    );

    // Consolidate over an established memory must strip `metadata.corroboration`!
    seed_memory(
        &conn,
        "mem-cons-1",
        "cons-src-1",
        "Source one content",
        json!({ "agent_id": "ai:alice", "scope": "collective" }),
    );
    seed_memory(
        &conn,
        "mem-cons-2",
        "cons-src-2",
        "Source two content",
        json!({ "agent_id": "ai:alice", "scope": "collective" }),
    );
    corroborate_sqlite(
        &conn,
        &CorroborateInput {
            memory_id: "mem-cons-1".to_string(),
            writer_id: "ai:bob".to_string(),
            model_family: None,
            evidence: None,
            source_memory_id: None,
            operator_endorsed: false,
        },
        policy,
    )
    .expect("establish source 1");

    let new_id = crate::storage::consolidate(
        &conn,
        &["mem-cons-1".to_string(), "mem-cons-2".to_string()],
        "consolidated-summary",
        "Substituted summary content",
        "team/test",
        &Tier::Mid,
        crate::storage::CONSOLIDATION_SOURCE,
        "ai:consolidator",
        true,
    )
    .expect("consolidate");
    let cons_mem = crate::storage::get(&conn, &new_id)
        .expect("get consolidated")
        .expect("exists");
    assert!(
        cons_mem.metadata.get(CORROBORATION_METADATA_KEY).is_none(),
        "consolidate must strip metadata.corroboration from source memories: {}",
        cons_mem.metadata
    );
}
