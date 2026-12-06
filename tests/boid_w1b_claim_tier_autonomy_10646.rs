// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 Wave 1B (`G-03a` + `G-11`) — Honest `confidence_tier` for bare/default
//! and uncorroborated `Claim` rows + removal of SQLite autonomous access-driven
//! priority escalation.

use ai_memory::autonomy::{AutonomyLlm, run_autonomy_passes};
use ai_memory::config::{ResolvedScoring, ResolvedTtl};
use ai_memory::db;
use ai_memory::models::{
    ConfidenceSignals, ConfidenceSource, ConfidenceTier, Memory, MemoryKind, Tier,
};
use rusqlite::params;

const FIXED_TS: &str = "2026-09-01T00:00:00+00:00";

struct StubLlm;

impl AutonomyLlm for StubLlm {
    fn auto_tag(&self, _title: &str, _content: &str) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }
    fn detect_contradiction(&self, _mem_a: &str, _mem_b: &str) -> anyhow::Result<bool> {
        Ok(false)
    }
    fn summarize_memories(&self, _memories: &[(String, String)]) -> anyhow::Result<String> {
        Ok(String::new())
    }
}

fn fresh_db() -> rusqlite::Connection {
    db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

fn seed_row(
    conn: &rusqlite::Connection,
    id: &str,
    ns: &str,
    kind: MemoryKind,
    confidence: f64,
    source: ConfidenceSource,
    signals: Option<ConfidenceSignals>,
) {
    let mem = Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: format!("title-{id}"),
        content: "boids w1b shared epistemic token".to_string(),
        priority: 5,
        confidence,
        confidence_source: source,
        confidence_signals: signals,
        memory_kind: kind,
        source: "boid-w1b".to_string(),
        created_at: FIXED_TS.to_string(),
        updated_at: FIXED_TS.to_string(),
        ..Memory::default()
    };
    db::insert(conn, &mem).expect("insert memory");
    conn.execute(
        "UPDATE memories SET created_at = ?1, updated_at = ?1 WHERE id = ?2",
        params![FIXED_TS, id],
    )
    .expect("pin timestamps");
}

#[test]
fn g03a_confidence_tier_matrix_caps_default_and_uncorroborated_claims() {
    // 1. Bare default row (omitted confidence -> DEFAULT_CONFIDENCE = 1.0)
    //    must NEVER be Confirmed.
    let default_obs = Memory {
        confidence: 1.0,
        confidence_source: ConfidenceSource::Default,
        memory_kind: MemoryKind::Observation,
        ..Memory::default()
    };
    assert_eq!(default_obs.confidence_tier(), ConfidenceTier::Likely);

    // 2. Low-confidence default row stays Ambiguous.
    let default_low = Memory {
        confidence: 0.5,
        confidence_source: ConfidenceSource::Default,
        memory_kind: MemoryKind::Observation,
        ..Memory::default()
    };
    assert_eq!(default_low.confidence_tier(), ConfidenceTier::Ambiguous);

    // 3. Uncorroborated Claim (CallerProvided, confidence = 1.0, no signals)
    //    must NEVER be Confirmed.
    let bare_claim = Memory {
        confidence: 1.0,
        confidence_source: ConfidenceSource::CallerProvided,
        memory_kind: MemoryKind::Claim,
        ..Memory::default()
    };
    assert!(!bare_claim.is_corroborated_claim());
    assert_eq!(bare_claim.confidence_tier(), ConfidenceTier::Likely);

    // 4. Uncorroborated Claim with zero prior_corroboration_count stays Likely.
    let zero_corrob_claim = Memory {
        confidence: 1.0,
        confidence_source: ConfidenceSource::CallerProvided,
        memory_kind: MemoryKind::Claim,
        confidence_signals: Some(ConfidenceSignals {
            prior_corroboration_count: 0,
            ..ConfidenceSignals::default()
        }),
        ..Memory::default()
    };
    assert!(!zero_corrob_claim.is_corroborated_claim());
    assert_eq!(zero_corrob_claim.confidence_tier(), ConfidenceTier::Likely);

    // 5. Claim with Default confidence_source stays Likely even if signals set.
    let default_claim = Memory {
        confidence: 1.0,
        confidence_source: ConfidenceSource::Default,
        memory_kind: MemoryKind::Claim,
        confidence_signals: Some(ConfidenceSignals {
            prior_corroboration_count: 3,
            ..ConfidenceSignals::default()
        }),
        ..Memory::default()
    };
    assert_eq!(default_claim.confidence_tier(), ConfidenceTier::Likely);

    // 6. Corroborated Claim (positive prior_corroboration_count) reaches Confirmed.
    let corrob_claim = Memory {
        confidence: 0.98,
        confidence_source: ConfidenceSource::CallerProvided,
        memory_kind: MemoryKind::Claim,
        confidence_signals: Some(ConfidenceSignals {
            prior_corroboration_count: 2,
            ..ConfidenceSignals::default()
        }),
        ..Memory::default()
    };
    assert!(corrob_claim.is_corroborated_claim());
    assert_eq!(corrob_claim.confidence_tier(), ConfidenceTier::Confirmed);

    // 7. Substrate-measured Claim (Calibrated / CuratorDerived / AutoDerived)
    //    at >= 0.95 reaches Confirmed.
    for src in [
        ConfidenceSource::Calibrated,
        ConfidenceSource::CuratorDerived,
        ConfidenceSource::AutoDerived,
    ] {
        let verified_claim = Memory {
            confidence: 0.96,
            confidence_source: src,
            memory_kind: MemoryKind::Claim,
            ..Memory::default()
        };
        assert!(verified_claim.is_corroborated_claim());
        assert_eq!(verified_claim.confidence_tier(), ConfidenceTier::Confirmed);
    }

    // 8. Backward-compat: explicit non-default non-Claim row >= 0.95 stays Confirmed.
    let obs_explicit = Memory {
        confidence: 0.99,
        confidence_source: ConfidenceSource::CallerProvided,
        memory_kind: MemoryKind::Observation,
        ..Memory::default()
    };
    assert_eq!(obs_explicit.confidence_tier(), ConfidenceTier::Confirmed);
}

#[test]
fn g03a_mcp_recall_tier_filter_and_decoration_exclude_bare_claims_and_defaults() {
    let conn = fresh_db();
    let ns = "w1b-mcp";

    seed_row(
        &conn,
        "bare-default",
        ns,
        MemoryKind::Observation,
        1.0,
        ConfidenceSource::Default,
        None,
    );
    seed_row(
        &conn,
        "bare-claim",
        ns,
        MemoryKind::Claim,
        1.0,
        ConfidenceSource::CallerProvided,
        None,
    );
    seed_row(
        &conn,
        "corrob-claim",
        ns,
        MemoryKind::Claim,
        0.99,
        ConfidenceSource::Calibrated,
        None,
    );
    seed_row(
        &conn,
        "explicit-obs",
        ns,
        MemoryKind::Observation,
        0.99,
        ConfidenceSource::CallerProvided,
        None,
    );

    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();

    // Confirmed filter returns ONLY corroborated claim + explicit observation.
    let confirmed = ai_memory::mcp::handle_recall(
        &conn,
        &serde_json::json!({
            "context": "boids w1b shared epistemic token",
            "namespace": ns,
            "confidence_tier": "confirmed",
        }),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("recall confirmed");
    let mut conf_ids: Vec<&str> = confirmed["memories"]
        .as_array()
        .expect("array")
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    conf_ids.sort_unstable();
    assert_eq!(conf_ids, vec!["corrob-claim", "explicit-obs"]);

    // Likely filter returns bare-default + bare-claim with confidence_tier == "likely".
    let likely = ai_memory::mcp::handle_recall(
        &conn,
        &serde_json::json!({
            "context": "boids w1b shared epistemic token",
            "namespace": ns,
            "confidence_tier": "likely",
        }),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("recall likely");
    let likely_arr = likely["memories"].as_array().expect("array");
    let mut likely_ids: Vec<&str> = likely_arr.iter().filter_map(|m| m["id"].as_str()).collect();
    likely_ids.sort_unstable();
    assert_eq!(likely_ids, vec!["bare-claim", "bare-default"]);
    for row in likely_arr {
        assert_eq!(row["confidence_tier"].as_str(), Some("likely"));
    }
}

#[test]
fn g03a_sqlite_sql_ranking_discounts_uncorroborated_claim_below_corroborated() {
    let conn = fresh_db();
    let ns = "w1b-sql";

    seed_row(
        &conn,
        "bare-claim",
        ns,
        MemoryKind::Claim,
        1.0,
        ConfidenceSource::CallerProvided,
        None,
    );
    seed_row(
        &conn,
        "default-obs",
        ns,
        MemoryKind::Observation,
        1.0,
        ConfidenceSource::Default,
        None,
    );
    seed_row(
        &conn,
        "corrob-claim",
        ns,
        MemoryKind::Claim,
        1.0,
        ConfidenceSource::CallerProvided,
        Some(ConfidenceSignals {
            prior_corroboration_count: 2,
            ..ConfidenceSignals::default()
        }),
    );
    seed_row(
        &conn,
        "calibrated-claim",
        ns,
        MemoryKind::Claim,
        1.0,
        ConfidenceSource::Calibrated,
        None,
    );

    let (scored, _budget) = db::recall(
        &conn,
        "boids w1b shared epistemic token",
        Some(ns),
        10,
        None,
        None,
        None,
        3600,
        86400,
        None,
        None,
        false,
        None,
        None,
        None,
    )
    .expect("db::recall");

    let score_of = |id: &str| -> f64 {
        scored
            .iter()
            .find(|(m, _)| m.id == id)
            .unwrap_or_else(|| panic!("missing {id}"))
            .1
    };

    let bare = score_of("bare-claim");
    let def = score_of("default-obs");
    let corrob = score_of("corrob-claim");
    let calib = score_of("calibrated-claim");

    assert!(
        (bare - def).abs() < 1e-6,
        "uncorroborated claim ({bare}) should match default discount ({def})"
    );
    assert!(
        corrob > bare + 0.5,
        "corroborated claim ({corrob}) must outrank uncorroborated claim ({bare})"
    );
    assert!(
        calib > bare + 0.5,
        "calibrated claim ({calib}) must outrank uncorroborated claim ({bare})"
    );
}

#[test]
fn g11_autonomy_passes_never_escalate_priority_on_high_access() {
    let conn = fresh_db();
    let now = chrono::Utc::now();
    let stale_ts = (now - chrono::Duration::days(45)).to_rfc3339();
    let old_created = (now - chrono::Duration::days(90)).to_rfc3339();

    // Hot row: high access_count, recent access, priority below ceiling.
    let hot = Memory {
        id: "g11-hot".to_string(),
        tier: Tier::Mid,
        namespace: "g11-ns".to_string(),
        title: "hot belief".to_string(),
        content: "single agent recalled this 500 times".to_string(),
        priority: 5,
        access_count: 500,
        created_at: now.to_rfc3339(),
        updated_at: now.to_rfc3339(),
        last_accessed_at: Some(now.to_rfc3339()),
        ..Memory::default()
    };
    // Stale row: old last access, priority inside band -> still decays -1.
    let stale = Memory {
        id: "g11-stale".to_string(),
        tier: Tier::Mid,
        namespace: "g11-ns".to_string(),
        title: "stale belief".to_string(),
        content: "untouched for 45 days".to_string(),
        priority: 5,
        access_count: 20,
        created_at: old_created.clone(),
        updated_at: old_created.clone(),
        last_accessed_at: Some(stale_ts.clone()),
        ..Memory::default()
    };
    // Operator row: priority 9 above ceiling -> never decays.
    let operator = Memory {
        id: "g11-op".to_string(),
        tier: Tier::Long,
        namespace: "g11-ns".to_string(),
        title: "operator pinned".to_string(),
        content: "explicit priority 9".to_string(),
        priority: 9,
        access_count: 20,
        created_at: old_created,
        updated_at: stale_ts.clone(),
        last_accessed_at: Some(stale_ts),
        ..Memory::default()
    };

    for m in [&hot, &stale, &operator] {
        db::insert(&conn, m).expect("insert");
    }

    let report = run_autonomy_passes(
        &conn,
        &StubLlm,
        &[hot, stale, operator],
        false,
        true,
        100,
        None,
    );
    assert_eq!(report.priority_adjustments, 1, "only stale row decays");

    assert_eq!(
        db::get(&conn, "g11-hot").unwrap().unwrap().priority,
        5,
        "G-11: hot row must NEVER escalate priority"
    );
    assert_eq!(
        db::get(&conn, "g11-stale").unwrap().unwrap().priority,
        4,
        "stale row in access band still decays -1"
    );
    assert_eq!(
        db::get(&conn, "g11-op").unwrap().unwrap().priority,
        9,
        "operator-band row must never decay"
    );
}
