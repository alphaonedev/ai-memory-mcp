// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// consolidated: promoted inner attribute to parent module
//
//
//
//
//! #10646 (G-07 / #3806 / #3927) — Wave 3C dual-backend verification:
//! 1. Calibrated `[decision]` provider slot (TOML config parsing, offline
//!    `HeuristicDecisionProvider`, fail-closed `abstained: true` on ambiguous
//!    or non-JSON responses — never brittle `starts_with("yes")`).
//! 2. SQLite `memory_detect_contradiction` offline evaluation + opt-in
//!    `conserve: true` (default `false` stays read-only).
//! 3. Live PostgreSQL 19.0 `conserve_contradiction_pg` + `run_contradiction_pass_pg`
//!    proving `contradiction_soft_loser = true` immediately triggers `0.5x`
//!    down-weighting in PG `recall_hybrid`, plus `POST /api/v1/memories/detect-contradiction`.

//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

use ai_memory::config::AppConfig;
#[cfg(feature = "sal-postgres")]
use ai_memory::decision::CONTRADICTION_SCORE_KEY;
use ai_memory::decision::{
    DEFAULT_ABSTAIN_THRESHOLD, DecisionConfig, DecisionProvider, DecisionProviderKind,
    HeuristicDecisionProvider, VERDICT_ABSTAIN, VERDICT_CONSISTENT, parse_calibrated_json_response,
};
#[cfg(feature = "test-support")]
use ai_memory::mcp::param_names;
#[cfg(feature = "test-support")]
use ai_memory::mcp::tools::handle_detect_contradiction_for_tests;
use ai_memory::models::{LifecycleState, Memory, MemoryKind, Tier, field_names};
use ai_memory::storage as db;
use serde_json::json;

const TEST_NS: &str = "boid-w3c-contradiction";

fn make_mem(
    ns: &str,
    title: &str,
    content: &str,
    agent_id: &str,
    confidence: f64,
    created_at: String,
) -> Memory {
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec![],
        priority: 5,
        confidence,
        source: "test".to_string(),
        access_count: 0,
        created_at: created_at.clone(),
        updated_at: created_at,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({"agent_id": agent_id, "scope": "collective"}),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ai_memory::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: LifecycleState::Open,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

#[test]
fn decision_slot_toml_calibration_and_fail_closed_abstention() {
    let _key_guard = key_dir_sandbox::pin();

    // `[decision]` TOML section parses cleanly through AppConfig (accepted by unknown_keys).
    let toml_str = r#"
[decision]
provider = "heuristic"
abstain_threshold = 0.70
timeout_ms = 3000
"#;
    let parsed: AppConfig = toml::from_str(toml_str).expect("parse AppConfig with [decision]");
    let resolved = DecisionConfig::resolve(parsed.decision.as_ref());
    assert_eq!(resolved.provider, DecisionProviderKind::Heuristic);
    assert!((resolved.abstain_threshold - 0.70).abs() < 1e-9);
    assert_eq!(resolved.timeout_ms, 3_000);

    // Offline HeuristicDecisionProvider detects conflicts, confirms consistent claims,
    // and fails closed (abstained=true) on ambiguous/unrelated inputs.
    let provider = HeuristicDecisionProvider;
    let conflict = provider
        .judge_contradiction(
            "Federation write signing is enabled for every production node",
            "Federation write signing is disabled for every production node",
            DEFAULT_ABSTAIN_THRESHOLD,
        )
        .expect("judge conflict");
    assert!(conflict.is_contradiction());
    assert!(!conflict.abstained);
    assert!(conflict.confidence >= DEFAULT_ABSTAIN_THRESHOLD);

    let consistent = provider
        .judge_contradiction(
            "Postgres cluster listens on port 5445 with TLS enabled",
            "Postgres cluster listens on port 5445 with TLS enabled in prod",
            DEFAULT_ABSTAIN_THRESHOLD,
        )
        .expect("judge consistent");
    assert!(!consistent.abstained);
    assert_eq!(consistent.verdict, VERDICT_CONSISTENT);

    let ambiguous = provider
        .judge_contradiction(
            "Nightly archive sweep runs in utc",
            "Graph visualization color palette updated",
            DEFAULT_ABSTAIN_THRESHOLD,
        )
        .expect("judge ambiguous");
    assert!(ambiguous.abstained);
    assert_eq!(ambiguous.verdict, VERDICT_ABSTAIN);
    assert!(!ambiguous.is_contradiction());

    // Calibrated JSON parser NEVER accepts brittle free-form "yes".
    let brittle = parse_calibrated_json_response("yes, they conflict", 0.65, "ollama");
    assert!(brittle.abstained);
    assert_eq!(brittle.verdict, VERDICT_ABSTAIN);

    // #1963 inference egress gate fails closed on deny / non-loopback / non-http schemes.
    assert!(
        ai_memory::decision::validate_decision_target_with_mode(
            "http://127.0.0.1:11434/api/chat",
            ai_memory::egress::InferenceEgressMode::Deny,
        )
        .is_err()
    );
    assert!(
        ai_memory::decision::validate_decision_target_with_mode(
            "https://example.com/decide",
            ai_memory::egress::InferenceEgressMode::LoopbackOnly,
        )
        .is_err()
    );
    assert!(
        ai_memory::decision::validate_decision_target_with_mode(
            "file:///etc/passwd",
            ai_memory::egress::InferenceEgressMode::Allow,
        )
        .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn async_tokio_decision_http_provider_via_spawn_blocking_never_panics() {
    let _key_guard = key_dir_sandbox::pin();
    let prov = ai_memory::decision::HttpDecisionProvider::new(
        "file:///etc/passwd".to_string(),
        None,
        1_000,
    );
    let res = tokio::task::spawn_blocking(move || {
        prov.judge_contradiction("claim a", "claim b", DEFAULT_ABSTAIN_THRESHOLD)
    })
    .await
    .expect("spawn_blocking must not panic Tokio");
    assert!(res.is_err(), "disallowed scheme must fail closed");
}

#[cfg(feature = "test-support")]
#[test]
fn sqlite_detect_contradiction_works_offline_and_conserves_when_opted_in() {
    let _key_guard = key_dir_sandbox::pin();
    let conn = db::open(std::path::Path::new(":memory:")).expect("open memory db");
    let now = chrono::Utc::now().to_rfc3339();

    let winner = make_mem(
        TEST_NS,
        "pg-port-authoritative",
        "Postgres federation server listens on port 5445",
        "ai:alice",
        0.95,
        now.clone(),
    );
    let loser = make_mem(
        TEST_NS,
        "pg-port-stale",
        "Postgres federation server listens on port 5432",
        "ai:alice",
        0.60,
        now,
    );
    db::insert(&conn, &winner).expect("insert winner");
    db::insert(&conn, &loser).expect("insert loser");

    // 1. Default (conserve omitted / false): works offline without Ollama and stays read-only.
    let ro = handle_detect_contradiction_for_tests(
        &conn,
        None,
        &json!({
            "id_a": winner.id,
            "id_b": loser.id,
        }),
        Some("ai:alice"),
    )
    .expect("offline detect_contradiction read-only");
    assert_eq!(ro["contradicts"], true);
    assert_eq!(ro["abstained"], false);
    assert_eq!(ro["provider"], "heuristic");
    assert_eq!(ro["conserved"], false);

    let loser_before = db::get(&conn, &loser.id)
        .expect("get loser")
        .expect("exists");
    assert!(
        loser_before
            .metadata
            .get(field_names::CONTRADICTION_SOFT_LOSER)
            .is_none(),
        "default conserve=false must not stamp metadata"
    );

    // 2. Non-owner caller attempting conserve=true is refused.
    let denied = handle_detect_contradiction_for_tests(
        &conn,
        None,
        &json!({
            "id_a": winner.id,
            "id_b": loser.id,
            param_names::CONSERVE: true,
        }),
        Some("ai:mallory"),
    );
    assert!(denied.is_err(), "non-owner must not conserve loser");

    // 3. Owner caller with conserve=true persists contradicts edge + soft-loser stamp.
    let wr = handle_detect_contradiction_for_tests(
        &conn,
        None,
        &json!({
            "id_a": winner.id,
            "id_b": loser.id,
            param_names::CONSERVE: true,
        }),
        Some("ai:alice"),
    )
    .expect("offline detect_contradiction conserve=true");
    assert_eq!(wr["contradicts"], true);
    assert_eq!(wr["conserved"], true);
    assert_eq!(wr["winner_id"], winner.id);
    assert_eq!(wr["loser_id"], loser.id);

    let loser_after = db::get(&conn, &loser.id)
        .expect("get loser")
        .expect("exists");
    assert_eq!(
        loser_after.metadata[field_names::CONTRADICTION_SOFT_LOSER],
        json!(true)
    );
    assert_eq!(
        loser_after.metadata[field_names::CONTRADICTION_WINNER_ID],
        json!(winner.id)
    );
    let links = db::get_links(&conn, &loser.id).expect("get links");
    assert!(
        links
            .iter()
            .any(|l| l.relation == ai_memory::models::MemoryLinkRelation::Contradicts),
        "contradicts edge must be persisted"
    );
}

#[test]
fn sqlite_decision_judge_and_conserve_contradiction_roundtrip() {
    let _key_guard = key_dir_sandbox::pin();
    let conn = db::open(std::path::Path::new(":memory:")).expect("open memory db");
    let now = chrono::Utc::now().to_rfc3339();

    let winner = make_mem(
        TEST_NS,
        "sqlite-port-authoritative",
        "Postgres federation server listens on port 5445",
        "ai:alice",
        0.95,
        now.clone(),
    );
    let loser = make_mem(
        TEST_NS,
        "sqlite-port-stale",
        "Postgres federation server listens on port 5432",
        "ai:alice",
        0.60,
        now,
    );
    db::insert(&conn, &winner).expect("insert winner");
    db::insert(&conn, &loser).expect("insert loser");

    let provider = HeuristicDecisionProvider;
    let outcome = provider
        .judge_contradiction(&winner.content, &loser.content, DEFAULT_ABSTAIN_THRESHOLD)
        .expect("judge");
    assert!(outcome.is_contradiction());
    assert!(!outcome.abstained);

    let (w, l) = ai_memory::decision::pick_contradiction_winner_loser(&winner, &loser);
    assert_eq!(w.id, winner.id);
    assert_eq!(l.id, loser.id);

    db::conserve_contradiction(&conn, l, &w.id, None).expect("conserve sqlite");
    let loser_after = db::get(&conn, &loser.id)
        .expect("get loser")
        .expect("exists");
    assert_eq!(
        loser_after.metadata[field_names::CONTRADICTION_SOFT_LOSER],
        json!(true)
    );
    assert_eq!(
        loser_after.metadata[field_names::CONTRADICTION_WINNER_ID],
        json!(winner.id)
    );
    let links = db::get_links(&conn, &loser.id).expect("get links");
    assert!(
        links
            .iter()
            .any(|l| l.relation == ai_memory::models::MemoryLinkRelation::Contradicts),
        "contradicts edge must be persisted"
    );
}

#[cfg(feature = "sal-postgres")]
mod pg_cells {
    use super::*;
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::{CallerContext, Filter};
    use ai_memory::store::{MemoryStoreCognition, MemoryStoreCore};

    async fn connect_pg() -> Option<PostgresStore> {
        let url = std::env::var("AI_MEMORY_TEST_POSTGRES_URL").ok()?;
        let store = PostgresStore::connect(&url)
            .await
            .expect("connect postgres");
        Some(store)
    }

    #[tokio::test]
    #[ignore = "requires live PostgreSQL via AI_MEMORY_TEST_POSTGRES_URL"]
    async fn pg_conserve_contradiction_pass_and_recall_hybrid_downweight() {
        let _key_guard = key_dir_sandbox::pin();
        let Some(store) = connect_pg().await else {
            return;
        };
        let ns = format!("{TEST_NS}-pg-{}", uuid::Uuid::new_v4().simple());
        let ctx = CallerContext::for_agent("ai:pg-alice");
        let now = chrono::Utc::now().to_rfc3339();

        // Both memories share the same distinctive query terms so FTS scores both.
        let winner = make_mem(
            &ns,
            "pg-tls-enabled",
            "Zirconium federation cluster TLS encryption is enabled on primary node",
            "ai:pg-alice",
            0.95,
            now.clone(),
        );
        let loser = make_mem(
            &ns,
            "pg-tls-disabled",
            "Zirconium federation cluster TLS encryption is disabled on primary node",
            "ai:pg-alice",
            0.90,
            now,
        );
        store.store(&ctx, &winner).await.expect("pg store winner");
        store.store(&ctx, &loser).await.expect("pg store loser");

        let query = "Zirconium federation cluster TLS encryption primary node";
        let mut filter = Filter::default();
        filter.namespace = Some(ns.clone());
        filter.limit = 10;
        let before = store
            .recall_hybrid(&ctx, query, None, &filter)
            .await
            .expect("pg recall_hybrid before");
        let loser_score_before = before
            .iter()
            .find(|(m, _)| m.id == loser.id)
            .map(|(_, s)| *s)
            .expect("loser present before conservation");
        assert!(loser_score_before > 0.0);

        // Run SAL curator contradiction pass using offline HeuristicDecisionProvider.
        let pass = store
            .run_contradiction_pass_pg(
                &ctx,
                &ns,
                50,
                std::sync::Arc::new(HeuristicDecisionProvider),
                DEFAULT_ABSTAIN_THRESHOLD,
            )
            .await
            .expect("run_contradiction_pass_pg");
        assert_eq!(pass.pairs_evaluated, 1);
        assert_eq!(pass.contradictions_found, 1);
        assert_eq!(pass.conserved, 1);

        // Verify metadata stamps + canonical `contradicts` link on PG.
        let loser_row = store
            .get_any(&loser.id)
            .await
            .expect("pg get loser")
            .expect("loser exists");
        assert_eq!(
            loser_row.metadata[field_names::CONTRADICTION_SOFT_LOSER],
            json!(true)
        );
        assert_eq!(
            loser_row.metadata[field_names::CONTRADICTION_CONSERVED],
            json!(true)
        );
        assert_eq!(
            loser_row.metadata[field_names::CONTRADICTION_WINNER_ID],
            json!(winner.id)
        );
        let stamped_score = loser_row.metadata[CONTRADICTION_SCORE_KEY]
            .as_f64()
            .expect("contradiction_score stamped");
        assert!(stamped_score >= DEFAULT_ABSTAIN_THRESHOLD);

        let link_count: (i64,) = sqlx::query_as(
            "SELECT count(*) FROM memory_links WHERE relation = 'contradicts' \
             AND ((source_id = $1 AND target_id = $2) OR (source_id = $2 AND target_id = $1))",
        )
        .bind(&loser.id)
        .bind(&winner.id)
        .fetch_one(store.pool())
        .await
        .expect("count contradicts edge");
        assert_eq!(link_count.0, 1);

        // Verify PG recall_hybrid immediately applies the 0.5x soft-loser down-weight!
        let after = store
            .recall_hybrid(&ctx, query, None, &filter)
            .await
            .expect("pg recall_hybrid after");
        let winner_score_after = after
            .iter()
            .find(|(m, _)| m.id == winner.id)
            .map(|(_, s)| *s)
            .expect("winner present after");
        let loser_score_after = after
            .iter()
            .find(|(m, _)| m.id == loser.id)
            .map(|(_, s)| *s)
            .expect("loser present after");
        assert!(
            loser_score_after <= loser_score_before * 0.55,
            "expected ~0.5x down-weight: before={loser_score_before}, after={loser_score_after}"
        );
        assert!(
            winner_score_after > loser_score_after,
            "winner ({winner_score_after}) must outrank soft-loser ({loser_score_after})"
        );

        // Verify reversal cleans up both the edge and the soft-loser marker.
        store
            .reverse_conserve_contradiction_pg(&loser.id, &winner.id)
            .await
            .expect("reverse_conserve_contradiction_pg");
        let loser_restored = store
            .get_any(&loser.id)
            .await
            .expect("pg get restored")
            .expect("exists");
        assert!(
            loser_restored
                .metadata
                .get(field_names::CONTRADICTION_SOFT_LOSER)
                .is_none()
        );
    }
}
