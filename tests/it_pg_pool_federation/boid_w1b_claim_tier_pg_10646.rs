// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 Wave 1B (`G-03a`) — PostgreSQL parity tests for honest
//! `confidence_tier` and SQL scoring discount on uncorroborated `Claim` rows.

// consolidated: promoted inner attribute to parent module

#[allow(unused_imports)]
use crate::common;
use ai_memory::store::{MemoryStoreCognition, MemoryStoreCore};

use ai_memory::models::{
    ConfidenceSignals, ConfidenceSource, ConfidenceTier, Memory, MemoryKind, Tier,
};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, Filter};
use common::postgres_env::PostgresTestEnv;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;

const TS: &str = "2026-09-01T00:00:00+00:00";

async fn inspection_pool(url: &str) -> sqlx::PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .connect(url)
        .await
        .expect("inspection pool")
}

fn make_row(
    id: &str,
    ns: &str,
    kind: MemoryKind,
    confidence: f64,
    cs: ConfidenceSource,
    signals: Option<ConfidenceSignals>,
) -> Memory {
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: format!("title-{id}"),
        content: "boids w1b pg epistemic token".to_string(),
        priority: 5,
        confidence,
        source: "boid-w1b-pg".to_string(),
        confidence_source: cs,
        confidence_signals: signals,
        memory_kind: kind,
        created_at: TS.to_string(),
        updated_at: TS.to_string(),
        expires_at: None,
        metadata: json!({ "scope": "collective" }),
        ..Default::default()
    }
}

#[tokio::test]
#[ignore = "requires AI_MEMORY_TEST_POSTGRES_URL (live postgres); run with --include-ignored"]
async fn pg_g03a_uncorroborated_claim_discounted_and_not_confirmed() {
    common::permissive_attestation_for_tests();
    let Some(env) = PostgresTestEnv::new("boid_w1b_pg").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url()).await.expect("connect");
    let admin = CallerContext::for_admin("operator:boid-w1b");
    let ns = "boid/w1b-pg";

    let rows = [
        make_row(
            "bare-claim",
            ns,
            MemoryKind::Claim,
            1.0,
            ConfidenceSource::CallerProvided,
            None,
        ),
        make_row(
            "default-obs",
            ns,
            MemoryKind::Observation,
            1.0,
            ConfidenceSource::Default,
            None,
        ),
        make_row(
            "corrob-claim",
            ns,
            MemoryKind::Claim,
            1.0,
            ConfidenceSource::CallerProvided,
            Some(ConfidenceSignals {
                prior_corroboration_count: 2,
                ..ConfidenceSignals::default()
            }),
        ),
        make_row(
            "calib-claim",
            ns,
            MemoryKind::Claim,
            1.0,
            ConfidenceSource::Calibrated,
            None,
        ),
    ];

    for m in &rows {
        store.store(&admin, m).await.expect("store");
    }

    // Pin timestamps & inject one corrupt confidence_signals text on bare-claim
    // to prove the PG regex check is 100% crash-proof on non-JSON TEXT.
    let pool = inspection_pool(env.url()).await;
    sqlx::query(
        "UPDATE memories SET created_at = $1::timestamptz, updated_at = $1::timestamptz WHERE namespace = $2",
    )
    .bind(TS)
    .bind(ns)
    .execute(&pool)
    .await
    .expect("pin timestamps");

    sqlx::query("UPDATE memories SET confidence_signals = 'not-json' WHERE id = 'bare-claim'")
        .execute(&pool)
        .await
        .expect("set corrupt signals");

    let reader = CallerContext::for_agent("ai:test:boid-w1b");
    let mut filter = Filter::new();
    filter.namespace = Some(ns.to_string());
    filter.limit = 20;

    let scored = store
        .recall_hybrid(&reader, "boids w1b pg epistemic token", None, &filter)
        .await
        .expect("recall_hybrid");

    let score_of = |id: &str| -> f64 {
        scored
            .iter()
            .find(|(m, _)| m.id == id)
            .unwrap_or_else(|| panic!("missing {id}"))
            .1
    };
    let tier_of = |id: &str| -> ConfidenceTier {
        scored
            .iter()
            .find(|(m, _)| m.id == id)
            .unwrap_or_else(|| panic!("missing {id}"))
            .0
            .confidence_tier()
    };

    assert_eq!(tier_of("bare-claim"), ConfidenceTier::Likely);
    assert_eq!(tier_of("default-obs"), ConfidenceTier::Likely);
    assert_eq!(tier_of("corrob-claim"), ConfidenceTier::Confirmed);
    assert_eq!(tier_of("calib-claim"), ConfidenceTier::Confirmed);

    let bare = score_of("bare-claim");
    let def = score_of("default-obs");
    let corrob = score_of("corrob-claim");
    let calib = score_of("calib-claim");

    assert!(
        (bare - def).abs() < 1e-6,
        "PG uncorroborated claim ({bare}) should tie default discount ({def})"
    );
    assert!(
        corrob > bare,
        "PG corroborated claim ({corrob}) must outrank uncorroborated claim ({bare})"
    );
    assert!(
        calib > bare,
        "PG calibrated claim ({calib}) must outrank uncorroborated claim ({bare})"
    );
}
