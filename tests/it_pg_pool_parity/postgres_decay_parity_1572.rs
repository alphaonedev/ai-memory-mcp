// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #1572 — PostgreSQL `touch_after_recall` confidence-decay parity test
//! (relocated from `store::postgres::tests_part5`, #10749 Phase 3C).

#![cfg(feature = "sal-postgres")]

use ai_memory::models::{ConfidenceSource, Memory, Tier};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, MemoryStoreCognition, MemoryStoreCore};

fn postgres_url() -> Option<String> {
    std::env::var("AI_MEMORY_TEST_POSTGRES_URL").ok()
}

fn sample_memory(id: &str, ns: &str, title: &str, content: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["test".to_string()],
        priority: 5,
        confidence: 1.0,
        source: "sal-integration".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({"agent_id":"ai:sal-test"}),
        reflection_depth: 0,
        memory_kind: ai_memory::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: ai_memory::models::LifecycleState::Open,
        cid: None,
        valid_from: None,
        valid_until: None,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

/// #1572 (M1 residual) — postgres parity for the recall-path
/// confidence-decay touch. Pre-fix the `AI_MEMORY_CONFIDENCE_DECAY`
/// opt-in only decayed on the sqlite adapter. Pins: a 30-day-old
/// row (one `DEFAULT_HALF_LIFE_DAYS`) touched with decay enabled
/// lands at ~0.5 confidence with `confidence_source = 'decayed'`
/// and a fresh `confidence_decayed_at` stamp; with the env unset,
/// the touch leaves confidence calibration untouched.
#[tokio::test]
async fn live_touch_after_recall_leaves_confidence_untouched_when_decay_disabled_1572() {
    let _decay_guard = crate::common::EnvVarGuard::remove(ai_memory::confidence::decay::ENV_DECAY);
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("m1res-decay-ctl-{unique}");

    // Control row — decay disabled: calibration columns untouched.
    let control = sample_memory(&format!("decay-ctl-{unique}"), &ns, "decay-ctl", "body");
    let control_id = store.store(&ctx, &control).await.expect("store control");
    store
        .touch_after_recall(std::slice::from_ref(&control_id))
        .await
        .expect("touch control");
    let got = store.get(&ctx, &control_id).await.expect("get control");
    assert_eq!(got.confidence_source, ConfidenceSource::CallerProvided);
    assert!(got.confidence_decayed_at.is_none());
    assert!((got.confidence - 1.0).abs() < f64::EPSILON);
}

#[tokio::test]
async fn live_touch_after_recall_applies_decay_parity_1572() {
    let _decay_guard =
        crate::common::EnvVarGuard::set(ai_memory::confidence::decay::ENV_DECAY, "1".to_string());
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("m1res-decay-{unique}");

    // Decay row — backdate created_at by one half-life, enable the
    // opt-in, touch, and expect the half-life collapse to ~0.5.
    let mem = sample_memory(&format!("decay-{unique}"), &ns, "decay-row", "body");
    let id = store.store(&ctx, &mem).await.expect("store");
    sqlx::query("UPDATE memories SET created_at = NOW() - ($2 || ' days')::interval WHERE id = $1")
        .bind(&id)
        .bind(ai_memory::confidence::DEFAULT_HALF_LIFE_DAYS.to_string())
        .execute(store.pool())
        .await
        .expect("backdate created_at");

    store
        .touch_after_recall(std::slice::from_ref(&id))
        .await
        .expect("touch with decay enabled");

    let got = store.get(&ctx, &id).await.expect("get decayed row");
    assert_eq!(
        got.confidence_source,
        ConfidenceSource::Decayed,
        "decay touch must flip provenance to 'decayed'"
    );
    assert!(
        got.confidence_decayed_at.is_some(),
        "decay touch must stamp confidence_decayed_at"
    );
    assert!(
        (got.confidence - 0.5).abs() < 0.02,
        "one half-life of age must collapse confidence to ~0.5, got {}",
        got.confidence
    );
}

/// NHI-P0-1 (#10830) — PostgreSQL parity for confidence-decay exemptions:
/// `Tier::Long`, `MemoryKind::Persona`, `MemoryKind::Reflection`, and
/// `metadata.corroboration.status = 'established'` must be exempt from blind
/// exponential decay, while `Short`/`Mid` unconfirmed observations still decay.
#[tokio::test]
async fn live_touch_after_recall_exempts_long_persona_reflection_and_established_nhi_p0_1() {
    let _decay_guard =
        crate::common::EnvVarGuard::set(ai_memory::confidence::decay::ENV_DECAY, "1".to_string());
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("nhi-p0-1-decay-{unique}");

    let mut long_mem = sample_memory(&format!("nhi-long-{unique}"), &ns, "long", "body");
    long_mem.tier = Tier::Long;

    let mut persona_mem = sample_memory(&format!("nhi-persona-{unique}"), &ns, "persona", "body");
    persona_mem.memory_kind = ai_memory::models::MemoryKind::Persona;

    let mut refl_mem = sample_memory(&format!("nhi-refl-{unique}"), &ns, "refl", "body");
    refl_mem.memory_kind = ai_memory::models::MemoryKind::Reflection;

    let mut est_mem = sample_memory(&format!("nhi-est-{unique}"), &ns, "est", "body");
    est_mem.tier = Tier::Short;
    est_mem.metadata = serde_json::json!({
        "agent_id": "ai:sal-test",
        "corroboration": { "status": "established", "distinct_writers": ["a", "b"] }
    });

    let mut short_mem = sample_memory(&format!("nhi-short-{unique}"), &ns, "short", "body");
    short_mem.tier = Tier::Short;

    let mut ids = Vec::new();
    for m in [&long_mem, &persona_mem, &refl_mem, &est_mem, &short_mem] {
        let id = store.store(&ctx, m).await.expect("store memory");
        sqlx::query(
            "UPDATE memories SET created_at = NOW() - INTERVAL '365 days', \
             metadata = $2 WHERE id = $1",
        )
        .bind(&id)
        .bind(&m.metadata)
        .execute(store.pool())
        .await
        .expect("backdate created_at and preserve corroboration metadata");
        ids.push(id);
    }

    store
        .touch_after_recall(&ids)
        .await
        .expect("touch with decay enabled");

    for exempt_id in &ids[..4] {
        let got = store.get(&ctx, exempt_id).await.expect("get exempt row");
        assert!(
            (got.confidence - 1.0).abs() < f64::EPSILON,
            "exempt row {exempt_id} must not decay, got {}",
            got.confidence
        );
        assert_eq!(got.confidence_source, ConfidenceSource::CallerProvided);
        assert!(got.confidence_decayed_at.is_none());
    }

    let decayed_short = store.get(&ctx, &ids[4]).await.expect("get short row");
    assert!(
        decayed_short.confidence < 0.05,
        "365-day-old Short observation must decay, got {}",
        decayed_short.confidence
    );
    assert_eq!(decayed_short.confidence_source, ConfidenceSource::Decayed);
    assert!(decayed_short.confidence_decayed_at.is_some());
}
