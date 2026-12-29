// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

// ------------------------------------------------------------------
// v0.7 J1 — AGE detection unit + live tests.
//
// The pool-less unit tests here only exercise the static surface
// (default tag, accessor wiring through the type) so they can run
// on any host. The live AGE probe runs iff `AI_MEMORY_TEST_AGE_URL`
// is set; otherwise it skips cleanly. CI configures the env var
// for the AGE-postgres job (see Track J5 plan).
// ------------------------------------------------------------------

pub(super) fn age_url() -> Option<String> {
    std::env::var("AI_MEMORY_TEST_AGE_URL").ok()
}

pub(super) fn age_kg_url() -> Option<String> {
    std::env::var("AI_MEMORY_TEST_AGE_URL").ok()
}

// ------------------------------------------------------------------
// Live-Postgres integration tests.
//
// Run iff AI_MEMORY_TEST_POSTGRES_URL is set; otherwise they skip
// cleanly so the default `cargo test` flow stays offline.
//
// Quick-start:
//   docker compose -f packaging/docker-compose.postgres.yml up -d
//   export AI_MEMORY_TEST_POSTGRES_URL=postgres://ai_memory:ai_memory_test@localhost:5433/ai_memory_test
//   cargo test --features sal-postgres store::postgres -- --nocapture
// ------------------------------------------------------------------

pub(super) fn postgres_url() -> Option<String> {
    std::env::var("AI_MEMORY_TEST_POSTGRES_URL").ok()
}

pub(super) fn sample_memory(id: &str, ns: &str, title: &str, content: &str) -> Memory {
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
        memory_kind: ai_memory_core::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: ai_memory_core::models::LifecycleState::Open,
        cid: None,
        valid_from: None,
        valid_until: None,
        authority_origin: ai_memory_core::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

/// Helper: assert a named relation (table or view) exists.
pub(super) async fn assert_relation_exists(pool: &PgPool, relname: &str) {
    let exists: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM pg_class WHERE relname = $1 AND relkind IN ('r','v')")
            .bind(relname)
            .fetch_optional(pool)
            .await
            .expect("query pg_class");
    assert!(exists.is_some(), "expected relation {relname} to exist");
}

/// Helper: assert a named index exists.
pub(super) async fn assert_index_exists(pool: &PgPool, indexname: &str) {
    let exists: Option<String> =
        sqlx::query_scalar("SELECT indexname FROM pg_indexes WHERE indexname = $1")
            .bind(indexname)
            .fetch_optional(pool)
            .await
            .expect("query pg_indexes");
    assert!(exists.is_some(), "expected index {indexname} to exist");
}

/// Helper: assert a column on a table exists.
pub(super) async fn assert_column_exists(pool: &PgPool, table: &str, column: &str) {
    let exists: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM information_schema.columns
         WHERE table_name = $1 AND column_name = $2",
    )
    .bind(table)
    .bind(column)
    .fetch_optional(pool)
    .await
    .expect("query information_schema");
    assert!(
        exists.is_some(),
        "expected column {table}.{column} to exist"
    );
}

// ------------------------------------------------------------------
// F-A2A1.2 (#700) — live-PG governance enforcement tests.
//
// These pin the postgres adapter's `enforce_governance_action` end-
// to-end against a real schema: seed a namespace standard with a
// governance policy, walk inheritance through deep children, and
// assert the per-level decision matches the SQLite reference.
// Skipped when `AI_MEMORY_TEST_POSTGRES_URL` is unset (matches the
// discipline of the existing live tests above).
//
// Mapping to the failing A2A scenarios:
// - `live_governance_allow_owner_at_leaf`           — S53 phase B (owner write 201)
// - `live_governance_deny_non_owner_inherited`      — S53/S60/S80 (intruder 403)
// - `live_governance_pending_on_approve_level`      — S34 (write goes pending)
// - `live_governance_inheritance_cap_at_five`       — depth-cap spec pin
// ------------------------------------------------------------------

/// #4468 — the active `PermissionsMode` is process-global and other lib
/// tests flip it under [`crate::config::lock_permissions_mode_for_test`];
/// these live cells set `Enforce` WITHOUT that lock, so under multiple test
/// threads another cell's `Advisory` window turned the expected
/// Deny/Pending decisions into `Allow`. Take the same gate, THEN set
/// `Enforce`, and hold the guard for the whole cell.
pub(super) fn enforce_mode_serialised() -> std::sync::MutexGuard<'static, ()> {
    let guard = ai_memory_security::config::lock_permissions_mode_for_test();
    ai_memory_security::config::override_active_permissions_mode_for_test(
        ai_memory_security::config::PermissionsMode::Enforce,
    );
    guard
}

/// Seed a namespace standard memory and register it via
/// `namespace_meta`. Returns the standard_id. Owner is the
/// metadata.agent_id stamped on the standard memory.
pub(super) async fn seed_governance_standard(
    pool: &sqlx::PgPool,
    namespace: &str,
    owner: &str,
    policy_json: serde_json::Value,
) -> String {
    let standard_id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now();
    let metadata = serde_json::json!({
        "agent_id": owner,
        "governance": policy_json,
    });
    // v0.9.0 G8 (#1825) — the seeded standard is a genesis row, so it
    // stamps its own content-id from the seeded identity fields (kind is
    // the DB DEFAULT 'observation'; content is the literal 'standard').
    let standard_cid = ai_memory_security::identity::cid::stamp_cid(
        owner,
        namespace,
        &format!("standard:{namespace}"),
        ai_memory_core::models::MemoryKind::Observation.as_str(),
        &now.to_rfc3339(),
        "standard",
    );
    sqlx::query(
        "INSERT INTO memories (
            id, tier, namespace, title, content, tags, priority, confidence,
            source, access_count, created_at, updated_at, metadata,
            cid, cid_genesis
        ) VALUES ($1, 'long', $2, $3, 'standard', '[]'::jsonb, 5, 1.0,
                  'test', 0, $4, $4, $5, $6, $7)",
    )
    .bind(&standard_id)
    .bind(namespace)
    .bind(format!("standard:{namespace}"))
    .bind(now)
    .bind(&metadata)
    .bind(&standard_cid.cid)
    .bind(&standard_cid.genesis)
    .execute(pool)
    .await
    .expect("seed standard memory");

    sqlx::query(
        "INSERT INTO namespace_meta (namespace, standard_id, parent_namespace) \
         VALUES ($1, $2, NULL) \
         ON CONFLICT (namespace) DO UPDATE SET standard_id = EXCLUDED.standard_id",
    )
    .bind(namespace)
    .bind(&standard_id)
    .execute(pool)
    .await
    .expect("seed namespace_meta");

    standard_id
}

pub(super) async fn cleanup_governance_ns(pool: &sqlx::PgPool, namespace: &str) {
    let _ = sqlx::query("DELETE FROM pending_actions WHERE namespace LIKE $1")
        .bind(format!("{namespace}%"))
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM namespace_meta WHERE namespace LIKE $1")
        .bind(format!("{namespace}%"))
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM memories WHERE namespace LIKE $1")
        .bind(format!("{namespace}%"))
        .execute(pool)
        .await;
}

// ---------------------------------------------------------------------
// FX-C2 (ARCH-2 followup) — `get_links_for_anchor` parity coverage.
//
// Mirror of the SQLite-side tests in `src/store/sqlite.rs`. Pins
// the per-anchor probe's wire shape across both backends: inbound +
// outbound edges in one call, empty vec for unlinked anchors,
// attest_level + temporal-validity columns round-trip via the
// sqlx projection. Skips cleanly when AI_MEMORY_TEST_POSTGRES_URL
// is unset so the default `cargo test` flow stays offline.
// ---------------------------------------------------------------------

pub(super) async fn fxc2_seed_two_memories(store: &PostgresStore, ns: &str) -> (String, String) {
    let ctx = CallerContext::for_agent("ai:sal-test");
    let a_id = format!("fxc2-a-{}", uuid::Uuid::new_v4());
    let b_id = format!("fxc2-b-{}", uuid::Uuid::new_v4());
    let a = sample_memory(&a_id, ns, "fxc2-anchor", "anchor content here");
    let b = sample_memory(&b_id, ns, "fxc2-target", "target content here");
    store.store(&ctx, &a).await.expect("store anchor");
    store.store(&ctx, &b).await.expect("store target");
    (a_id, b_id)
}
