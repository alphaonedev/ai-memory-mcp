// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::quotas::{quotas_tests,quotas_extra_tests}`
//! (#10749 Phase 3c): SQLite-backed agent quota tests.

use ai_memory::quotas::*;
use ai_memory::storage::quotas_sqlite::*;

use rusqlite::Connection;

fn fresh_db() -> Connection {
    let conn = Connection::open_in_memory().expect("open in-memory");
    // #3877 — the record-stop write gate is fail-CLOSED: every gated write
    // reads `signed_events` via `read_state_sqlite`, so a bare fixture must
    // ship that table or the gate refuses with RecordStopIndeterminate.
    // Self-sufficient under a filtered run (no reliance on cross-test cache).
    conn.execute_batch(include_str!(concat!(
        env!("AI_MEMORY_WORKSPACE_ROOT"),
        "/migrations/sqlite/0020_v07_signed_events.sql"
    )))
    .expect("apply v20 signed_events migration");
    // Apply the K8 substrate via the production migration ladder:
    // v28 creates the legacy single-PK table; v50 migrates it to
    // the compound `(agent_id, namespace)` PK shape #1156 ships.
    // Hand-apply both so unit tests see the v50 shape.
    conn.execute_batch(include_str!(concat!(
        env!("AI_MEMORY_WORKSPACE_ROOT"),
        "/migrations/sqlite/0022_v07_agent_quotas.sql"
    )))
    .expect("apply v28 K8 migration");
    conn.execute_batch(include_str!(concat!(
        env!("AI_MEMORY_WORKSPACE_ROOT"),
        "/migrations/sqlite/0042_v50_per_namespace_quota.sql"
    )))
    .expect("apply v50 per-namespace migration");
    conn
}

// #7561 — the shared batch charge is title + content UTF-8 bytes only.
#[test]
fn memory_charge_bytes_counts_title_and_content_only_7561() {
    let memory: ai_memory::models::Memory = serde_json::from_value(serde_json::json!({
        "id": "m", "tier": "mid", "namespace": "ns", "title": "héllo",
        "content": "abc", "tags": ["a-long-tag-not-charged"], "priority": 5,
        "confidence": 1.0, "source": "t", "access_count": 0,
        "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"
    }))
    .expect("minimal memory");
    // "héllo" is 6 UTF-8 bytes, "abc" is 3.
    assert_eq!(memory_charge_bytes(&memory), 9);
}

// FBL-12 (v1.0.0 pre-ship 3x7) — charge_update_growth charges only the
// positive byte delta of a content-growing update.
#[test]
fn fbl12_charge_update_growth_charges_positive_delta() {
    let conn = fresh_db();
    let charged =
        charge_update_growth(&conn, "agent-g", GLOBAL_NAMESPACE, 100, 250).expect("charge");
    assert_eq!(charged, 150, "delta = new - old");
    let status = get_status(&conn, "agent-g", GLOBAL_NAMESPACE).expect("status");
    assert_eq!(status.current_storage_bytes, 150);
}

// FBL-12 — a shrink / no-op update charges nothing (never a refund,
// never negative credit).
#[test]
fn fbl12_charge_update_growth_noop_on_shrink() {
    let conn = fresh_db();
    let charged =
        charge_update_growth(&conn, "agent-s", GLOBAL_NAMESPACE, 250, 100).expect("charge");
    assert_eq!(charged, 0);
    let status = get_status(&conn, "agent-s", GLOBAL_NAMESPACE).expect("status");
    assert_eq!(status.current_storage_bytes, 0, "no charge on shrink");
}

// FBL-12 — growth past the storage cap is REFUSED (fail-closed) so an
// update cannot bypass max_storage_bytes.
#[test]
fn fbl12_charge_update_growth_refuses_past_cap() {
    let conn = fresh_db();
    // Seed the row then clamp the cap to a tiny value.
    charge_update_growth(&conn, "agent-c", GLOBAL_NAMESPACE, 0, 10).expect("seed");
    conn.execute(
        "UPDATE agent_quotas SET max_storage_bytes = 20
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-c", GLOBAL_NAMESPACE],
    )
    .unwrap();
    // current = 10, growth of 100 → 110 > 20 → refused.
    let err = charge_update_growth(&conn, "agent-c", GLOBAL_NAMESPACE, 0, 100)
        .expect_err("must refuse growth past cap");
    assert!(matches!(err, QuotaCheckError::Quota(_)));
    // The refusal did not mutate the counter.
    let status = get_status(&conn, "agent-c", GLOBAL_NAMESPACE).expect("status");
    assert_eq!(status.current_storage_bytes, 10, "refused charge is atomic");
}

#[test]
fn check_quota_under_limit_returns_ok() {
    let conn = fresh_db();
    assert!(
        check_quota(
            &conn,
            "agent-a",
            GLOBAL_NAMESPACE,
            QuotaOp::Memory { bytes: 100 }
        )
        .is_ok()
    );
}

#[test]
fn check_quota_at_memory_limit_returns_quota_exceeded() {
    let conn = fresh_db();
    // First call inserts the default row.
    check_quota(
        &conn,
        "agent-a",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    conn.execute(
        "UPDATE agent_quotas SET max_memories_per_day = 1
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-a", GLOBAL_NAMESPACE],
    )
    .unwrap();
    record_op(
        &conn,
        "agent-a",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    let err = check_quota(
        &conn,
        "agent-a",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap_err();
    match err {
        QuotaCheckError::Quota(q) => {
            assert_eq!(q.limit, QuotaLimit::MemoriesPerDay);
            assert_eq!(q.max, 1);
            assert_eq!(q.namespace, GLOBAL_NAMESPACE);
        }
        QuotaCheckError::Sql(e) => panic!("expected QuotaError, got SQL: {e}"),
    }
}

#[test]
fn check_quota_storage_bytes_limit_fires() {
    let conn = fresh_db();
    check_quota(
        &conn,
        "agent-b",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    conn.execute(
        "UPDATE agent_quotas SET max_storage_bytes = 100
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-b", GLOBAL_NAMESPACE],
    )
    .unwrap();
    let err = check_quota(
        &conn,
        "agent-b",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 200 },
    )
    .unwrap_err();
    match err {
        QuotaCheckError::Quota(q) => assert_eq!(q.limit, QuotaLimit::StorageBytes),
        QuotaCheckError::Sql(e) => panic!("expected QuotaError, got SQL: {e}"),
    }
}

#[test]
fn check_quota_links_per_day_limit_fires() {
    let conn = fresh_db();
    check_quota(&conn, "agent-c", GLOBAL_NAMESPACE, QuotaOp::Link).unwrap();
    conn.execute(
        "UPDATE agent_quotas SET max_links_per_day = 1, current_links_today = 1
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-c", GLOBAL_NAMESPACE],
    )
    .unwrap();
    let err = check_quota(&conn, "agent-c", GLOBAL_NAMESPACE, QuotaOp::Link).unwrap_err();
    match err {
        QuotaCheckError::Quota(q) => assert_eq!(q.limit, QuotaLimit::LinksPerDay),
        QuotaCheckError::Sql(e) => panic!("expected QuotaError, got SQL: {e}"),
    }
}

#[test]
fn record_op_increments_counters() {
    let conn = fresh_db();
    record_op(
        &conn,
        "agent-d",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 42 },
    )
    .unwrap();
    let s = get_status(&conn, "agent-d", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s.current_memories_today, 1);
    assert_eq!(s.current_storage_bytes, 42);
    record_op(&conn, "agent-d", GLOBAL_NAMESPACE, QuotaOp::Link).unwrap();
    let s2 = get_status(&conn, "agent-d", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s2.current_links_today, 1);
}

#[test]
fn reset_daily_zeros_stale_rows_only() {
    let conn = fresh_db();
    record_op(
        &conn,
        "agent-e",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 10 },
    )
    .unwrap();
    record_op(&conn, "agent-f", GLOBAL_NAMESPACE, QuotaOp::Link).unwrap();
    // Roll agent-e's day_started_at back to yesterday.
    conn.execute(
        "UPDATE agent_quotas SET day_started_at = '2020-01-01T00:00:00+00:00'
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-e", GLOBAL_NAMESPACE],
    )
    .unwrap();
    let n = reset_daily(&conn).unwrap();
    assert_eq!(n, 1, "exactly one stale row should be reset");
    let s_e = get_status(&conn, "agent-e", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s_e.current_memories_today, 0);
    let s_f = get_status(&conn, "agent-f", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(
        s_f.current_links_today, 1,
        "fresh row must not be touched by the daily reset"
    );
    // Storage is lifetime, never reset.
    assert_eq!(s_e.current_storage_bytes, 10);
}

#[test]
fn list_status_returns_all_rows_sorted() {
    let conn = fresh_db();
    record_op(
        &conn,
        "z-agent",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    record_op(
        &conn,
        "a-agent",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    record_op(
        &conn,
        "m-agent",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    let rows = list_status(&conn, None).unwrap();
    let ids: Vec<&str> = rows.iter().map(|r| r.agent_id.as_str()).collect();
    assert_eq!(ids, vec!["a-agent", "m-agent", "z-agent"]);
}

#[test]
fn get_status_auto_inserts_default_row() {
    let conn = fresh_db();
    let s = get_status(&conn, "fresh-agent", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s.max_memories_per_day, DEFAULT_MAX_MEMORIES_PER_DAY);
    assert_eq!(s.max_storage_bytes, DEFAULT_MAX_STORAGE_BYTES);
    assert_eq!(s.max_links_per_day, DEFAULT_MAX_LINKS_PER_DAY);
    assert_eq!(s.current_memories_today, 0);
    assert_eq!(s.namespace, GLOBAL_NAMESPACE);
}

#[test]
fn quota_limit_as_str_returns_expected_canonical_form() {
    assert_eq!(QuotaLimit::MemoriesPerDay.as_str(), "memories_per_day");
    assert_eq!(QuotaLimit::StorageBytes.as_str(), "storage_bytes");
    assert_eq!(QuotaLimit::LinksPerDay.as_str(), "links_per_day");
}

#[test]
fn quota_error_display_format_contract() {
    let err = QuotaError {
        agent_id: "alice".to_string(),
        namespace: "team/policies".to_string(),
        limit: QuotaLimit::StorageBytes,
        current: 1024,
        max: 2048,
    };
    let s = format!("{err}");
    assert!(s.contains("QUOTA_EXCEEDED"));
    assert!(s.contains("alice"));
    assert!(s.contains("team/policies"));
    assert!(s.contains("storage_bytes"));
    assert!(s.contains("current=1024"));
    assert!(s.contains("max=2048"));
    let _: &dyn std::error::Error = &err;
}

#[test]
fn quota_check_error_display_quota_variant_delegates_to_inner() {
    let err = QuotaCheckError::Quota(QuotaError {
        agent_id: "bob".to_string(),
        namespace: GLOBAL_NAMESPACE.to_string(),
        limit: QuotaLimit::MemoriesPerDay,
        current: 99,
        max: 100,
    });
    let s = format!("{err}");
    assert!(s.contains("QUOTA_EXCEEDED"));
    assert!(s.contains("memories_per_day"));
    let _: &dyn std::error::Error = &err;
}

#[test]
fn quota_check_error_display_sql_variant_wraps_substrate_error() {
    let err = QuotaCheckError::Sql(anyhow::anyhow!("boom"));
    let s = format!("{err}");
    assert!(s.contains("quota check substrate error"));
    assert!(s.contains("boom"));
}

#[test]
fn check_and_record_under_limit_increments_counters() {
    let conn = fresh_db();
    check_and_record(
        &conn,
        "agent-cr-a",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 50 },
    )
    .unwrap();
    let s = get_status(&conn, "agent-cr-a", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s.current_memories_today, 1);
    assert_eq!(s.current_storage_bytes, 50);
    check_and_record(&conn, "agent-cr-a", GLOBAL_NAMESPACE, QuotaOp::Link).unwrap();
    let s2 = get_status(&conn, "agent-cr-a", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s2.current_links_today, 1);
}

#[test]
fn check_and_record_at_memories_limit_returns_quota_error_and_rolls_back() {
    let conn = fresh_db();
    check_and_record(
        &conn,
        "agent-cr-b",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    // Tighten the cap so the next write would exceed.
    conn.execute(
        "UPDATE agent_quotas SET max_memories_per_day = 1
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-cr-b", GLOBAL_NAMESPACE],
    )
    .unwrap();
    let err = check_and_record(
        &conn,
        "agent-cr-b",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap_err();
    match err {
        QuotaCheckError::Quota(q) => {
            assert_eq!(q.limit, QuotaLimit::MemoriesPerDay);
        }
        QuotaCheckError::Sql(e) => panic!("expected Quota, got SQL: {e}"),
    }
    // Counter NOT incremented (rollback).
    let s = get_status(&conn, "agent-cr-b", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s.current_memories_today, 1);
}

#[test]
fn check_and_record_storage_limit_returns_quota_error() {
    let conn = fresh_db();
    check_and_record(
        &conn,
        "agent-cr-c",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    conn.execute(
        "UPDATE agent_quotas SET max_storage_bytes = 100
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-cr-c", GLOBAL_NAMESPACE],
    )
    .unwrap();
    let err = check_and_record(
        &conn,
        "agent-cr-c",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 1000 },
    )
    .expect_err("storage cap should fire");
    match err {
        QuotaCheckError::Quota(q) => assert_eq!(q.limit, QuotaLimit::StorageBytes),
        QuotaCheckError::Sql(e) => panic!("expected quota, got SQL: {e}"),
    }
}

/// #1544 — the federation RECEIVE charge (`check_and_record_storage_only`)
/// must NOT consume the per-agent daily WRITE-COUNT (so replication is
/// never 429-capped at `max_memories_per_day`, killing the cross-tenant
/// `DoS`) while STILL enforcing the storage-bytes ceiling (anti-flood).
#[test]
fn storage_only_ignores_daily_count_but_enforces_storage_cap() {
    let conn = fresh_db();
    // Materialise the row, then pin the daily-count cap to 1.
    check_and_record_storage_only(&conn, "fed-author", GLOBAL_NAMESPACE, 10).unwrap();
    conn.execute(
        "UPDATE agent_quotas SET max_memories_per_day = 1, max_storage_bytes = 100000
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["fed-author", GLOBAL_NAMESPACE],
    )
    .unwrap();
    // 50 more storage-only charges all succeed despite the count cap of
    // 1 — replication is never daily-count-capped.
    for _ in 0..50 {
        check_and_record_storage_only(&conn, "fed-author", GLOBAL_NAMESPACE, 10).unwrap();
    }
    let s = get_status(&conn, "fed-author", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(
        s.current_memories_today, 0,
        "storage-only must NEVER charge the daily write-count"
    );
    assert_eq!(s.current_storage_bytes, 510, "51 charges x 10 bytes");

    // The storage ceiling IS still enforced.
    conn.execute(
        "UPDATE agent_quotas SET max_storage_bytes = 515
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["fed-author", GLOBAL_NAMESPACE],
    )
    .unwrap();
    let err = check_and_record_storage_only(&conn, "fed-author", GLOBAL_NAMESPACE, 10)
        .expect_err("storage cap must still fire");
    match err {
        QuotaCheckError::Quota(q) => assert_eq!(q.limit, QuotaLimit::StorageBytes),
        QuotaCheckError::Sql(e) => panic!("expected Quota(StorageBytes), got SQL: {e}"),
    }
    // refund_storage_only decrements only storage (count was never charged).
    refund_storage_only(&conn, "fed-author", GLOBAL_NAMESPACE, 110).unwrap();
    let s2 = get_status(&conn, "fed-author", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s2.current_storage_bytes, 400);
    assert_eq!(s2.current_memories_today, 0);
}

#[test]
fn check_and_record_links_limit_returns_quota_error() {
    let conn = fresh_db();
    check_and_record(&conn, "agent-cr-d", GLOBAL_NAMESPACE, QuotaOp::Link).unwrap();
    conn.execute(
        "UPDATE agent_quotas SET max_links_per_day = 1
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-cr-d", GLOBAL_NAMESPACE],
    )
    .unwrap();
    let err = check_and_record(&conn, "agent-cr-d", GLOBAL_NAMESPACE, QuotaOp::Link)
        .expect_err("links cap should fire");
    match err {
        QuotaCheckError::Quota(q) => assert_eq!(q.limit, QuotaLimit::LinksPerDay),
        QuotaCheckError::Sql(e) => panic!("expected quota, got SQL: {e}"),
    }
}

#[test]
fn check_and_record_day_roll_branch_for_memory_zeros_daily_counters() {
    let conn = fresh_db();
    check_and_record(
        &conn,
        "agent-cr-e",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 10 },
    )
    .unwrap();
    conn.execute(
        "UPDATE agent_quotas SET day_started_at = '2020-01-01T00:00:00+00:00',
            current_memories_today = 999, current_links_today = 7
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-cr-e", GLOBAL_NAMESPACE],
    )
    .unwrap();
    check_and_record(
        &conn,
        "agent-cr-e",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 5 },
    )
    .unwrap();
    let s = get_status(&conn, "agent-cr-e", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s.current_memories_today, 1);
    assert_eq!(s.current_links_today, 0);
    assert_eq!(s.current_storage_bytes, 15);
}

#[test]
fn check_and_record_day_roll_branch_for_link_resets_daily_counters() {
    let conn = fresh_db();
    check_and_record(&conn, "agent-cr-f", GLOBAL_NAMESPACE, QuotaOp::Link).unwrap();
    conn.execute(
        "UPDATE agent_quotas SET day_started_at = '2020-01-01T00:00:00+00:00',
            current_memories_today = 50, current_links_today = 8
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-cr-f", GLOBAL_NAMESPACE],
    )
    .unwrap();
    check_and_record(&conn, "agent-cr-f", GLOBAL_NAMESPACE, QuotaOp::Link).unwrap();
    let s = get_status(&conn, "agent-cr-f", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s.current_memories_today, 0);
    assert_eq!(s.current_links_today, 1);
}

use rusqlite::params;

#[test]
fn refund_op_memory_decrements_counters_saturating_to_zero() {
    let conn = fresh_db();
    check_and_record(
        &conn,
        "agent-rf-a",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 200 },
    )
    .unwrap();
    refund_op(
        &conn,
        "agent-rf-a",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 200 },
    )
    .unwrap();
    let s = get_status(&conn, "agent-rf-a", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s.current_memories_today, 0);
    assert_eq!(s.current_storage_bytes, 0);
    refund_op(
        &conn,
        "agent-rf-a",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 200 },
    )
    .unwrap();
    let s2 = get_status(&conn, "agent-rf-a", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s2.current_memories_today, 0);
    assert_eq!(s2.current_storage_bytes, 0);
}

#[test]
fn refund_op_link_decrements_counter_saturating_to_zero() {
    let conn = fresh_db();
    check_and_record(&conn, "agent-rf-b", GLOBAL_NAMESPACE, QuotaOp::Link).unwrap();
    refund_op(&conn, "agent-rf-b", GLOBAL_NAMESPACE, QuotaOp::Link).unwrap();
    let s = get_status(&conn, "agent-rf-b", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s.current_links_today, 0);
    refund_op(&conn, "agent-rf-b", GLOBAL_NAMESPACE, QuotaOp::Link).unwrap();
    let s2 = get_status(&conn, "agent-rf-b", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s2.current_links_today, 0);
}

#[test]
fn record_op_day_roll_branch_for_memory() {
    let conn = fresh_db();
    record_op(
        &conn,
        "agent-ro-a",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 100 },
    )
    .unwrap();
    conn.execute(
        "UPDATE agent_quotas SET day_started_at = '2020-01-01T00:00:00+00:00',
            current_memories_today = 50, current_links_today = 4
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-ro-a", GLOBAL_NAMESPACE],
    )
    .unwrap();
    record_op(
        &conn,
        "agent-ro-a",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 5 },
    )
    .unwrap();
    let s = get_status(&conn, "agent-ro-a", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s.current_memories_today, 1);
    assert_eq!(s.current_links_today, 0);
    assert_eq!(s.current_storage_bytes, 105);
}

#[test]
fn record_op_day_roll_branch_for_link() {
    let conn = fresh_db();
    record_op(&conn, "agent-ro-b", GLOBAL_NAMESPACE, QuotaOp::Link).unwrap();
    conn.execute(
        "UPDATE agent_quotas SET day_started_at = '2020-01-01T00:00:00+00:00',
            current_memories_today = 7, current_links_today = 9
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-ro-b", GLOBAL_NAMESPACE],
    )
    .unwrap();
    record_op(&conn, "agent-ro-b", GLOBAL_NAMESPACE, QuotaOp::Link).unwrap();
    let s = get_status(&conn, "agent-ro-b", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s.current_memories_today, 0);
    assert_eq!(s.current_links_today, 1);
}

#[test]
fn quota_status_serde_roundtrip_carries_namespace() {
    let conn = fresh_db();
    let s = get_status(&conn, "ser-agent", "team/policies").unwrap();
    let json = serde_json::to_string(&s).unwrap();
    let parsed: QuotaStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.agent_id, "ser-agent");
    assert_eq!(parsed.namespace, "team/policies");
    assert_eq!(parsed.max_memories_per_day, DEFAULT_MAX_MEMORIES_PER_DAY);
}

#[test]
fn check_quota_day_roll_branch_treats_daily_as_zero() {
    let conn = fresh_db();
    check_quota(
        &conn,
        "agent-cq-roll",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    conn.execute(
        "UPDATE agent_quotas SET day_started_at = '2020-01-01T00:00:00+00:00',
            current_memories_today = 99999, current_links_today = 99999
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-cq-roll", GLOBAL_NAMESPACE],
    )
    .unwrap();
    assert!(
        check_quota(
            &conn,
            "agent-cq-roll",
            GLOBAL_NAMESPACE,
            QuotaOp::Memory { bytes: 1 }
        )
        .is_ok()
    );
    assert!(check_quota(&conn, "agent-cq-roll", GLOBAL_NAMESPACE, QuotaOp::Link).is_ok());
}

// ─────────────────────────────────────────────────────────────────
// v0.7.0 #1156 — per-namespace dimension regression tests
// ─────────────────────────────────────────────────────────────────

/// #1156 — quota counters MUST stay isolated across namespaces.
/// An agent that hits their memories/day cap in namespace A still
/// has full headroom in namespace B.
#[test]
fn per_namespace_isolation_memories() {
    let conn = fresh_db();
    // Auto-insert default rows in two namespaces.
    check_and_record(
        &conn,
        "agent-ns",
        "alice/scratch",
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    check_and_record(
        &conn,
        "agent-ns",
        "team/policies",
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    // Tighten ONLY the alice/scratch row.
    conn.execute(
        "UPDATE agent_quotas SET max_memories_per_day = 1
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-ns", "alice/scratch"],
    )
    .unwrap();
    // Second write to alice/scratch trips the cap.
    let err = check_and_record(
        &conn,
        "agent-ns",
        "alice/scratch",
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap_err();
    match err {
        QuotaCheckError::Quota(q) => {
            assert_eq!(q.namespace, "alice/scratch");
            assert_eq!(q.limit, QuotaLimit::MemoriesPerDay);
        }
        QuotaCheckError::Sql(e) => panic!("expected Quota, got SQL: {e}"),
    }
    // But team/policies still has headroom: writes succeed.
    check_and_record(
        &conn,
        "agent-ns",
        "team/policies",
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
}

/// #1156 — storage cap is per-namespace too. Bytes recorded in
/// namespace A do not consume the cap of namespace B.
#[test]
fn per_namespace_isolation_storage_bytes() {
    let conn = fresh_db();
    check_and_record(
        &conn,
        "agent-ns2",
        "alice/scratch",
        QuotaOp::Memory { bytes: 50 },
    )
    .unwrap();
    // Tighten alice/scratch storage cap to 100 bytes.
    conn.execute(
        "UPDATE agent_quotas SET max_storage_bytes = 100
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-ns2", "alice/scratch"],
    )
    .unwrap();
    // A 60-byte write in alice/scratch trips storage cap.
    let err = check_and_record(
        &conn,
        "agent-ns2",
        "alice/scratch",
        QuotaOp::Memory { bytes: 60 },
    )
    .unwrap_err();
    assert!(matches!(err, QuotaCheckError::Quota(q) if q.limit == QuotaLimit::StorageBytes));
    // Same 60-byte write in shared/team-a goes through (independent
    // accounting row, 100 MiB default cap).
    check_and_record(
        &conn,
        "agent-ns2",
        "shared/team-a",
        QuotaOp::Memory { bytes: 60 },
    )
    .unwrap();
}

/// #1156 — per-namespace links/day isolation.
#[test]
fn per_namespace_isolation_links() {
    let conn = fresh_db();
    check_and_record(&conn, "agent-ns3", "alice/scratch", QuotaOp::Link).unwrap();
    conn.execute(
        "UPDATE agent_quotas SET max_links_per_day = 1
         WHERE agent_id = ?1 AND namespace = ?2",
        params!["agent-ns3", "alice/scratch"],
    )
    .unwrap();
    let err = check_and_record(&conn, "agent-ns3", "alice/scratch", QuotaOp::Link)
        .expect_err("links cap on alice/scratch should fire");
    assert!(matches!(err, QuotaCheckError::Quota(q) if q.limit == QuotaLimit::LinksPerDay));
    // Different namespace still has headroom.
    check_and_record(&conn, "agent-ns3", "team/policies", QuotaOp::Link).unwrap();
}

/// #1156 — `get_aggregate_status` sums counters across every
/// namespace row for an agent.
#[test]
fn aggregate_status_sums_across_namespaces() {
    let conn = fresh_db();
    record_op(
        &conn,
        "agent-agg",
        "alice/scratch",
        QuotaOp::Memory { bytes: 100 },
    )
    .unwrap();
    record_op(
        &conn,
        "agent-agg",
        "team/policies",
        QuotaOp::Memory { bytes: 200 },
    )
    .unwrap();
    record_op(&conn, "agent-agg", "alice/scratch", QuotaOp::Link).unwrap();
    record_op(&conn, "agent-agg", "team/policies", QuotaOp::Link).unwrap();
    record_op(&conn, "agent-agg", "team/policies", QuotaOp::Link).unwrap();

    let agg = get_aggregate_status(&conn, "agent-agg").unwrap();
    assert_eq!(agg.agent_id, "agent-agg");
    assert_eq!(agg.namespace, GLOBAL_NAMESPACE);
    // Two memory ops in two namespaces.
    assert_eq!(agg.current_memories_today, 2);
    // 100 + 200 bytes.
    assert_eq!(agg.current_storage_bytes, 300);
    // 1 + 2 links.
    assert_eq!(agg.current_links_today, 3);
}

/// #1156 — `list_status(None)` returns every row across every
/// namespace, sorted by (`agent_id` ASC, `namespace` ASC).
#[test]
fn list_status_returns_per_namespace_rows_sorted() {
    let conn = fresh_db();
    record_op(&conn, "agent-ls", "z-ns", QuotaOp::Memory { bytes: 1 }).unwrap();
    record_op(&conn, "agent-ls", "a-ns", QuotaOp::Memory { bytes: 1 }).unwrap();
    let rows = list_status(&conn, None).unwrap();
    // Should have 2 rows, both for agent-ls.
    let agent_ls_rows: Vec<&QuotaStatus> =
        rows.iter().filter(|r| r.agent_id == "agent-ls").collect();
    assert_eq!(agent_ls_rows.len(), 2);
    // Namespaces are sorted ascending: a-ns before z-ns.
    assert_eq!(agent_ls_rows[0].namespace, "a-ns");
    assert_eq!(agent_ls_rows[1].namespace, "z-ns");
}

/// #1156 — `list_status(Some(ns))` filters down to one namespace.
#[test]
fn list_status_namespace_filter() {
    let conn = fresh_db();
    record_op(
        &conn,
        "agent-lf",
        "team/policies",
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    record_op(
        &conn,
        "agent-lf",
        "alice/scratch",
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    record_op(
        &conn,
        "other-agent",
        "team/policies",
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    let rows = list_status(&conn, Some("team/policies")).unwrap();
    for r in &rows {
        assert_eq!(r.namespace, "team/policies");
    }
    // Two agents wrote in team/policies — both must appear.
    let agent_ids: std::collections::HashSet<&str> =
        rows.iter().map(|r| r.agent_id.as_str()).collect();
    assert!(agent_ids.contains("agent-lf"));
    assert!(agent_ids.contains("other-agent"));
}

/// #1156 — sentinel namespace `_global` is the backwards-compat
/// landing zone. Pre-v50 callers (who pass `_global`) see the
/// historically-shaped accounting row.
#[test]
fn global_sentinel_is_backwards_compat_landing_zone() {
    let conn = fresh_db();
    record_op(
        &conn,
        "agent-bc",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 42 },
    )
    .unwrap();
    let s = get_status(&conn, "agent-bc", GLOBAL_NAMESPACE).unwrap();
    assert_eq!(s.namespace, GLOBAL_NAMESPACE);
    assert_eq!(s.current_memories_today, 1);
    assert_eq!(s.current_storage_bytes, 42);
}

/// #1256 (LOW, 2026-05-25) — regression: a synthetic `i64::MAX`
/// storage-bytes input must NOT wrap to a negative under
/// unchecked `+` and bypass the `> max_storage_bytes` cap check.
/// Pre-#1256 `row.current_storage_bytes + bytes` was a plain `+`;
/// with `current_storage_bytes = 1` and `bytes = i64::MAX`,
/// the sum overflows to `i64::MIN` (a large negative number),
/// which is `< max_storage_bytes` (any positive integer), so the
/// cap check incorrectly passed and the quota system silently
/// accepted the over-cap write.
///
/// With `saturating_add` the sum clamps at `i64::MAX`, which is
/// unambiguously `>` the bounded `max_storage_bytes` ceiling
/// (defaults to 100 MB) so the cap check refuses the write.
#[test]
fn issue_1256_i64_max_input_does_not_wrap_under_saturating_add() {
    let conn = fresh_db();
    // Bootstrap: store a small memory under one agent so the row
    // exists with sane defaults. The default
    // `max_storage_bytes` = 100 MB is fine — `i64::MAX` is way
    // above that.
    check_quota(
        &conn,
        "agent-1256",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 1 },
    )
    .expect("seed call must pass");
    record_op(
        &conn,
        "agent-1256",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();

    // Adversarial input: `bytes = i64::MAX`. Pre-#1256 the
    // unchecked `+` overflows the i64 cap to a negative,
    // bypassing the comparison. Post-#1256 `saturating_add`
    // clamps at i64::MAX > max_storage_bytes so the check refuses.
    let err = check_quota(
        &conn,
        "agent-1256",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: i64::MAX },
    )
    .expect_err("i64::MAX bytes input MUST be refused (post-#1256 saturating_add)");
    match err {
        QuotaCheckError::Quota(q) => {
            assert_eq!(
                q.limit,
                QuotaLimit::StorageBytes,
                "#1256: the storage-bytes cap must fire on the saturated sum, \
                 not any other limit"
            );
            assert_eq!(q.agent_id, "agent-1256");
        }
        QuotaCheckError::Sql(e) => {
            panic!("#1256: expected QuotaError::StorageBytes, got SQL: {e}")
        }
    }

    // Repeat for the atomic `check_and_record` arm — same i64::MAX
    // input, same saturating-add safety net.
    let err = check_and_record(
        &conn,
        "agent-1256-atomic",
        GLOBAL_NAMESPACE,
        QuotaOp::Memory { bytes: i64::MAX },
    )
    .expect_err("check_and_record must also refuse i64::MAX bytes (post-#1256)");
    match err {
        QuotaCheckError::Quota(q) => {
            assert_eq!(q.limit, QuotaLimit::StorageBytes);
        }
        QuotaCheckError::Sql(e) => panic!("#1256: expected QuotaError, got SQL: {e}"),
    }
}

#[test]
fn storage_only_in_tx_refuses_autocommit_and_helpers_match_defaults() {
    let conn = fresh_db();
    let err = check_and_record_storage_only_in_transaction_for_test(
        &conn,
        "ai:auto",
        GLOBAL_NAMESPACE,
        16,
    )
    .expect_err("autocommit must be refused");
    assert!(
        matches!(err, QuotaCheckError::Sql(e) if e.to_string().contains("requires a transaction"))
    );

    let defaults = QuotaDefaults::default();
    assert_eq!(defaults.max_memories_per_day, DEFAULT_MAX_MEMORIES_PER_DAY);
    assert_eq!(defaults.max_storage_bytes, DEFAULT_MAX_STORAGE_BYTES);
    assert_eq!(defaults.max_links_per_day, DEFAULT_MAX_LINKS_PER_DAY);
    assert_eq!(
        quota_defaults().max_memories_per_day,
        defaults.max_memories_per_day
    );

    let payload = serde_json::json!({"k": "v"});
    let expected = i64::try_from(3 + 4 + serde_json::to_string(&payload).unwrap().len()).unwrap();
    assert_eq!(
        coordination_payload_bytes(&["abc", "defg"], &[&payload]),
        expected
    );

    let raw_status = serde_json::json!({
        "agent_id": "ai:s",
        "max_memories_per_day": 10,
        "max_storage_bytes": 100,
        "max_links_per_day": 20,
        "current_memories_today": 1,
        "current_storage_bytes": 5,
        "current_links_today": 2,
        "day_started_at": "2026-01-01T00:00:00Z",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z"
    });
    let parsed: QuotaStatus = serde_json::from_value(raw_status).expect("deserialize");
    assert_eq!(parsed.namespace, GLOBAL_NAMESPACE);
}

#[test]
fn notify_charge_refunds_aggregate_on_namespace_refusal_and_batch_respects_ceilings() {
    let conn = fresh_db();
    check_and_record_notify(&conn, "ai:sender", "inbox/a", 40).expect("notify ok");
    let agg = get_status(&conn, "ai:sender", NOTIFY_AGGREGATE_NAMESPACE).expect("agg row");
    assert_eq!(agg.current_memories_today, 1);
    refund_notify(&conn, "ai:sender", "inbox/a", 40).expect("refund notify");
    let agg_after = get_status(&conn, "ai:sender", NOTIFY_AGGREGATE_NAMESPACE).expect("agg row");
    assert_eq!(agg_after.current_memories_today, 0);

    // Force tight cap on inbox/b so second charge fails and refunds aggregate.
    conn.execute(
        "INSERT INTO agent_quotas (agent_id, namespace, max_memories_per_day, max_storage_bytes, max_links_per_day, current_memories_today, current_storage_bytes, current_links_today, day_started_at, created_at, updated_at)
         VALUES ('ai:sender', 'inbox/b', 0, 1000, 10, 0, 0, 0, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
        [],
    )
    .unwrap();
    let err = check_and_record_notify(&conn, "ai:sender", "inbox/b", 10)
        .expect_err("inbox/b cap must refuse");
    assert!(matches!(err, QuotaCheckError::Quota(q) if q.limit == QuotaLimit::MemoriesPerDay));
    let agg_rolled = get_status(&conn, "ai:sender", NOTIFY_AGGREGATE_NAMESPACE).expect("agg row");
    assert_eq!(agg_rolled.current_memories_today, 0);

    // record_memory_batch_in_tx: day-rolled, ceiling refusals, and record-only bypass.
    conn.execute(
        "INSERT INTO agent_quotas (agent_id, namespace, max_memories_per_day, max_storage_bytes, max_links_per_day, current_memories_today, current_storage_bytes, current_links_today, day_started_at, created_at, updated_at)
         VALUES ('ai:batch', 'ns-b', 5, 100, 10, 4, 20, 3, '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z')",
        [],
    )
    .unwrap();
    record_memory_batch_in_tx(&conn, "ai:batch", "ns-b", 2, 30, true).expect("day-rolled batch");
    let after_roll = get_status(&conn, "ai:batch", "ns-b").unwrap();
    assert_eq!(after_roll.current_memories_today, 2);
    assert_eq!(after_roll.current_links_today, 0);
    assert_eq!(after_roll.current_storage_bytes, 50);

    let mem_err = record_memory_batch_in_tx(&conn, "ai:batch", "ns-b", 10, 1, true)
        .expect_err("memories cap");
    assert!(matches!(mem_err, QuotaCheckError::Quota(q) if q.limit == QuotaLimit::MemoriesPerDay));

    let byte_err = record_memory_batch_in_tx(&conn, "ai:batch", "ns-b", 1, 500, true)
        .expect_err("storage cap");
    assert!(matches!(byte_err, QuotaCheckError::Quota(q) if q.limit == QuotaLimit::StorageBytes));

    record_memory_batch_in_tx(&conn, "ai:batch", "ns-b", 10, 500, false)
        .expect("admin record-only bypass");
    let bypassed = get_status(&conn, "ai:batch", "ns-b").unwrap();
    assert_eq!(bypassed.current_memories_today, 12);
    assert_eq!(bypassed.current_storage_bytes, 550);
}
