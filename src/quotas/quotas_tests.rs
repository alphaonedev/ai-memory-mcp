// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::storage::quotas_sqlite::*;
use rusqlite::Connection;

pub(super) fn fresh_db() -> Connection {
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
    let memory: crate::models::Memory = serde_json::from_value(serde_json::json!({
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
/// DoS) while STILL enforcing the storage-bytes ceiling (anti-flood).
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
