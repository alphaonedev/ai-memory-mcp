// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use rusqlite::params;

use super::quotas_tests::fresh_db;
use super::*;
use crate::storage::quotas_sqlite::*;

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
/// namespace, sorted by (agent_id ASC, namespace ASC).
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
    let conn = super::quotas_tests::fresh_db();
    let err = check_and_record_storage_only_in_transaction(&conn, "ai:auto", GLOBAL_NAMESPACE, 16)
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
    let expected = (3 + 4 + serde_json::to_string(&payload).unwrap().len()) as i64;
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
    let conn = super::quotas_tests::fresh_db();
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
