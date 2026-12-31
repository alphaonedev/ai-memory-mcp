// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::cost::mod` (#10749 Phase 3c security test-ref reduction):
//! SQLite-backed token cost counter and isolated metrics refresh tests.

use ai_memory::cost::{
    CostMetricsSummary, LlmSpendAttribution, MIGRATION_V93_SQLITE, SCOPE_LINEAGE, SCOPE_NAMESPACE,
    all_namespace_rollups, attach_llm_spend_attribution, clamp_tokens_for_test,
    lineage_nodes_rollup, namespace_rollup, publish_metrics_into, refresh_metrics_into,
    refresh_metrics_sqlite,
};
use ai_memory::models::Memory;
use rusqlite::{Connection, params};
use std::collections::BTreeSet;

fn open() -> Connection {
    let conn = Connection::open_in_memory().expect("open in-memory db");
    conn.execute_batch(MIGRATION_V93_SQLITE)
        .expect("create counter table");
    conn
}

fn mem(id: &str, ns: &str, content: &str) -> Memory {
    Memory {
        id: id.to_string(),
        namespace: ns.to_string(),
        content: content.to_string(),
        ..Memory::default()
    }
}

fn node_written(conn: &Connection, id: &str) -> i64 {
    conn.query_row(
        "SELECT tokens_written FROM token_cost_counters \
         WHERE scope_kind = ?1 AND scope_key = ?2",
        params![SCOPE_LINEAGE, id],
        |r| r.get(0),
    )
    .unwrap_or(0)
}

#[test]
fn write_increments_namespace_and_lineage_node() {
    let conn = open();
    let m = mem("id-1", "team-a", "hello world this is content");
    let tokens = clamp_tokens_for_test(ai_memory::storage::count_memory_tokens(&m));
    assert!(tokens > 0);
    ai_memory::storage::cost_sqlite::record_write_sqlite(&conn, &m, "id-1");

    let ns = namespace_rollup(&conn, "team-a").unwrap().unwrap();
    assert_eq!(ns.tokens_written, tokens);
    assert_eq!(ns.write_events, 1);
    assert_eq!(ns.tokens_recalled, 0);

    // The lineage node accrues its own tokens (self-rooted at write).
    assert_eq!(node_written(&conn, "id-1"), tokens);
}

#[test]
fn repeated_writes_accumulate_exactly() {
    let conn = open();
    let m = mem("id-1", "team-a", "content body here");
    let tokens = clamp_tokens_for_test(ai_memory::storage::count_memory_tokens(&m));
    for _ in 0..100 {
        ai_memory::storage::cost_sqlite::record_write_sqlite(&conn, &m, "id-1");
    }
    let ns = namespace_rollup(&conn, "team-a").unwrap().unwrap();
    assert_eq!(ns.write_events, 100);
    assert_eq!(ns.tokens_written, tokens.saturating_mul(100));
}

#[test]
fn recall_aggregates_per_scope() {
    let conn = open();
    let a = mem("a", "team-a", "alpha content");
    let b = mem("b", "team-a", "bravo content longer text");
    let ta = clamp_tokens_for_test(ai_memory::storage::count_memory_tokens(&a));
    let tb = clamp_tokens_for_test(ai_memory::storage::count_memory_tokens(&b));
    ai_memory::storage::cost_sqlite::record_recall_sqlite(&conn, &[(a, 0.9), (b, 0.8)]);

    let ns = namespace_rollup(&conn, "team-a").unwrap().unwrap();
    // Two results, one namespace: one aggregated row, two events.
    assert_eq!(ns.recall_events, 2);
    assert_eq!(ns.tokens_recalled, ta.saturating_add(tb));
    assert_eq!(ns.tokens_written, 0);
}

#[test]
fn all_namespace_rollups_orders_by_spend() {
    let conn = open();
    ai_memory::storage::cost_sqlite::record_write_sqlite(&conn, &mem("s", "small", "hi"), "s");
    for _ in 0..50 {
        ai_memory::storage::cost_sqlite::record_write_sqlite(
            &conn,
            &mem("b", "big", "a much longer content body"),
            "b",
        );
    }
    let rollups = all_namespace_rollups(&conn).unwrap();
    assert_eq!(rollups.len(), 2);
    // Most-expensive namespace first.
    assert_eq!(rollups[0].scope_key, "big");
    assert!(rollups[0].tokens_written > rollups[1].tokens_written);
}

#[test]
fn negative_counter_is_rejected_by_check() {
    // The CHECK constraints keep an out-of-band writer from planting a
    // negative counter (advisory data-integrity floor).
    let conn = open();
    let bad = conn.execute(
        "INSERT INTO token_cost_counters \
         (scope_kind, scope_key, tokens_written, updated_at) VALUES (?1, ?2, -1, 'now')",
        params![SCOPE_NAMESPACE, "x"],
    );
    assert!(
        bad.is_err(),
        "negative tokens_written must violate the CHECK"
    );
    // And an unknown scope kind is rejected too.
    let bad_kind = conn.execute(
        "INSERT INTO token_cost_counters \
         (scope_kind, scope_key, updated_at) VALUES ('bogus', 'x', 'now')",
        [],
    );
    assert!(
        bad_kind.is_err(),
        "unknown scope_kind must violate the CHECK"
    );
}

#[test]
fn best_effort_never_panics_without_table() {
    // A connection with NO counter table must silently no-op, never
    // panic — advisory metering can never break a write.
    let conn = Connection::open_in_memory().unwrap();
    let m = mem("id-1", "team-a", "content");
    ai_memory::storage::cost_sqlite::record_write_sqlite(&conn, &m, "id-1");
    ai_memory::storage::cost_sqlite::record_recall_sqlite(&conn, &[(m, 0.5)]);
}

#[test]
fn isolated_metrics_refresh_publish_and_error_retention() {
    let m = ai_memory::metrics::Metrics::try_new_for_test().expect("isolated metrics");
    let conn = ai_memory::storage::open(std::path::Path::new(":memory:")).expect("open");
    let mut metadata = serde_json::json!({"agent_id": "ai:alice", "scope": "collective"});
    assert!(attach_llm_spend_attribution(
        &mut metadata,
        &LlmSpendAttribution {
            model: Some("claude-sonnet-4-6".to_string()),
            estimated_usd_micros: Some(42_000),
        }
    ));
    let mut row = mem("pm-1", "team/prom", "prometheus scalar gauge test body");
    row.metadata = metadata;
    row.created_at = "2026-02-01T00:00:00+00:00".to_string();
    row.updated_at = "2026-02-01T00:00:00+00:00".to_string();
    ai_memory::storage::insert(&conn, &row).expect("insert");

    let summary = refresh_metrics_into(&m, &conn, 1_700_000_000).expect("refresh ok");
    assert!(summary.tokens_total > 0);
    assert!(summary.rows_total >= 2);
    assert_eq!(summary.namespaces_total, 1);
    assert_eq!(summary.estimated_usd_micros_total, 42_000);
    assert_eq!(m.cost_tokens_total.get(), summary.tokens_total);
    assert_eq!(m.cost_rows_total.get(), summary.rows_total);
    assert_eq!(m.cost_namespaces_total.get(), 1);
    assert_eq!(m.cost_estimated_usd_micros_total.get(), 42_000);
    assert_eq!(m.cost_gauge_refreshed_at.get(), 1_700_000_000);

    // Failed refresh against table-less connection retains prior values
    let empty_conn = ai_memory::storage::open(std::path::Path::new(":memory:")).expect("empty");
    empty_conn
        .execute_batch("DROP TABLE token_cost_counters;")
        .expect("drop counter table");
    assert_eq!(refresh_metrics_into(&m, &empty_conn, 1_700_000_999), None);
    assert_eq!(m.cost_estimated_usd_micros_total.get(), 42_000);
    assert_eq!(m.cost_gauge_refreshed_at.get(), 1_700_000_000);

    // Explicit publish_metrics_into sets all 6 gauges in lockstep
    let synthetic = CostMetricsSummary {
        tokens_total: 1000,
        rows_total: 4,
        namespaces_total: 2,
        advisory_micro_usd_total: 10_000,
        estimated_usd_micros_total: 99_000,
    };
    publish_metrics_into(&m, &synthetic, 1_700_001_000);
    assert_eq!(m.cost_tokens_total.get(), 1000);
    assert_eq!(m.cost_advisory_micro_usd_total.get(), 10_000);
    assert_eq!(m.cost_gauge_refreshed_at.get(), 1_700_001_000);
}

#[test]
fn sqlite_rollups_cover_ledger_recall_attribution_empty_lineage_and_missing_tables() {
    // 1. Counter-only DB (missing `memories` and `recall_observations`) exercises
    //    non-fatal derive_* fallback paths, and dropping `token_cost_counters`
    //    exercises the refresh_metrics_sqlite error path.
    let counter_only = open();
    let empty_ids = BTreeSet::new();
    let some_ids: BTreeSet<String> = ["m1".to_string()].into_iter().collect();
    assert!(
        namespace_rollup(&counter_only, "ns")
            .expect("namespace_rollup fallback")
            .is_none()
    );
    assert!(matches!(
        all_namespace_rollups(&counter_only)
            .expect("all_namespace_rollups fallback")
            .as_slice(),
        []
    ));
    let fallback_lin =
        lineage_nodes_rollup(&counter_only, "m1", &some_ids).expect("lineage fallback");
    assert_eq!(fallback_lin.tokens_total(), 0);
    assert_eq!(fallback_lin.model, None);
    assert_eq!(fallback_lin.estimated_usd_micros, None);
    counter_only
        .execute_batch("DROP TABLE token_cost_counters;")
        .expect("drop counter table");
    assert!(refresh_metrics_sqlite(&counter_only, 1_700_000_000).is_none());

    // 2. Populated schema exercising recall-only namespace, attribution-only namespace,
    //    tiebreak sorting, lineage empty/non-empty closure, and summarize_sqlite.
    let conn = open();
    conn.execute_batch(
        "CREATE TABLE memories (
            id TEXT PRIMARY KEY,
            namespace TEXT NOT NULL,
            content TEXT NOT NULL,
            metadata TEXT NOT NULL
         );
         CREATE TABLE recall_observations (
            memory_id TEXT NOT NULL
         );",
    )
    .expect("create cost test schema");

    conn.execute(
        "INSERT INTO memories (id, namespace, content, metadata) VALUES (?1, ?2, ?3, ?4)",
        params![
            "m-recall-only",
            "ns/recall-only",
            "hello world token content",
            r#"{"cost_attribution":{"model":"claude","estimated_usd_micros":420}}"#
        ],
    )
    .expect("insert recall-only memory");
    conn.execute(
        "INSERT INTO recall_observations (memory_id) VALUES (?1)",
        params!["m-recall-only"],
    )
    .expect("insert recall observation");
    conn.execute(
        "INSERT INTO memories (id, namespace, content, metadata) VALUES (?1, ?2, ?3, ?4)",
        params![
            "m-attr-only",
            "ns/attr-only",
            "other content",
            r#"{"cost_attribution":{"model":"gemini","estimated_usd_micros":99}}"#
        ],
    )
    .expect("insert attr-only memory");
    conn.execute(
        "INSERT INTO token_cost_counters (scope_kind, scope_key, tokens_written, tokens_recalled, write_events, recall_events, updated_at) \
         VALUES ('namespace', 'ns/b-tie', 10, 0, 1, 0, ''), ('namespace', 'ns/a-tie', 10, 0, 1, 0, ''), ('lineage', 'm-recall-only', 5, 0, 1, 0, '')",
        [],
    )
    .expect("insert counters");

    // Namespace rollup without stored counter row derives from ledger + attribution.
    let r_only = namespace_rollup(&conn, "ns/recall-only")
        .expect("namespace_rollup")
        .expect("some rollup");
    assert_eq!(r_only.tokens_written, 0);
    assert!(r_only.tokens_recalled > 0);
    assert_eq!(r_only.recall_events, 1);
    assert_eq!(r_only.model.as_deref(), Some("claude"));
    assert_eq!(r_only.estimated_usd_micros, Some(420));

    // Absent namespace with no recall or attribution returns None.
    assert!(
        namespace_rollup(&conn, "ns/ghost")
            .expect("ghost")
            .is_none()
    );

    // all_namespace_rollups merges recall-only + attr-only + tie-breaks by scope_key.
    let all = all_namespace_rollups(&conn).expect("all_namespace_rollups");
    assert_eq!(all.len(), 4);
    let tie_keys: Vec<&str> = all
        .iter()
        .filter(|r| r.tokens_total() == 10)
        .map(|r| r.scope_key.as_str())
        .collect();
    assert_eq!(tie_keys, vec!["ns/a-tie", "ns/b-tie"]);
    assert!(
        all.iter()
            .any(|r| r.scope_key == "ns/attr-only" && r.estimated_usd_micros == Some(99))
    );

    // lineage_nodes_rollup with empty set returns zeroed rollup; non-empty merges recall+attr.
    let empty_lin =
        lineage_nodes_rollup(&conn, "m-recall-only", &empty_ids).expect("empty lineage rollup");
    assert_eq!(empty_lin.tokens_total(), 0);
    let lin_ids: BTreeSet<String> = ["m-recall-only".to_string()].into_iter().collect();
    let lin = lineage_nodes_rollup(&conn, "m-recall-only", &lin_ids).expect("lineage rollup");
    assert_eq!(lin.tokens_written, 5);
    assert!(lin.tokens_recalled > 0);
    assert_eq!(lin.estimated_usd_micros, Some(420));

    // summarize_sqlite + refresh_metrics_sqlite succeed on populated schema.
    assert!(refresh_metrics_sqlite(&conn, 1_700_000_000).is_some());
}
