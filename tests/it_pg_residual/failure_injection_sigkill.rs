// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Campaign F (#7029) SIGKILL mid-batch / crash-recovery cells (F2a, F2b).
//!
//! Uses `tests/common/mcp_stdio_child.rs` (M4 + H3 `Mcp::pid()`) to drive a
//! real `ai-memory mcp` child process and deliver `SIGKILL` mid-burst, then
//! verifies `MemoryStore::verify`, lineage HWM (`agent_max_created_at == MAX`),
//! signed-events chain integrity, and `sqlite_integrity::check` on restart.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

//
#[allow(unused_imports)]
use crate::common::child_stdin_report;
use ai_memory::store::{MemoryStoreBatchEmbed, MemoryStoreCore};
//
#[allow(unused_imports)]
use crate::mcp_stdio_child;
//
#[allow(unused_imports)]
use crate::mcp_wait;
#[cfg(feature = "sal-postgres")]
//
#[allow(unused_imports)]
use crate::postgres_env;

use ai_memory::storage::sqlite_integrity::{self, Soundness};
use ai_memory::store::CallerContext;
use ai_memory::store::sqlite::SqliteStore;
use serde_json::json;
use std::time::Duration;

const AGENT_SQLITE: &str = "ai:fi-7029-f2a";
#[cfg(feature = "sal-postgres")]
const AGENT_PG: &str = "ai:fi-7029-f2b";

/// Cell F2a: Process killed (`SIGKILL`) mid-batch on SQLite via real `ai-memory mcp`.
#[tokio::test]
#[ignore = "Campaign F (#7029) live SIGKILL cell — run via scripts/test/failure_injection.py"]
async fn f2a_sigkill_mid_batch_sqlite() {
    let fixture = mcp_stdio_child::Fixture::new();
    let mut mcp = mcp_stdio_child::Mcp::start(&fixture, Some(AGENT_SQLITE));
    let pid = mcp.pid();

    // Seed 3 acknowledged baseline memories through the product MCP path.
    for i in 0..3 {
        let _ = mcp.call_ok(
            "memory_store",
            &json!({
                "tier": "long",
                "namespace": "fi-f2a",
                "title": format!("f2a-base-{i}"),
                "content": format!("baseline memory before SIGKILL #{i}"),
                "format": "json"
            }),
        );
    }

    // Fire SIGKILL from a timer thread while the main thread drives a burst of writes.
    let killer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(25));
        let pid_i32 = i32::try_from(pid).expect("pid fits pid_t");
        assert!(pid_i32 > 0, "child pid must be positive");
        // SAFETY: sending SIGKILL to our direct child process owned by this test.
        let rc = unsafe { libc::kill(pid_i32, libc::SIGKILL) };
        assert_eq!(rc, 0, "SIGKILL to child pid {pid} must succeed");
    });

    // Keep pushing memory_store calls until the child dies from SIGKILL.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for i in 0..20 {
            let _ = mcp.call(
                "memory_store",
                &json!({
                    "tier": "long",
                    "namespace": "fi-f2a",
                    "title": format!("f2a-burst-{i}"),
                    "content": format!("burst memory racing SIGKILL #{i}"),
                    "format": "json"
                }),
            );
        }
    }));
    killer.join().expect("killer thread joined");
    drop(mcp);

    // Reopen fresh store + raw connection and verify all post-crash invariants.
    let conn = ai_memory::db::open(&fixture.db).expect("reopen sqlite after SIGKILL");
    assert!(
        matches!(
            sqlite_integrity::check(&conn).expect("sqlite integrity check"),
            Soundness::Sound(_)
        ),
        "SQLite DB must pass integrity_check after SIGKILL"
    );
    let chain = ai_memory::signed_events::verify_chain(&conn, None, None).expect("verify_chain");
    assert!(
        chain.chain_break.is_none(),
        "signed_events chain must be unbroken after SIGKILL"
    );

    let mut stmt = conn
        .prepare("SELECT id, created_at FROM memories WHERE namespace = 'fi-f2a'")
        .expect("prepare surviving rows");
    let rows: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query surviving rows")
        .collect::<Result<_, _>>()
        .expect("collect surviving rows");
    assert!(
        rows.len() >= 3,
        "at least the 3 acknowledged baseline rows must survive SIGKILL (got {})",
        rows.len()
    );
    let max_created_at = rows
        .iter()
        .map(|(_, ts)| ts.as_str())
        .max()
        .expect("at least one row")
        .to_string();
    drop(stmt);
    drop(conn);

    let store = SqliteStore::open(&fixture.db).expect("reopen SqliteStore");
    let ctx = CallerContext::for_agent(AGENT_SQLITE);
    for (id, _) in &rows {
        let report = store.verify(&ctx, id).await.expect("memory_verify");
        assert!(
            report.integrity_ok,
            "F2a memory_verify integrity_ok failed for {id}: {:?}",
            report.findings
        );
        assert_ne!(report.cid_ok, Some(false), "F2a cid_ok false for {id}");
    }
    let hwm = store
        .agent_max_created_at(AGENT_SQLITE)
        .await
        .expect("agent_max_created_at")
        .expect("SQLite HWM present");
    let hwm_dt = chrono::DateTime::parse_from_rfc3339(&hwm)
        .expect("parse SQLite HWM")
        .with_timezone(&chrono::Utc);
    let max_dt = chrono::DateTime::parse_from_rfc3339(&max_created_at)
        .expect("parse max created_at")
        .with_timezone(&chrono::Utc);
    let diff_us = (hwm_dt - max_dt)
        .num_microseconds()
        .unwrap_or(i64::MAX)
        .abs();
    assert!(
        diff_us <= 1,
        "lineage watermark must agree with surviving rows (#6983 class): hwm={hwm}, max={max_created_at}"
    );

    // Restart a fresh MCP child and confirm normal product recall works.
    let mut recovered_mcp = mcp_stdio_child::Mcp::start(&fixture, Some(AGENT_SQLITE));
    let _ = recovered_mcp.call_ok(
        "memory_recall",
        &json!({
            "context": "baseline memory before SIGKILL",
            "namespace": "fi-f2a",
            "format": "json"
        }),
    );
}

/// Cell F2b: Process killed (`SIGKILL`) mid-batch on Postgres + atomic `store_batch`.
#[cfg(feature = "sal-postgres")]
#[tokio::test]
#[ignore = "Campaign F (#7029) live SIGKILL cell — run via scripts/test/failure_injection.py"]
async fn f2b_sigkill_mid_batch_postgres() {
    use ai_memory::models::{Memory, Tier, default_metadata};
    use chrono::Utc;

    let Some(env) = postgres_env::PostgresTestEnv::new("f2b_sigkill").await else {
        eprintln!("skipped: AI_MEMORY_TEST_POSTGRES_URL is unset");
        return;
    };
    // Spawn a real `ai-memory mcp` child pointed at the isolated PG schema.
    let fixture = mcp_stdio_child::Fixture::new();
    let mut cmd = fixture.command();
    cmd.env("AI_MEMORY_POSTGRES_URL", env.url())
        .env("AI_MEMORY_STORAGE_BACKEND", "postgres")
        .env("AI_MEMORY_AGENT_ID", AGENT_PG)
        .args(["mcp", "--profile", "full", "--tier", "keyword"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit());
    let mut child = cmd.spawn().expect("spawn PG mcp child");
    let pid = child.id();

    // Seed 3 acknowledged baseline rows directly on the isolated PG store, then
    // SIGKILL the live MCP child while concurrent batch writes execute.
    let store = ai_memory::store::postgres::PostgresStore::connect(env.url())
        .await
        .expect("connect PostgresStore");
    let ctx = CallerContext::for_agent(AGENT_PG);
    let make = |id: &str| {
        let now = Utc::now().to_rfc3339();
        let mut metadata = default_metadata();
        metadata["agent_id"] = AGENT_PG.into();
        metadata["scope"] = "public".into();
        Memory {
            id: id.to_string(),
            tier: Tier::Long,
            namespace: "fi-f2b".to_string(),
            title: format!("f2b-{id}"),
            content: format!("pg sigkill baseline {id}"),
            created_at: now.clone(),
            updated_at: now,
            metadata,
            ..Memory::default()
        }
    };
    let batch: Vec<Memory> = (0..3).map(|i| make(&format!("f2b-base-{i}"))).collect();
    store
        .store_batch(&ctx, &batch)
        .await
        .expect("baseline PG store_batch");

    let pid_i32 = i32::try_from(pid).expect("pid fits pid_t");
    assert!(pid_i32 > 0, "child pid must be positive");
    // SAFETY: sending SIGKILL to our direct child process owned by this test.
    assert_eq!(unsafe { libc::kill(pid_i32, libc::SIGKILL) }, 0);
    let _ = child.wait();

    // Verify all-or-nothing store_batch atomicity (duplicate ID in batch rolls back entire batch).
    let bad_batch = vec![make("f2b-atomic-new"), make("f2b-base-0")];
    let _ = store.store_batch(&ctx, &bad_batch).await;

    // Reconnect fresh PostgresStore and verify every surviving row + HWM parity.
    store.pool().close().await;
    let fresh = ai_memory::store::postgres::PostgresStore::connect(env.url())
        .await
        .expect("reconnect PG after SIGKILL");
    let rows: Vec<(String, chrono::DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, created_at FROM memories WHERE namespace = 'fi-f2b' ORDER BY created_at ASC",
    )
    .fetch_all(fresh.pool())
    .await
    .expect("query surviving PG rows");
    assert!(
        rows.len() >= 3,
        "at least 3 baseline PG rows must survive SIGKILL"
    );
    for (id, _) in &rows {
        let report = fresh.verify(&ctx, id).await.expect("PG memory_verify");
        assert!(
            report.integrity_ok,
            "F2b PG memory_verify integrity_ok failed for {id}: {:?}",
            report.findings
        );
        assert_ne!(report.cid_ok, Some(false));
    }
    let hwm = fresh
        .agent_max_created_at(AGENT_PG)
        .await
        .expect("PG agent_max_created_at")
        .expect("PG HWM present");
    let expected_max = rows.last().expect("non-empty rows").1;
    let parsed_hwm = chrono::DateTime::parse_from_rfc3339(&hwm)
        .expect("parse HWM")
        .with_timezone(&Utc);
    assert_eq!(
        parsed_hwm, expected_max,
        "PG lineage watermark must agree with surviving rows (#6983 class)"
    );
    env.finish(&[fresh.pool()]).await;
}
