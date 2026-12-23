// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9367 V-4 — PostgreSQL daemon keyed-forward proof (relocated from
//! `mcp::tools::store::forward_key_daemon_9367_tests`, #10749).

#![cfg(feature = "sal-postgres")]

use crate::forward_key_daemon_9367_harness as h;
use std::sync::Arc;

const MODULE: &str = "forward_key_daemon_9367_pg";

const PG_PASSTHROUGH_ENV: &[&str] = &[
    "AI_MEMORY_TEST_POSTGRES_URL",
    "AI_MEMORY_TEST_AGE_URL",
    "AI_MEMORY_TEST_PG_ISOLATE",
    "AI_MEMORY_TEST_PG_LIVE_REQUIRED",
    "AI_MEMORY_TEST_PG_RUN_ID",
    "AI_MEMORY_TEST_PG_TEMPLATE",
];

fn spawn_postgres_daemon(url: String, auth: ai_memory::handlers::ApiKeyState) -> String {
    h::spawn_daemon(
        move || async move {
            let conn =
                ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch sqlite");
            let db: ai_memory::handlers::Db = Arc::new(tokio::sync::Mutex::new((
                conn,
                std::path::PathBuf::from(":memory:"),
                ai_memory::config::ResolvedTtl::default(),
                true,
            )));
            let store: h::SalStore = Arc::new(
                ai_memory::store::postgres::PostgresStore::connect(&url)
                    .await
                    .expect("connect postgres adapter"),
            );
            h::app_state(db, ai_memory::handlers::StorageBackend::Postgres, store)
        },
        auth,
    )
}

fn postgres_rows(url: &str) -> usize {
    let rt = tokio::runtime::Runtime::new().expect("count runtime");
    rt.block_on(async {
        let store = ai_memory::store::postgres::PostgresStore::connect(url)
            .await
            .expect("connect postgres adapter");
        ai_memory::store::MemoryStoreIntrospectionKg::stats(&store)
            .await
            .expect("stats")
            .total
    })
}

#[test]
fn postgres_daemon_keyed_forward_9367() {
    const TEST: &str = "postgres_daemon_keyed_forward_9367";
    const PG_URL_ENV: &str = "AI_MEMORY_TEST_POSTGRES_URL";
    let exact = format!("{MODULE}::{TEST}");
    let Some(url) = std::env::var(PG_URL_ENV).ok().filter(|u| !u.is_empty()) else {
        assert!(
            !h::is_child(),
            "the parent passes the database to its child"
        );
        eprintln!("{TEST}: {PG_URL_ENV} unset; skipped");
        return;
    };
    if !h::is_child() {
        h::daemon_children(&exact, &[], PG_PASSTHROUGH_ENV);
        return;
    }
    h::daemon_cell(&|_| url.clone(), &spawn_postgres_daemon, &|u| {
        postgres_rows(u)
    });
}
