// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #1877 — SAL `list()` limit-clamp parity. `PostgresStore::list` clamps
//! `filter.limit` to `LIST_MAX_LIMIT` (1000); `SqliteStore::list` previously
//! passed it through UNCLAMPED, so any SAL caller with `limit > 1000` read a
//! different window on each backend. This regression pins the sqlite side to
//! the same cap: with more than `LIST_MAX_LIMIT` rows and `limit > cap`, the
//! returned window must be exactly `LIST_MAX_LIMIT`.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

//
#[allow(unused_imports)]
use crate::common::tmp_retain;
use ai_memory::models::Memory;
use ai_memory::store::MemoryStoreCore;
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{CallerContext, Filter};

#[tokio::test]
async fn sqlite_list_clamps_limit_to_list_max_limit_1877() {
    let max = ai_memory::storage::LIST_MAX_LIMIT;
    let f = crate::tmp_retain::SidecarTempFile::new().expect("tempfile");
    let conn = ai_memory::db::open(f.path()).expect("db::open");

    // Seed LIST_MAX_LIMIT + 25 rows in one namespace via the low-level insert.
    for i in 0..(max + 25) {
        let mut m = Memory::default();
        m.created_at = chrono::Utc::now().to_rfc3339();
        m.updated_at = chrono::Utc::now().to_rfc3339();
        m.id = format!("clamp-{i:05}");
        m.namespace = "clamp_ns_1877".to_string();
        m.title = format!("row {i}");
        m.content = "x".to_string();
        ai_memory::db::insert(&conn, &m).expect("insert");
    }
    drop(conn);

    let store = SqliteStore::open(f.path()).expect("open SqliteStore");
    let ctx = CallerContext::for_admin("test-1877"); // bypass_visibility
    let filter = {
        let mut __f = Filter::new();
        __f.namespace = Some("clamp_ns_1877".to_string());
        __f.tier = None;
        __f.tags_any = Vec::new();
        __f.agent_id = None;
        __f.since = None;
        __f.until = None;
        __f.valid_at = None;
        __f.limit = 5000;
        __f.offset = 0;
        __f.active_embedding_space = None;
        __f.metadata_eq = None;
        __f.source_uri = None;
        __f.skip_access_ledger = false;
        __f
    };

    let rows = store.list(&ctx, &filter).await.expect("list");
    assert!(
        rows.len() <= max,
        "SqliteStore::list returned {} rows for limit=5000 — must clamp to LIST_MAX_LIMIT ({max}); #1877 regressed",
        rows.len()
    );
    assert_eq!(
        rows.len(),
        max,
        "with {} rows and limit>cap, the clamped window must be exactly LIST_MAX_LIMIT ({max})",
        max + 25
    );
}
