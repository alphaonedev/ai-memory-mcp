// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9367 V-4 — SQLite daemon keyed-forward proofs (relocated from
//! `mcp::tools::store::forward_key_daemon_9367_tests`, #10749).

use crate::forward_key_daemon_9367_harness as h;
use ai_memory::identity::test_agent_id::AgentIdOverride;
use ai_memory::mcp::test_forward_9367::forward_store_to_http;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;

const MODULE: &str = "forward_key_daemon_9367";

fn spawn_sqlite_daemon(path: PathBuf, auth: ai_memory::handlers::ApiKeyState) -> String {
    h::spawn_daemon(
        move || async move {
            let conn = ai_memory::db::open(&path).expect("open sqlite db");
            let db: ai_memory::handlers::Db = Arc::new(tokio::sync::Mutex::new((
                conn,
                path.clone(),
                ai_memory::config::ResolvedTtl::default(),
                true,
            )));
            #[cfg(feature = "sal")]
            let store: h::SalStore = Arc::new(
                ai_memory::store::sqlite::SqliteStore::open(path.clone())
                    .expect("open SqliteStore"),
            );
            #[cfg(not(feature = "sal"))]
            let store: h::SalStore = ();
            h::app_state(db, ai_memory::handlers::StorageBackend::Sqlite, store)
        },
        auth,
    )
}

fn sqlite_rows(path: &std::path::Path) -> usize {
    let conn = ai_memory::db::open(path).expect("open sqlite db");
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
        .expect("count");
    usize::try_from(n).expect("non-negative count")
}

#[test]
fn sqlite_daemon_keyed_forward_9367() {
    let exact = format!("{MODULE}::sqlite_daemon_keyed_forward_9367");
    if !h::is_child() {
        h::daemon_children(&exact, &[], &[]);
        return;
    }
    let dbs = h::scratch("sqlite-dbs");
    h::daemon_cell(
        &|tag| dbs.join(format!("{tag}.db")),
        &spawn_sqlite_daemon,
        &|p| sqlite_rows(p),
    );
    let _ = std::fs::remove_dir_all(&dbs);
}

/// Evidence pin (to-file candidate, behaviour unchanged): a keyed forwarded
/// store to a daemon with the DEFAULT attestation settings is refused by the
/// HTTP-direct attestation gate (`handlers::create`, #1985), not by the
/// key: 403 with the daemon's `ATTESTATION_FAILED` body, zero rows, and the
/// forwarder names the daemon's code, never "refused the key".
#[test]
fn default_attestation_daemon_refuses_keyed_forward_9367() {
    let exact = format!("{MODULE}::default_attestation_daemon_refuses_keyed_forward_9367");
    if !h::is_child() {
        // The child's clean environment holds no attestation setting: the
        // daemon runs on its compiled default.
        h::run_keyed_child(&exact, "default-attest", &[], &[]);
        return;
    }
    let _id = AgentIdOverride::set(h::AGENT);
    assert!(
        std::env::var_os(ai_memory::identity::attest::ENV_REQUIRE_AGENT_ATTESTATION).is_none(),
        "the child starts on the compiled attestation default"
    );
    let key = h::synthetic_key();
    let path = h::child_key_file(&key);
    let dir = path.parent().expect("key file dir");
    let db_path = dir.join("default.db");
    let url = spawn_sqlite_daemon(db_path.clone(), h::auth(Some((&key, h::AGENT))));
    let before = sqlite_rows(&db_path);

    let (status_line, body) = h::raw_post(&url, "/api/v1/memories", &key, &h::store_params("raw"));
    assert_eq!(status_line, "HTTP/1.1 403 Forbidden");
    let body: Value = serde_json::from_str(&body).expect("json body");
    assert_eq!(
        body,
        json!({
            "code": ai_memory::errors::error_codes::ATTESTATION_FAILED,
            "error": ai_memory::handlers::errors::ATTESTATION_FAILED_MSG_FOR_TEST,
        })
    );

    let err = forward_store_to_http(&url, &h::store_params("fwd"), Some("ai:test"))
        .expect_err("a default daemon refuses the unsigned forwarded store");
    assert!(
        err.ends_with(&format!(
            "returned 403 Forbidden; daemon code {}",
            ai_memory::errors::error_codes::ATTESTATION_FAILED
        )),
        "{err}"
    );
    assert!(!err.contains(&key), "key bytes in the error");
    assert_eq!(
        sqlite_rows(&db_path),
        before,
        "the refused store writes zero rows"
    );
}
