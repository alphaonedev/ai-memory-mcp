// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated from `ai_memory::migrate::migrate_tests` (#10749 Phase 3C A13).

#[tokio::test]
async fn open_store_postgres_url_errors_when_unreachable() {
    // Drives the `postgres://` branch of `open_store`.
    // A non-routable host yields a connect error — the branch is
    // covered before the error returns.
    let r = ai_memory::migrate::open_store("postgres://nobody:nope@127.0.0.1:1/no_db_here").await;
    match r {
        Err(e) => {
            let msg = format!("{e:#}");
            assert!(
                msg.contains(ai_memory::store::postgres::CTX_CONNECT_POSTGRES_ADAPTER)
                    || msg.contains("postgres"),
                "got: {msg}"
            );
        }
        Ok(_) => panic!("expected connect-error for unreachable pg"),
    }
}
