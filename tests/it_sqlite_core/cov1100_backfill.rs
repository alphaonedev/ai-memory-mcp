// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure-`tests/` Rust 1.100.1 coverage backfill for #10764 (`background/access_fold.rs`
//! and `governance/policy_version.rs`). Uses only thread-local
//! `tracing::subscriber::with_default` (never global defaults).

use ai_memory::background::access_fold::AccessFoldAdapter;
use ai_memory::config::ResolvedTtl;
use ai_memory::governance::policy_version::verify_policy_digest_advisory;
use ai_memory::governance::rules_store::{self, Rule};
use ed25519_dalek::SigningKey;

fn info_sink_subscriber() -> impl tracing::Subscriber + Send + Sync + 'static {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::sink)
        .finish()
}

#[test]
fn sqlite_tuple_access_fold_adapter_runs_on_empty_ledger_cov1100() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("fold.db");
    let conn = ai_memory::storage::open(&db_path).unwrap();
    let tuple = (conn, db_path, ResolvedTtl::default(), false);
    assert_eq!(tuple.run_access_fold().unwrap(), 0);
}

#[test]
fn policy_version_advisory_handles_missing_signed_events_and_warns_on_drift_cov1100() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Fresh unmigrated SQLite DB without `signed_events` -> Ok(true) (L545).
    let unmig_path = dir.path().join("unmigrated.db");
    let unmig = ai_memory::storage::open_unmigrated(&unmig_path).unwrap();
    assert!(verify_policy_digest_advisory(&unmig).unwrap());

    // 2. Migrated DB with a signed rule mutation followed by direct SQL drift
    //    -> returns Ok(false) and emits tracing::warn! (L570-L573).
    let db_path = dir.path().join("policy.db");
    let conn = ai_memory::db::open(&db_path).unwrap();
    let sk = SigningKey::from_bytes(&[11u8; 32]);
    let rule = Rule {
        id: "R-cov1100-drift".to_string(),
        kind: "bash".to_string(),
        matcher: r#"{"command_substring":"rm -rf"}"#.to_string(),
        severity: "refuse".to_string(),
        reason: "initial reason".to_string(),
        namespace: "_global".to_string(),
        created_by: "operator".to_string(),
        created_at: 12_345,
        enabled: true,
        signature: None,
        attest_level: "unsigned".to_string(),
        pinned: false,
    };
    rules_store::insert_signed(&conn, &rule, &sk, "operator").unwrap();
    conn.execute(
        "UPDATE governance_rules SET reason = 'drifted outside signed path' WHERE id = ?1",
        ["R-cov1100-drift"],
    )
    .unwrap();
    let matched = tracing::subscriber::with_default(info_sink_subscriber(), || {
        verify_policy_digest_advisory(&conn).unwrap()
    });
    assert!(!matched, "out-of-band rule mutation must report drift");
}
