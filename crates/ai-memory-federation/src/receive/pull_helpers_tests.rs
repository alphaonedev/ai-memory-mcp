// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `receive::pull_helpers` (`#10830` `NHI-P1-6` / `STD2-NHI-P1-7`).

use super::*;
use crate::identity::keypair;
use crate::identity::lineage::{LineageRecord, WireLineageRecord};
use serde_json::json;

fn open_mem_db() -> rusqlite::Connection {
    crate::db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

fn signed_genesis_wire(agent_id: &str, kp: &keypair::AgentKeypair) -> WireLineageRecord {
    use ed25519_dalek::Signer as _;
    let rec = LineageRecord::genesis(
        agent_id,
        &kp.public_base64(),
        None,
        "2026-06-01T00:00:00+00:00",
    );
    let sig = kp
        .private
        .as_ref()
        .expect("private key")
        .sign(&rec.canonical_bytes().expect("canonical bytes"))
        .to_bytes();
    WireLineageRecord::from_record(&rec, &sig, None)
}

fn rejected_wire(agent_id: &str) -> WireLineageRecord {
    WireLineageRecord {
        agent_id: agent_id.to_string(),
        epoch: 0,
        reason: "invalid-reason".to_string(),
        predecessor_pubkey_b64: String::new(),
        successor_pubkey_b64: String::new(),
        recovery_pubkey_b64: None,
        not_before: "2026-06-01T00:00:00+00:00".to_string(),
        prev_record_hash_hex: String::new(),
        signature_b64: String::new(),
        custody_class: None,
        suspected_compromise_from_seq: None,
        guardian_set_id_hex: None,
        recovery_threshold: None,
        created_at: None,
        suite_id: 0,
    }
}

#[test]
fn extract_pulled_lineage_records_handles_missing_valid_malformed_and_cap() {
    assert!(extract_pulled_lineage_records(&json!({})).is_empty());

    let kp = keypair::generate("ai:pull-extract").expect("kp");
    let w1 = signed_genesis_wire("ai:pull-extract", &kp);
    let w2 = signed_genesis_wire("ai:pull-extract-2", &kp);
    let body = json!({
        "limit": 2,
        "lineage_records": [
            serde_json::to_value(&w1).unwrap(),
            {"bad": "entry"},
            serde_json::to_value(&w2).unwrap(),
        ]
    });
    let extracted = extract_pulled_lineage_records(&body);
    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].agent_id, "ai:pull-extract");
}

#[test]
fn apply_pulled_lineage_sqlite_covers_applied_noop_deferred_rejected_and_error() {
    let conn = open_mem_db();
    let agent = "ai:pull-sqlite-agent";
    let kp = keypair::generate(agent).expect("kp");
    crate::db::register_agent(&conn, agent, "ai:test", &[]).expect("register agent");
    crate::db::bind_agent_pubkey_with_keypair(&conn, agent, &kp).expect("bind pubkey");

    let valid = signed_genesis_wire(agent, &kp);
    let kp_unreg = keypair::generate("ai:pull-sqlite-unreg").expect("kp unreg");
    let unreg = signed_genesis_wire("ai:pull-sqlite-unreg", &kp_unreg);
    let forged = rejected_wire("ai:pull-sqlite-forged");

    // 1. Applied + Deferred (collect_deferred=true) + Rejected.
    let deferred = apply_pulled_lineage_sqlite(
        &conn,
        "peer-pull-sqlite-cov",
        &[&valid, &unreg, &forged],
        true,
    );
    assert_eq!(deferred.len(), 1);
    assert_eq!(deferred[0].agent_id, "ai:pull-sqlite-unreg");

    // 2. Noop (re-apply same genesis) + Deferred (collect_deferred=false).
    let deferred2 =
        apply_pulled_lineage_sqlite(&conn, "peer-pull-sqlite-cov", &[&valid, &unreg], false);
    assert!(deferred2.is_empty());

    // 3. Error arm (record-stop engaged causes apply_inbound_lineage_record to return Err).
    // Use a unique disk-backed DB (never `:memory:`) and always resume on exit
    // so `SQLITE_FLAGS` cannot leak across tests reusing stack addresses.
    let scratch_root = std::env::var_os("TMPDIR")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let stop_dir = tempfile::tempdir_in(scratch_root).expect("disk-backed tempdir");
    let stop_db = stop_dir.path().join("pull_lineage_stop.db");
    let conn_stop = crate::db::open(&stop_db).expect("open stop db");
    crate::db::register_agent(&conn_stop, agent, "ai:test", &[]).expect("register agent");
    crate::db::bind_agent_pubkey_with_keypair(&conn_stop, agent, &kp).expect("bind pubkey");
    struct PullStopReset<'a>(&'a rusqlite::Connection);
    impl Drop for PullStopReset<'_> {
        fn drop(&mut self) {
            let _ = crate::storage::record_stop::actuate_sqlite(
                self.0,
                false,
                "test-pull-lineage-err",
                crate::storage::record_stop::SCOPE_RECORD_PLANE,
            );
        }
    }
    crate::storage::record_stop::actuate_sqlite(
        &conn_stop,
        true,
        "test-pull-lineage-err",
        crate::storage::record_stop::SCOPE_RECORD_PLANE,
    )
    .expect("engage record-stop");
    let _reset_stop = PullStopReset(&conn_stop);
    let deferred_err =
        apply_pulled_lineage_sqlite(&conn_stop, "peer-pull-sqlite-cov", &[&valid], true);
    assert!(deferred_err.is_empty());
    drop(_reset_stop);
    drop(conn_stop);

    // Clean up global peer reputation entry for our unique test peer id.
    crate::peer_reputation::global_peer_reputation().clear_peer("peer-pull-sqlite-cov");
}

#[test]
fn pull_commit_swarm_guard_sqlite_disarms_and_records_write() {
    let conn = open_mem_db();
    let ns = "pull-commit-sg-cov-ns";
    let probe = crate::swarm_guard::global_guard()
        .acquire_write_probe(ns)
        .expect("probe");
    pull_commit_swarm_guard_sqlite(&conn, probe, ns, 64);
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn apply_pulled_lineage_store_covers_all_outcomes() {
    let base = std::env::var("TMPDIR").unwrap_or_else(|_| ".".to_string());
    let dir = tempfile::tempdir_in(base).expect("disk-backed tempdir");
    let path = dir.path().join("pull-sal.db");
    let store = ai_memory_store_sqlite::sqlite::SqliteStore::open(&path).expect("open store");
    let ctx = crate::store::CallerContext::for_admin("ai:test");

    let agent = "ai:pull-sal-agent";
    let kp = keypair::generate(agent).expect("kp");
    {
        let conn = crate::db::open(&path).expect("open raw conn");
        crate::db::register_agent(&conn, agent, "ai:test", &[]).expect("register agent");
        crate::db::bind_agent_pubkey_with_keypair(&conn, agent, &kp).expect("bind pubkey");
    }

    let valid = signed_genesis_wire(agent, &kp);
    let kp_unreg = keypair::generate("ai:pull-sal-unreg").expect("kp unreg");
    let unreg = signed_genesis_wire("ai:pull-sal-unreg", &kp_unreg);
    let forged = rejected_wire("ai:pull-sal-forged");

    let deferred = apply_pulled_lineage_store(
        &store,
        &ctx,
        "peer-pull-sal-cov",
        &[&valid, &unreg, &forged],
        true,
    )
    .await;
    assert_eq!(deferred.len(), 1);
    assert_eq!(deferred[0].agent_id, "ai:pull-sal-unreg");

    let deferred2 =
        apply_pulled_lineage_store(&store, &ctx, "peer-pull-sal-cov", &[&valid, &unreg], false)
            .await;
    assert!(deferred2.is_empty());

    // Error arm via record-stop engaged on the underlying SQLite file.
    {
        let conn = crate::db::open(&path).expect("open raw conn");
        crate::storage::record_stop::actuate_sqlite(
            &conn,
            true,
            "test-pull-sal-err",
            crate::storage::record_stop::SCOPE_RECORD_PLANE,
        )
        .expect("engage record-stop");
    }
    let deferred_err =
        apply_pulled_lineage_store(&store, &ctx, "peer-pull-sal-cov", &[&valid], true).await;
    assert!(deferred_err.is_empty());

    crate::peer_reputation::global_peer_reputation().clear_peer("peer-pull-sal-cov");
}

#[cfg(feature = "sal")]
#[test]
fn catchup_refuse_forged_attest_and_inbound_taint_helpers_cover_all_paths() {
    let mut tracker = crate::pull_cursor::PullCursorTracker::new(None, 50);
    let raw = json!({"id": "row-forged-1"});
    catchup_refuse_forged_attest(
        &mut tracker,
        &raw,
        "peer-forged-attest-cov",
        "2026-06-01T00:00:00Z",
    );
    crate::peer_reputation::global_peer_reputation().clear_peer("peer-forged-attest-cov");

    let conn = open_mem_db();
    let now = chrono::Utc::now().to_rfc3339();
    let parent_id = uuid::Uuid::new_v4().to_string();
    let parent = crate::models::Memory {
        id: parent_id.clone(),
        namespace: "taint-ns".to_string(),
        title: "tainted-parent".to_string(),
        content: "bad".to_string(),
        created_at: now.clone(),
        updated_at: now.clone(),
        lifecycle_state: crate::models::LifecycleState::Contaminated,
        ..crate::models::Memory::default()
    };
    crate::db::insert(&conn, &parent).expect("insert parent");

    // Clean memory with contaminated inline parent gets marked contaminated.
    let mut child = crate::models::Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "taint-ns".to_string(),
        title: "child-mem".to_string(),
        content: "derived".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"derived_from": [parent_id]}),
        ..crate::models::Memory::default()
    };
    let root = mark_inbound_taint_sqlite(&conn, &mut child);
    assert_eq!(root.as_deref(), Some(parent.id.as_str()));
    assert_eq!(
        child.lifecycle_state,
        crate::models::LifecycleState::Contaminated
    );

    // Insert child and stamp post-apply taint (happy path + None path).
    crate::db::insert(&conn, &child).expect("insert child");
    stamp_inbound_taint_or_warn_sqlite(&conn, &child.id, root.as_deref());
    stamp_inbound_taint_or_warn_sqlite(&conn, &child.id, None);

    // Drop tables to cover warning/error arms on both taint helpers.
    conn.execute_batch("DROP TABLE memory_links; DROP TABLE memories;")
        .expect("drop tables");
    let err_root = mark_inbound_taint_sqlite(&conn, &mut child);
    assert!(err_root.is_none());
    stamp_inbound_taint_or_warn_sqlite(&conn, &child.id, Some(&parent.id));
}
