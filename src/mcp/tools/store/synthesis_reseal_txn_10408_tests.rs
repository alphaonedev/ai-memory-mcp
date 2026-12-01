// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10408 — pin `apply_synthesis_updates_and_deletes` (`src/mcp/tools/store/synthesis.rs`
//! lines 481 & 546): both the merged-candidate `reseal_merged_row` AND the
//! provenance-row `reseal_merged_row` run inside `WriteTxn`, so a post-reseal
//! failure (e.g. a queued delete aborted by a trigger before COMMIT) rolls back
//! BOTH `attested_write_ledger` rows atomically alongside the candidate update
//! and provenance row.

use std::path::Path;

use rusqlite::Connection;
use serde_json::json;

use super::super::IncomingAttestation;
use super::{SynthesisOutcome, apply_synthesis_updates_and_deletes};
use crate::db;
use crate::identity::{attest, keypair, session_signer};
use crate::models::{Memory, Tier};

const AGENT_SYNTH_10408: &str = "ai:synth-reseal-10408";
const NS_SYNTH_10408: &str = "synth-reseal-10408";

fn ledger_count(conn: &Connection) -> i64 {
    conn.query_row("SELECT COUNT(*) FROM attested_write_ledger", [], |r| {
        r.get(0)
    })
    .expect("count attested_write_ledger")
}

fn seed_mem(conn: &Connection, title: &str, content: &str) -> Memory {
    let now = attest::now_attestable_rfc3339();
    let mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: NS_SYNTH_10408.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({ crate::META_KEY_AGENT_ID: AGENT_SYNTH_10408 }),
        ..Memory::default()
    };
    let id = db::insert(conn, &mem).expect("seed memory");
    db::get(conn, &id).expect("get seeded").expect("exists")
}

#[test]
fn synthesis_update_post_reseal_delete_failure_rolls_back_ledger_rows_10408() {
    if crate::config::run_env_isolated_child_or_spawn(
        "mcp::store::synthesis::reseal_txn_10408_tests::synthesis_update_post_reseal_delete_failure_rolls_back_ledger_rows_10408",
    ) {
        return;
    }
    attest::permissive_attestation_for_lib_tests();
    let kp = keypair::generate(AGENT_SYNTH_10408).expect("keypair");
    assert_eq!(
        session_signer::install_for_lib_test(AGENT_SYNTH_10408, kp.clone()),
        AGENT_SYNTH_10408
    );

    let conn = db::open(Path::new(":memory:")).expect("open in-memory db");
    db::register_agent(&conn, AGENT_SYNTH_10408, "nhi", &[]).expect("register");
    db::bind_agent_pubkey_with_keypair(&conn, AGENT_SYNTH_10408, &kp).expect("bind");

    let candidate = seed_mem(&conn, "synth-cand-10408", "Original candidate body 10408.");
    let victim = seed_mem(&conn, "synth-victim-10408", "Queued delete victim 10408.");
    assert_eq!(ledger_count(&conn), 0);

    let incoming_mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        title: "synth-incoming-10408".to_string(),
        content: "Incoming fact 10408.".to_string(),
        ..candidate.clone()
    };
    let outcome = SynthesisOutcome {
        updates: vec![(
            candidate.id.clone(),
            "Merged candidate body 10408.".to_string(),
        )],
        deletes: vec![victim.id.clone()],
        ..SynthesisOutcome::empty()
    };

    // Block the queued delete AFTER both candidate reseal (:481) and provenance
    // reseal (:546) have admitted rows to `attested_write_ledger` inside WriteTxn.
    conn.execute_batch(
        "CREATE TEMP TRIGGER block_synth_delete_10408
         BEFORE DELETE ON memories
         WHEN OLD.title = 'synth-victim-10408'
         BEGIN
             SELECT RAISE(ABORT, 'synth delete blocked 10408');
         END;",
    )
    .expect("install delete abort trigger");

    let res = apply_synthesis_updates_and_deletes(
        &conn,
        &incoming_mem,
        &[candidate.clone(), victim.clone()],
        None,
        None,
        &outcome,
        None,
        Some(AGENT_SYNTH_10408),
        IncomingAttestation::SessionSealed,
        AGENT_SYNTH_10408,
    )
    .expect("delete failure returns Ok(None) after rollback");
    assert!(res.is_none(), "aborted synthesis merge must return None");
    assert_eq!(
        ledger_count(&conn),
        0,
        "#10408: rolled-back synthesis merge must leave 0 attested_write_ledger rows"
    );
    assert_eq!(
        db::get(&conn, &candidate.id)
            .expect("get candidate")
            .expect("candidate exists")
            .content,
        "Original candidate body 10408.",
        "candidate content must roll back"
    );
    assert!(
        db::get(&conn, &victim.id).expect("get victim").is_some(),
        "victim must remain after rollback"
    );
    conn.execute_batch("DROP TRIGGER temp.block_synth_delete_10408;")
        .expect("drop delete abort trigger");

    // Control: without the trigger, merge commits BOTH candidate and provenance reseals (2 rows).
    let ok = apply_synthesis_updates_and_deletes(
        &conn,
        &incoming_mem,
        &[candidate.clone(), victim.clone()],
        None,
        None,
        &outcome,
        None,
        Some(AGENT_SYNTH_10408),
        IncomingAttestation::SessionSealed,
        AGENT_SYNTH_10408,
    )
    .expect("valid synthesis merge must succeed");
    assert!(ok.is_some(), "valid synthesis merge returns response");
    assert_eq!(
        ledger_count(&conn),
        2,
        "valid synthesis merge records 2 ledger rows (candidate + provenance)"
    );
    assert!(
        db::get(&conn, &victim.id).expect("get victim").is_none(),
        "victim deleted on commit"
    );
}

fn call_mcp_store(
    conn: &Connection,
    params: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let ttl = crate::config::ResolvedTtl::default();
    super::super::handle_store(
        conn,
        Path::new(":memory:"),
        params,
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
        crate::hooks::pre_store::AtomiseWiring::default(),
    )
}

fn install_deny_write_policy(conn: &Connection, ns: &str) {
    let now = attest::now_attestable_rfc3339();
    let standard = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "_standards".to_string(),
        title: format!("standard:{ns}"),
        content: "deny writes for #10408".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({
            "governance": {
                "write": "deny"
            }
        }),
        ..Memory::default()
    };
    let sid = db::insert(conn, &standard).expect("insert governance standard");
    db::set_namespace_standard(conn, ns, &sid, None).expect("set namespace standard");
}

/// #10408 sibling (`src/mcp/tools/store/mod.rs::handle_store_inner` + exact-dup
/// merge `reseal_merged_row`):
/// - post-seal insert failure rolls back `attested_write_ledger` to 0 rows;
/// - governance denial before insert leaves 0 rows;
/// - exact-dup merge records ONLY the merged row's `reseal_row_sync` entry (no
///   phantom unmerged incoming ledger row), and a failed merge rolls back its
///   `reseal_row_sync` ledger entry cleanly.
#[test]
fn mcp_store_post_seal_failures_and_merge_leave_zero_orphan_ledger_rows_10408() {
    if crate::config::run_env_isolated_child_or_spawn(
        "mcp::store::synthesis::reseal_txn_10408_tests::mcp_store_post_seal_failures_and_merge_leave_zero_orphan_ledger_rows_10408",
    ) {
        return;
    }
    attest::permissive_attestation_for_lib_tests();
    let kp = keypair::generate(AGENT_SYNTH_10408).expect("keypair");
    assert_eq!(
        session_signer::install_for_lib_test(AGENT_SYNTH_10408, kp.clone()),
        AGENT_SYNTH_10408
    );
    let conn = db::open(Path::new(":memory:")).expect("open in-memory db");
    db::register_agent(&conn, AGENT_SYNTH_10408, "nhi", &[]).expect("register");
    db::bind_agent_pubkey_with_keypair(&conn, AGENT_SYNTH_10408, &kp).expect("bind");
    assert_eq!(ledger_count(&conn), 0);

    // Case 1: post-seal memories INSERT failure inside write txn must roll back ledger to 0.
    conn.execute_batch(
        "CREATE TEMP TRIGGER block_store_insert_10408
         BEFORE INSERT ON memories
         WHEN NEW.title = 'store-insert-fail-10408'
         BEGIN
             SELECT RAISE(ABORT, 'store insert blocked 10408');
         END;",
    )
    .expect("install store insert trigger");
    let err_ins = call_mcp_store(
        &conn,
        &json!({
            "title": "store-insert-fail-10408",
            "content": "Body whose insert fails after seal in #10408.",
            "namespace": NS_SYNTH_10408,
            "agent_id": AGENT_SYNTH_10408,
            "on_conflict": "error",
        }),
    )
    .expect_err("blocked store insert must fail");
    assert!(
        !err_ins.is_empty(),
        "blocked store insert must return an error message"
    );
    assert_eq!(
        ledger_count(&conn),
        0,
        "#10408: failed mcp memory_store insert must leave 0 attested_write_ledger rows"
    );
    conn.execute_batch("DROP TRIGGER temp.block_store_insert_10408;")
        .expect("drop store insert trigger");

    // Case 2: governance refusal before insert must leave 0 ledger rows.
    {
        let _gate = crate::config::lock_permissions_mode_for_test();
        crate::config::override_active_permissions_mode_for_test(
            crate::config::PermissionsMode::Enforce,
        );
        install_deny_write_policy(&conn, "denied-ns-10408");
        let err_gov = call_mcp_store(
            &conn,
            &json!({
                "title": "store-gov-denied-10408",
                "content": "Body refused by governance policy in #10408.",
                "namespace": "denied-ns-10408",
                "agent_id": AGENT_SYNTH_10408,
            }),
        )
        .expect_err("governance deny must refuse store");
        assert!(
            err_gov.contains("denied")
                || err_gov.contains("DENIED")
                || err_gov.contains("Governance")
                || err_gov.contains("governance"),
            "expected governance denial, got: {err_gov}"
        );
        assert_eq!(
            ledger_count(&conn),
            0,
            "#10408: governance-denied mcp memory_store must leave 0 attested_write_ledger rows"
        );
        crate::config::override_active_permissions_mode_for_test(
            crate::config::PermissionsMode::Off,
        );
    }

    // Case 3: control valid store lands 1 ledger row, then failed exact-dup merge
    // rolls back to 1 ledger row, then successful exact-dup merge lands at 2 (not 3).
    let ok1 = call_mcp_store(
        &conn,
        &json!({
            "title": "store-merge-10408",
            "content": "Initial body for #10408 store merge test.",
            "namespace": NS_SYNTH_10408,
            "agent_id": AGENT_SYNTH_10408,
        }),
    )
    .expect("initial store must succeed");
    let id1 = ok1["id"].as_str().expect("id1").to_string();
    assert_eq!(ledger_count(&conn), 1, "first store writes 1 ledger row");

    conn.execute_batch(
        "CREATE TEMP TRIGGER block_reseal_persist_10408
         BEFORE UPDATE OF metadata ON memories
         WHEN json_extract(NEW.metadata, '$.write_signature') IS NOT NULL
              AND NEW.content = 'Failed merge body 10408.'
         BEGIN
             SELECT RAISE(ABORT, 'reseal persist blocked 10408');
         END;",
    )
    .expect("install reseal persist trigger");
    let err_merge = call_mcp_store(
        &conn,
        &json!({
            "title": "store-merge-10408",
            "content": "Failed merge body 10408.",
            "namespace": NS_SYNTH_10408,
            "agent_id": AGENT_SYNTH_10408,
            "on_conflict": "merge",
        }),
    )
    .expect_err("blocked merge reseal must fail");
    assert!(
        err_merge.contains("reseal persist blocked 10408"),
        "expected trigger refusal, got: {err_merge}"
    );
    assert_eq!(
        ledger_count(&conn),
        1,
        "#10408: failed exact-dup merge must roll back reseal ledger row (still 1)"
    );
    assert_eq!(
        db::get(&conn, &id1)
            .expect("get after failed merge")
            .expect("row exists")
            .content,
        "Initial body for #10408 store merge test.",
        "failed merge must roll back content update too"
    );
    conn.execute_batch("DROP TRIGGER temp.block_reseal_persist_10408;")
        .expect("drop reseal persist trigger");

    let ok2 = call_mcp_store(
        &conn,
        &json!({
            "title": "store-merge-10408",
            "content": "Merged body for #10408 store merge test.",
            "namespace": NS_SYNTH_10408,
            "agent_id": AGENT_SYNTH_10408,
            "on_conflict": "merge",
        }),
    )
    .expect("exact-dup merge must succeed");
    assert_eq!(ok2["id"].as_str(), Some(id1.as_str()));
    assert_eq!(ok2["duplicate"], true);
    assert_eq!(
        ledger_count(&conn),
        2,
        "#10408: exact-dup merge must not leave a phantom incoming ledger row (expected 2, not 3)"
    );
    let merged_row = db::get(&conn, &id1)
        .expect("get merged row")
        .expect("merged row exists");
    assert_eq!(
        merged_row.metadata["attest_level"].as_str(),
        Some("agent_attested")
    );
}
