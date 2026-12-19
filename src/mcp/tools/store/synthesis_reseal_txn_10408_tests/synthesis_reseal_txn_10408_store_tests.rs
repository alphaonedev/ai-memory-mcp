// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// #10408 direct `memory_store` and synthesis transaction rollback/normalization tests.

use rusqlite::Connection;
use serde_json::json;

use super::super::super::IncomingAttestation;
use super::super::{SynthesisOutcome, apply_synthesis_updates_and_deletes};
use super::{
    AGENT_SYNTH_10408, assert_signature_verifies, call_mcp_store, ledger_count,
    open_armed_bound_db, revoke_agent_pubkey_out_of_band,
};
use crate::db;
use crate::identity::{attest, session_signer};
use crate::models::{Memory, Tier};

const NS_SYNTH_10408: &str = "synth-reseal-10408";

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

#[test]
fn synthesis_update_post_reseal_delete_failure_rolls_back_ledger_rows_10408() {
    if crate::config::run_env_isolated_child_or_spawn(
        "mcp::store::synthesis::reseal_txn_10408_tests::synthesis_reseal_txn_10408_store_tests::synthesis_update_post_reseal_delete_failure_rolls_back_ledger_rows_10408",
    ) {
        return;
    }
    let (_dir, db_path, conn) = open_armed_bound_db();
    let _ = &db_path;

    let candidate = seed_mem(&conn, "synth-cand-10408", "Original candidate body 10408.");
    let victim = seed_mem(&conn, "synth-victim-10408", "Queued delete victim 10408.");
    let base_ledger = ledger_count(&conn);
    assert_eq!(
        base_ledger, 2,
        "two seeded rows write 2 baseline ledger rows"
    );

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
        base_ledger,
        "#10408: rolled-back synthesis merge must leave 0 net attested_write_ledger rows"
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
        base_ledger + 2,
        "valid synthesis merge records 2 additional ledger rows (candidate + provenance)"
    );
    assert!(
        db::get(&conn, &victim.id).expect("get victim").is_none(),
        "victim deleted on commit"
    );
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
        "mcp::store::synthesis::reseal_txn_10408_tests::synthesis_reseal_txn_10408_store_tests::mcp_store_post_seal_failures_and_merge_leave_zero_orphan_ledger_rows_10408",
    ) {
        return;
    }
    let (_dir, db_path, conn) = open_armed_bound_db();
    let _ = &db_path;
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
    assert_eq!(
        err_ins,
        crate::mcp::error_text::DB_ERROR_TEXT,
        "blocked store insert must return sanitized DB_ERROR_TEXT (#3713)"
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
        err_merge.contains(session_signer::SEAL_REFUSAL_PREFIX)
            && !err_merge.contains("reseal persist blocked"),
        "expected sanitized seal-persist refusal, got: {err_merge}"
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

    // Case 4 (SEC-4): oversized post-seal metadata inside in_write_txn fails validation
    // and rolls back the ledger admission cleanly (count stays 2).
    let oversized_pad = "x".repeat(65_450);
    let err_over = call_mcp_store(
        &conn,
        &json!({
            "title": "store-oversized-meta-10408",
            "content": "Oversized post-seal metadata body 10408.",
            "namespace": NS_SYNTH_10408,
            "agent_id": AGENT_SYNTH_10408,
            "metadata": { "pad": oversized_pad },
        }),
    )
    .expect_err("oversized post-seal metadata must fail");
    assert!(
        err_over.contains("exceeds"),
        "expected metadata size error, got: {err_over}"
    );
    assert_eq!(
        ledger_count(&conn),
        2,
        "#10408: oversized post-seal store metadata must roll back ledger row (still 2)"
    );

    // Case 5 (SEC-3): fallback `on_conflict=merge` when the existing row falls OUTSIDE
    // the 5-row FTS5 `find_synthesis_candidates` slice must still merge + re-seal over
    // the existing row's preserved `created_at` with a strictly verifiable signature
    // and zero orphan ledger rows.
    let target_title = "fts5window10408 alpha";
    let first_resp = call_mcp_store(
        &conn,
        &json!({
            "title": target_title,
            "content": "Original body outside FTS5 top-5 window 10408.",
            "namespace": NS_SYNTH_10408,
            "agent_id": AGENT_SYNTH_10408,
        }),
    )
    .expect("seed target outside fts5 window");
    let target_id = first_resp["id"].as_str().expect("target_id").to_string();
    let orig_created_at = db::get(&conn, &target_id)
        .expect("get target")
        .expect("target exists")
        .created_at;
    for idx in 0..8 {
        call_mcp_store(
            &conn,
            &json!({
                "title": format!("fts5window10408 decoysibling{idx}"),
                "content": format!("Decoy body {idx} pushing target past top-5 FTS5 slice."),
                "namespace": NS_SYNTH_10408,
                "agent_id": AGENT_SYNTH_10408,
            }),
        )
        .expect("seed decoy");
    }
    let ledger_before_fallback = ledger_count(&conn);
    let merge_resp = call_mcp_store(
        &conn,
        &json!({
            "title": target_title,
            "content": "Merged body via fallback write-lock re-check 10408.",
            "namespace": NS_SYNTH_10408,
            "agent_id": AGENT_SYNTH_10408,
            "on_conflict": "merge",
        }),
    )
    .expect("fallback merge must succeed");
    assert_eq!(merge_resp["id"].as_str(), Some(target_id.as_str()));
    assert_eq!(
        ledger_count(&conn),
        ledger_before_fallback + 1,
        "#10408 (SEC-3): fallback merge must add exactly 1 ledger row (zero orphan)"
    );
    let after_fallback = db::get(&conn, &target_id)
        .expect("get merged target")
        .expect("merged target exists");
    assert_eq!(after_fallback.created_at, orig_created_at);
    assert_eq!(
        after_fallback.content,
        "Merged body via fallback write-lock re-check 10408."
    );
    assert_signature_verifies(&conn, &after_fallback, "SEC-3 fallback merge");

    // Case 6 (LOW-1): seal refusal (revoked key) returns verbatim SEAL_REFUSAL_PREFIX,
    // writes 0 ledger rows, and refunds quota back to pre-call count.
    let ledger_before_revoke = ledger_count(&conn);
    let quota_before: i64 = conn
        .query_row(
            "SELECT memories_count FROM agent_quotas WHERE agent_id = ?1 AND namespace = ?2",
            rusqlite::params![AGENT_SYNTH_10408, NS_SYNTH_10408],
            |r| r.get(0),
        )
        .unwrap_or(0);
    revoke_agent_pubkey_out_of_band(&db_path, AGENT_SYNTH_10408);
    let err_revoked = call_mcp_store(
        &conn,
        &json!({
            "title": "store-after-revoke-10408",
            "content": "Must refuse verbatim and refund quota 10408.",
            "namespace": NS_SYNTH_10408,
            "agent_id": AGENT_SYNTH_10408,
        }),
    )
    .expect_err("revoked key must refuse store");
    assert!(
        err_revoked.starts_with(session_signer::SEAL_REFUSAL_PREFIX),
        "expected verbatim SEAL_REFUSAL_PREFIX, got: {err_revoked}"
    );
    assert_eq!(ledger_count(&conn), ledger_before_revoke);
    let quota_after: i64 = conn
        .query_row(
            "SELECT memories_count FROM agent_quotas WHERE agent_id = ?1 AND namespace = ?2",
            rusqlite::params![AGENT_SYNTH_10408, NS_SYNTH_10408],
            |r| r.get(0),
        )
        .unwrap_or(0);
    assert_eq!(
        quota_after, quota_before,
        "#10408 (LOW-1): seal refusal must refund quota"
    );
}

/// #10408 (SEC-2 + HIGH-1): verify Stage-2 `SessionSealed` normalizes nanosecond
/// `created_at` to storage-stable µs-RFC3339 so synthesis provenance `reseal_row_sync`
/// succeeds and produces a strictly verifiable signature.
#[test]
fn stage2_session_sealed_normalizes_nanosecond_created_at_for_synthesis_10408() {
    if crate::config::run_env_isolated_child_or_spawn(
        "mcp::store::synthesis::reseal_txn_10408_tests::synthesis_reseal_txn_10408_store_tests::stage2_session_sealed_normalizes_nanosecond_created_at_for_synthesis_10408",
    ) {
        return;
    }
    let (_dir, db_path, conn) = open_armed_bound_db();
    let _ = &db_path;

    // 1. Direct handle_store produces storage-stable created_at + verifiable signature.
    let resp = call_mcp_store(
        &conn,
        &json!({
            "title": "nano-store-check-10408",
            "content": "Storage-stable created_at check 10408.",
            "namespace": NS_SYNTH_10408,
            "agent_id": AGENT_SYNTH_10408,
        }),
    )
    .expect("store ok");
    let sid = resp["id"].as_str().expect("sid");
    let stored = db::get(&conn, sid).expect("get").expect("exists");
    assert!(
        attest::created_at_is_storage_stable(&stored.created_at),
        "handle_store must persist storage-stable created_at: {}",
        stored.created_at
    );
    assert_signature_verifies(&conn, &stored, "SEC-2 direct store");

    // 2. Nanosecond created_at normalized by the Stage-2 rule succeeds through synthesis reseal.
    let candidate = seed_mem(&conn, "nano-synth-cand-10408", "Original body.");
    let mut incoming_mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        title: "nano-synth-inc-10408".to_string(),
        content: "Incoming body.".to_string(),
        created_at: "2026-12-01T12:34:56.123456789+00:00".to_string(),
        ..candidate.clone()
    };
    assert!(!attest::created_at_is_storage_stable(
        &incoming_mem.created_at
    ));
    super::super::super::prepare_session_sealed_memory(&mut incoming_mem);
    assert!(attest::created_at_is_storage_stable(
        &incoming_mem.created_at
    ));
    let outcome = SynthesisOutcome {
        updates: vec![(candidate.id.clone(), "Merged nano body 10408.".to_string())],
        ..SynthesisOutcome::empty()
    };
    let ok = apply_synthesis_updates_and_deletes(
        &conn,
        &incoming_mem,
        std::slice::from_ref(&candidate),
        None,
        None,
        &outcome,
        None,
        Some(AGENT_SYNTH_10408),
        IncomingAttestation::SessionSealed,
        AGENT_SYNTH_10408,
    )
    .expect("synthesis merge with normalized created_at must succeed");
    assert!(ok.is_some());
    let prov = db::get(&conn, &incoming_mem.id)
        .expect("get provenance")
        .expect("provenance exists");
    assert_signature_verifies(&conn, &prov, "SEC-2 synthesis provenance");
}
