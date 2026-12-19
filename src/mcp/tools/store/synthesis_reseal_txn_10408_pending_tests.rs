// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// #10408 governance `Pending -> Approve` store sealing, scrub, and rollback tests.

use rusqlite::Connection;
use serde_json::json;

use super::{
    AGENT_SYNTH_10408, assert_signature_verifies, call_mcp_store, ledger_count,
    open_armed_bound_db, revoke_agent_pubkey_out_of_band,
};
use crate::db;
use crate::identity::{attest, session_signer};
use crate::models::{Memory, Tier};

fn install_approve_write_policy(conn: &Connection, ns: &str) {
    let now = attest::now_attestable_rfc3339();
    let standard = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "_standards".to_string(),
        title: format!("standard-approve:{ns}"),
        content: "require approval on writes for #10408".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({
            "governance": {
                "write": "approve"
            }
        }),
        ..Memory::default()
    };
    let sid = db::insert(conn, &standard).expect("insert approve standard");
    db::set_namespace_standard(conn, ns, &sid, None).expect("set approve standard");
}

/// #10408 (SEC-1 + MEDIUM-1): Governance `Pending` -> `Approve` under session signer
/// must scrub caller-forged `attest_level`/`write_signature` before queuing, leave
/// 0 ledger rows while pending or if execution fails post-seal, seal inside a write
/// txn on approval with a strictly verifiable signature, and fail closed if the bound
/// key is revoked before approval.
#[test]
fn pending_store_approve_seals_scrubs_forged_and_rolls_back_10408() {
    if crate::config::run_env_isolated_child_or_spawn(
        "mcp::store::synthesis::reseal_txn_10408_tests::synthesis_reseal_txn_10408_pending_tests::pending_store_approve_seals_scrubs_forged_and_rolls_back_10408",
    ) {
        return;
    }
    let (_dir, db_path, conn) = open_armed_bound_db();
    let _ = &db_path;
    let approver = "ai:approver-10408";
    db::register_agent(&conn, approver, "nhi", &[]).expect("register approver");

    let ns = "approve-ns-10408";
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    install_approve_write_policy(&conn, ns);

    // Part 1 (#9953 F2 / #10408): keyed stdio `call_mcp_store` queuing a governed
    // `Pending` store seals inside the SAME `in_write_txn` as the `pending_actions`
    // row. A post-seal SQL failure updating `pending_actions` rolls back BOTH
    // `attested_write_ledger` and `pending_actions` to 0 rows.
    conn.execute_batch(
        "CREATE TEMP TRIGGER block_pending_payload_update_10408
         BEFORE UPDATE ON pending_actions
         BEGIN
             SELECT RAISE(ABORT, 'pending payload update blocked 10408');
         END;",
    )
    .expect("install pending update trigger");
    let err_queue = call_mcp_store(
        &conn,
        &json!({
            "title": "pending-store-rollback-10408",
            "content": "Pending queue rollback test for #10408.",
            "namespace": ns,
            "agent_id": AGENT_SYNTH_10408,
        }),
    )
    .expect_err("blocked pending payload update must fail and roll back");
    assert_eq!(
        err_queue,
        crate::mcp::error_text::DB_ERROR_TEXT,
        "blocked pending payload update must return sanitized DB_ERROR_TEXT (#3713)"
    );
    assert_eq!(
        ledger_count(&conn),
        0,
        "#10408: failed pending-queue seal must roll back attested_write_ledger to 0 rows"
    );
    let pending_rows_after_rb: i64 = conn
        .query_row("SELECT COUNT(*) FROM pending_actions", [], |r| r.get(0))
        .expect("count pending_actions");
    assert_eq!(
        pending_rows_after_rb, 0,
        "#10408: failed pending-queue seal must roll back pending_actions to 0 rows"
    );
    conn.execute_batch("DROP TRIGGER temp.block_pending_payload_update_10408;")
        .expect("drop pending update trigger");

    // Clean keyed stdio queue carrying FORGED caller attestation keys scrubs the
    // forged signature and seals with the real session key inside the queue txn,
    // so approval via CLI/HTTP (without session signer) preserves `created_at`
    // and lands a strictly verifiable `agent_attested` row (#9953 F2).
    let queued_signed = call_mcp_store(
        &conn,
        &json!({
            "title": "pending-store-signed-10408",
            "content": "Pending store signed at queue time for #9953 F2 + #10408.",
            "namespace": ns,
            "agent_id": AGENT_SYNTH_10408,
            "metadata": {
                "attest_level": "agent_attested",
                "write_signature": "Zm9yZ2VkLXNpZw=="
            }
        }),
    )
    .expect("approve policy queues signed pending store");
    assert_eq!(queued_signed["status"].as_str(), Some("pending"));
    let signed_pending_id = queued_signed["pending_id"]
        .as_str()
        .expect("signed_pending_id")
        .to_string();
    assert_eq!(
        ledger_count(&conn),
        1,
        "#9953 F2 + #10408: committed signed pending store admits 1 ledger row atomically"
    );
    let signed_pa = db::get_pending_action(&conn, &signed_pending_id)
        .expect("get signed pending")
        .expect("signed pending exists");
    assert_eq!(
        signed_pa.payload["metadata"]["attest_level"].as_str(),
        Some("agent_attested"),
        "queued session-signed pending payload carries genuine agent_attested"
    );
    assert_ne!(
        signed_pa.payload["metadata"]["write_signature"].as_str(),
        Some("Zm9yZ2VkLXNpZw=="),
        "forged caller write_signature must be scrubbed and replaced by genuine session signature"
    );
    let queued_created_at = signed_pa.payload["created_at"]
        .as_str()
        .expect("queued created_at")
        .to_string();
    db::decide_pending_action(&conn, &signed_pending_id, true, approver)
        .expect("approve signed pending");
    let signed_stored_id = db::execute_pending_action(&conn, &signed_pending_id)
        .expect("signed pending execute must succeed")
        .expect("signed stored id");
    let signed_stored = db::get(&conn, &signed_stored_id)
        .expect("get signed stored")
        .expect("signed stored exists");
    assert_eq!(
        signed_stored.created_at, queued_created_at,
        "#9953 F2: signed pending store must preserve created_at verbatim"
    );
    assert_signature_verifies(
        &conn,
        &signed_stored,
        "#9953 F2 queued session-signed store",
    );

    // Part 2 (#10408): an UNSIGNED pending store (e.g. queued via another surface
    // or directly via `db::queue_pending_action`) approved under a covering session
    // signer seals inside `in_write_txn` and rolls back on post-seal failure.
    let mk_unsigned_payload = |title: &str, content: &str| {
        let now = attest::now_attestable_rfc3339();
        serde_json::to_value(Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: ns.to_string(),
            title: title.to_string(),
            content: content.to_string(),
            created_at: now.clone(),
            updated_at: now,
            metadata: json!({
                crate::META_KEY_AGENT_ID: AGENT_SYNTH_10408,
                "attest_level": "claimed",
            }),
            ..Memory::default()
        })
        .expect("serialize unsigned pending payload")
    };
    let pending_id = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        AGENT_SYNTH_10408,
        &mk_unsigned_payload(
            "pending-store-10408",
            "Pending store body for #10408 SEC-1.",
        ),
    )
    .expect("queue unsigned pending store");
    assert_eq!(
        ledger_count(&conn),
        1,
        "unsigned queued pending store adds 0 ledger rows"
    );

    db::decide_pending_action(&conn, &pending_id, true, approver).expect("approve pending");

    // Post-seal failure during pending execution must roll back ledger to prior count (1).
    conn.execute_batch(
        "CREATE TEMP TRIGGER block_pending_store_10408
         BEFORE INSERT ON memories
         WHEN NEW.title = 'pending-store-10408'
         BEGIN
             SELECT RAISE(ABORT, 'pending store insert blocked 10408');
         END;",
    )
    .expect("install pending trigger");
    let err_exec = db::execute_pending_action(&conn, &pending_id)
        .expect_err("blocked pending store insert must fail");
    assert!(
        format!("{err_exec:#}").contains("pending store insert blocked 10408"),
        "expected trigger error, got: {err_exec:#}"
    );
    assert_eq!(
        ledger_count(&conn),
        1,
        "#10408: failed pending store execution must roll back ledger to prior count"
    );
    conn.execute_batch("DROP TRIGGER temp.block_pending_store_10408;")
        .expect("drop pending trigger");

    // Clean execution seals inside txn and lands verifiable agent_attested row.
    let stored_id = db::execute_pending_action(&conn, &pending_id)
        .expect("pending store execute must succeed")
        .expect("stored id");
    assert_eq!(ledger_count(&conn), 2);
    let stored = db::get(&conn, &stored_id)
        .expect("get stored")
        .expect("stored exists");
    assert_signature_verifies(&conn, &stored, "SEC-1 approved pending store");

    // P2-SEC-1 / HIGH-1: replaying an unsigned approved store with the same
    // `(title, namespace)` must re-seal over the surviving row's preserved
    // `created_at` so strict cryptographic verification still passes.
    let pending_dup_id = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        AGENT_SYNTH_10408,
        &mk_unsigned_payload(
            "pending-store-10408",
            "Updated pending store body on collision 10408.",
        ),
    )
    .expect("queue duplicate-title unsigned pending store");
    db::decide_pending_action(&conn, &pending_dup_id, true, approver)
        .expect("approve duplicate pending store");
    let replayed_id = db::execute_pending_action(&conn, &pending_dup_id)
        .expect("same-owner duplicate pending store must update and re-seal")
        .expect("replayed id");
    assert_eq!(replayed_id, stored_id);
    let replayed = db::get(&conn, &replayed_id)
        .expect("get replayed")
        .expect("replayed exists");
    assert_eq!(replayed.created_at, stored.created_at);
    assert_eq!(
        replayed.content,
        "Updated pending store body on collision 10408."
    );
    assert_signature_verifies(&conn, &replayed, "P2-SEC-1 pending collision reseal");
    assert_eq!(ledger_count(&conn), 3);

    // Cross-agent `(title, namespace)` collision during pending store execute must fail closed.
    let foreign_now = attest::now_attestable_rfc3339();
    let foreign_row = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: "foreign-owned-pending-10408".to_string(),
        content: "Foreign agent row 10408.".to_string(),
        created_at: foreign_now.clone(),
        updated_at: foreign_now,
        metadata: json!({ crate::META_KEY_AGENT_ID: "ai:other-owner-10408" }),
        ..Memory::default()
    };
    let foreign_id = db::insert(&conn, &foreign_row).expect("seed foreign row");
    let pending_foreign_id = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        AGENT_SYNTH_10408,
        &mk_unsigned_payload(
            "foreign-owned-pending-10408",
            "Attempted cross-owner overwrite via pending approval.",
        ),
    )
    .expect("queue cross-owner pending store");
    db::decide_pending_action(&conn, &pending_foreign_id, true, approver)
        .expect("approve foreign collision pending");
    let err_foreign = db::execute_pending_action(&conn, &pending_foreign_id)
        .expect_err("cross-owner collision during pending execute must fail closed");
    assert!(
        format!("{err_foreign:#}").contains(session_signer::SEAL_REFUSAL_PREFIX),
        "expected SEAL_REFUSAL_PREFIX on cross-owner collision, got: {err_foreign:#}"
    );
    assert_eq!(
        db::get(&conn, &foreign_id)
            .expect("get foreign")
            .expect("foreign exists")
            .content,
        "Foreign agent row 10408."
    );
    assert_eq!(
        ledger_count(&conn),
        3,
        "cross-owner refusal adds 0 ledger rows"
    );

    // Unkeyed `memory_store` carrying forged `metadata.write_signature` MUST
    // scrub `write_signature` before queueing `pending_actions.payload` so it
    // cannot smuggle a stray signature past `prepare_pending_store_memory`.
    let unkeyed_forger = "ai:unkeyed-forger-10408";
    db::register_agent(&conn, unkeyed_forger, "nhi", &[]).expect("register unkeyed forger");
    let queued_unkeyed = call_mcp_store(
        &conn,
        &json!({
            "title": "unkeyed-forged-sig-10408",
            "content": "Unkeyed store smuggling forged metadata.write_signature.",
            "namespace": ns,
            "agent_id": unkeyed_forger,
            "metadata": {
                "attest_level": "agent_attested",
                "write_signature": "Zm9yZ2VkLXVua2V5ZWQ="
            }
        }),
    )
    .expect("approve policy queues unkeyed pending store");
    let unkeyed_pending_id = queued_unkeyed["pending_id"]
        .as_str()
        .expect("unkeyed_pending_id")
        .to_string();
    let unkeyed_pa = db::get_pending_action(&conn, &unkeyed_pending_id)
        .expect("get unkeyed pending")
        .expect("unkeyed pending exists");
    assert_eq!(
        unkeyed_pa.payload["metadata"]["attest_level"].as_str(),
        Some("claimed"),
        "#10408: unkeyed pending store must downgrade forged attest_level to claimed"
    );
    assert!(
        unkeyed_pa.payload["metadata"]
            .get("write_signature")
            .is_none(),
        "#10408: unkeyed pending store must scrub forged metadata.write_signature"
    );

    // A raw unsigned pending row carrying `attest_level="claimed"` + a stray
    // forged `write_signature` for the session-covered agent must NOT bypass
    // `session_signer` sealing via `prepare_pending_store_memory`.
    let mut stray_sig_payload = mk_unsigned_payload(
        "stray-sig-covered-10408",
        "Claimed pending row carrying stray forged write_signature.",
    );
    stray_sig_payload["metadata"]["write_signature"] = json!("Zm9yZ2VkLXN0cmF5");
    let stray_pending_id = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        AGENT_SYNTH_10408,
        &stray_sig_payload,
    )
    .expect("queue stray-sig pending store");
    db::decide_pending_action(&conn, &stray_pending_id, true, approver)
        .expect("approve stray-sig pending");
    let stray_stored_id = db::execute_pending_action(&conn, &stray_pending_id)
        .expect("stray-sig pending must scrub and session-seal cleanly")
        .expect("stray stored id");
    let stray_stored = db::get(&conn, &stray_stored_id)
        .expect("get stray stored")
        .expect("stray stored exists");
    assert_ne!(
        stray_stored
            .metadata
            .get("write_signature")
            .and_then(serde_json::Value::as_str),
        Some("Zm9yZ2VkLXN0cmF5"),
        "#10408: stray forged write_signature must be replaced with genuine session seal"
    );
    assert_signature_verifies(&conn, &stray_stored, "#10408 stray-sig scrubbed + sealed");
    assert_eq!(ledger_count(&conn), 4);

    // Revoking key before approving an unsigned pending store must fail closed (0 new rows).
    let pending_id2 = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        AGENT_SYNTH_10408,
        &mk_unsigned_payload(
            "pending-store-revoked-10408",
            "Must refuse on approval after key revoke 10408.",
        ),
    )
    .expect("queue second unsigned pending store");
    db::decide_pending_action(&conn, &pending_id2, true, approver).expect("approve pending 2");
    revoke_agent_pubkey_out_of_band(&db_path, AGENT_SYNTH_10408);
    let err_revoked = db::execute_pending_action(&conn, &pending_id2)
        .expect_err("revoked key must fail closed on pending store execute");
    assert!(
        format!("{err_revoked:#}").contains(session_signer::SEAL_REFUSAL_PREFIX),
        "expected SEAL_REFUSAL_PREFIX, got: {err_revoked:#}"
    );
    assert_eq!(ledger_count(&conn), 4, "no new ledger row on revoked key");
    // Revoked key at keyed stdio queue time must ALSO fail closed and leave 0 new pending/ledger rows.
    let err_queue_revoked = call_mcp_store(
        &conn,
        &json!({
            "title": "pending-store-queue-revoked-10408",
            "content": "Must refuse at queue time after key revoke 10408.",
            "namespace": ns,
            "agent_id": AGENT_SYNTH_10408,
        }),
    )
    .expect_err("revoked key must fail closed when queueing signed pending store");
    assert!(
        err_queue_revoked.contains(session_signer::SEAL_REFUSAL_PREFIX)
            || err_queue_revoked.contains("ATTESTATION_FAILED: row attestation (#10040)"),
        "expected fail-closed attestation refusal at queue time, got: {err_queue_revoked}"
    );
    assert_eq!(
        ledger_count(&conn),
        4,
        "revoked-key queue refusal adds 0 ledger rows"
    );
    crate::config::override_active_permissions_mode_for_test(crate::config::PermissionsMode::Off);
}
