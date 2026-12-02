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
    db::revoke_agent_pubkey(&conn, AGENT_SYNTH_10408).expect("revoke bound key");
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

fn assert_signature_verifies(conn: &Connection, mem: &Memory, what: &str) {
    use base64::Engine as _;
    assert_eq!(
        mem.metadata["attest_level"].as_str(),
        Some("agent_attested"),
        "{what}: attest_level"
    );
    let sig_b64 = mem.metadata["write_signature"]
        .as_str()
        .unwrap_or_else(|| panic!("{what}: missing write_signature"));
    let sig = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .expect("decode base64 sig");
    let bound = db::agent_pubkey(conn, AGENT_SYNTH_10408)
        .expect("bound pubkey")
        .expect("pubkey exists");
    let mut check = mem.clone();
    let level = attest::stamp_attestation(
        &mut check,
        AGENT_SYNTH_10408,
        Some(&bound),
        Some(&sig),
        true,
    )
    .unwrap_or_else(|e| panic!("{what}: strict signature verification failed: {e}"));
    assert_eq!(
        level,
        crate::identity::verify::AttestLevel::AgentAttested,
        "{what}: strict verify must yield AgentAttested"
    );
}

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
        "mcp::store::synthesis::reseal_txn_10408_tests::pending_store_approve_seals_scrubs_forged_and_rolls_back_10408",
    ) {
        return;
    }
    let kp = keypair::generate(AGENT_SYNTH_10408).expect("keypair");
    assert_eq!(
        session_signer::install_for_lib_test(AGENT_SYNTH_10408, kp.clone()),
        AGENT_SYNTH_10408
    );
    let conn = db::open(Path::new(":memory:")).expect("open in-memory db");
    db::register_agent(&conn, AGENT_SYNTH_10408, "nhi", &[]).expect("register");
    db::bind_agent_pubkey_with_keypair(&conn, AGENT_SYNTH_10408, &kp).expect("bind");
    let approver = "ai:approver-10408";
    db::register_agent(&conn, approver, "nhi", &[]).expect("register approver");

    let ns = "approve-ns-10408";
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    install_approve_write_policy(&conn, ns);

    // Queue a pending store carrying FORGED caller attestation keys.
    let queued = call_mcp_store(
        &conn,
        &json!({
            "title": "pending-store-10408",
            "content": "Pending store body for #10408 SEC-1.",
            "namespace": ns,
            "agent_id": AGENT_SYNTH_10408,
            "metadata": {
                "attest_level": "agent_attested",
                "write_signature": "Zm9yZ2VkLXNpZw=="
            }
        }),
    )
    .expect("approve policy queues pending store");
    assert_eq!(queued["status"].as_str(), Some("pending"));
    let pending_id = queued["pending_id"]
        .as_str()
        .expect("pending_id")
        .to_string();
    assert_eq!(
        ledger_count(&conn),
        0,
        "#10408: queued pending store must leave 0 ledger rows"
    );
    let pa = db::get_pending_action(&conn, &pending_id)
        .expect("get pending")
        .expect("pending exists");
    assert_eq!(
        pa.payload["metadata"]["attest_level"].as_str(),
        Some("claimed"),
        "#10408: queued pending payload must scrub forged agent_attested to claimed"
    );
    assert!(
        pa.payload["metadata"].get("write_signature").is_none(),
        "#10408: queued pending payload must scrub forged write_signature"
    );

    db::decide_pending_action(&conn, &pending_id, true, approver).expect("approve pending");

    // Post-seal failure during pending execution must roll back ledger to 0.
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
        0,
        "#10408: failed pending store execution must roll back ledger to 0"
    );
    conn.execute_batch("DROP TRIGGER temp.block_pending_store_10408;")
        .expect("drop pending trigger");

    // Clean execution seals inside txn and lands verifiable agent_attested row.
    let stored_id = db::execute_pending_action(&conn, &pending_id)
        .expect("pending store execute must succeed")
        .expect("stored id");
    assert_eq!(ledger_count(&conn), 1);
    let stored = db::get(&conn, &stored_id)
        .expect("get stored")
        .expect("stored exists");
    assert_signature_verifies(&conn, &stored, "SEC-1 approved pending store");

    // P2-SEC-1 / HIGH-1: replaying the same approved store (or approving a second
    // store with the same `(title, namespace)`) must re-seal over the surviving row's
    // preserved `created_at` so strict cryptographic verification still passes.
    let queued_dup = call_mcp_store(
        &conn,
        &json!({
            "title": "pending-store-10408",
            "content": "Updated pending store body on collision 10408.",
            "namespace": ns,
            "agent_id": AGENT_SYNTH_10408,
        }),
    )
    .expect("queue duplicate-title pending store");
    let pending_dup_id = queued_dup["pending_id"]
        .as_str()
        .expect("pending_dup_id")
        .to_string();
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
    assert_eq!(ledger_count(&conn), 2);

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
    let queued_foreign = call_mcp_store(
        &conn,
        &json!({
            "title": "foreign-owned-pending-10408",
            "content": "Attempted cross-owner overwrite via pending approval.",
            "namespace": ns,
            "agent_id": AGENT_SYNTH_10408,
        }),
    )
    .expect("queue cross-owner pending store");
    let pending_foreign_id = queued_foreign["pending_id"]
        .as_str()
        .expect("pending_foreign_id")
        .to_string();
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
        2,
        "cross-owner refusal adds 0 ledger rows"
    );

    // Revoking key before approving a second pending store must fail closed (0 new rows).
    let queued2 = call_mcp_store(
        &conn,
        &json!({
            "title": "pending-store-revoked-10408",
            "content": "Must refuse on approval after key revoke 10408.",
            "namespace": ns,
            "agent_id": AGENT_SYNTH_10408,
        }),
    )
    .expect("queue second pending store");
    let pending_id2 = queued2["pending_id"]
        .as_str()
        .expect("pending_id2")
        .to_string();
    db::decide_pending_action(&conn, &pending_id2, true, approver).expect("approve pending 2");
    db::revoke_agent_pubkey(&conn, AGENT_SYNTH_10408).expect("revoke key");
    let err_revoked = db::execute_pending_action(&conn, &pending_id2)
        .expect_err("revoked key must fail closed on pending store execute");
    assert!(
        format!("{err_revoked:#}").contains(session_signer::SEAL_REFUSAL_PREFIX),
        "expected SEAL_REFUSAL_PREFIX, got: {err_revoked:#}"
    );
    assert_eq!(ledger_count(&conn), 2, "no new ledger row on revoked key");
    crate::config::override_active_permissions_mode_for_test(crate::config::PermissionsMode::Off);
}

/// #10408 (SEC-2 + HIGH-1): verify Stage-2 `SessionSealed` normalizes nanosecond
/// `created_at` to storage-stable µs-RFC3339 so synthesis provenance `reseal_row_sync`
/// succeeds and produces a strictly verifiable signature.
#[test]
fn stage2_session_sealed_normalizes_nanosecond_created_at_for_synthesis_10408() {
    if crate::config::run_env_isolated_child_or_spawn(
        "mcp::store::synthesis::reseal_txn_10408_tests::stage2_session_sealed_normalizes_nanosecond_created_at_for_synthesis_10408",
    ) {
        return;
    }
    let kp = keypair::generate(AGENT_SYNTH_10408).expect("keypair");
    assert_eq!(
        session_signer::install_for_lib_test(AGENT_SYNTH_10408, kp.clone()),
        AGENT_SYNTH_10408
    );
    let conn = db::open(Path::new(":memory:")).expect("open in-memory db");
    db::register_agent(&conn, AGENT_SYNTH_10408, "nhi", &[]).expect("register");
    db::bind_agent_pubkey_with_keypair(&conn, AGENT_SYNTH_10408, &kp).expect("bind");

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
    super::super::prepare_session_sealed_memory(&mut incoming_mem);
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
