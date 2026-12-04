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

/// Open a fresh file-backed DB in a `TempDir`, anchor + bind `AGENT_SYNTH_10408`
/// BEFORE installing the session signer (#10012 / #10171), then re-open so the
/// returned `Connection` is armed with the `#10012` write-seal funnel.
fn open_armed_bound_db() -> (tempfile::TempDir, std::path::PathBuf, Connection) {
    let kp = keypair::generate(AGENT_SYNTH_10408).expect("keypair");
    let anchor_dir = keypair::resolved_default_key_dir_path().expect("child key dir");
    keypair::save(&kp, &anchor_dir).expect("anchor keypair");
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("synth-10408.db");
    {
        let boot = db::open(&path).expect("boot open");
        db::register_agent(&boot, AGENT_SYNTH_10408, "nhi", &[]).expect("register");
        db::bind_agent_pubkey_with_keypair(&boot, AGENT_SYNTH_10408, &kp).expect("bind");
    }
    assert_eq!(
        session_signer::install_for_lib_test(AGENT_SYNTH_10408, kp),
        AGENT_SYNTH_10408
    );
    let conn = db::open(&path).expect("open armed db");
    (dir, path, conn)
}

/// Revoke `agent_id`'s bound pubkey on an out-of-band unarmed SQLite handle
/// (simulating an operator CLI revoke; an armed session handle refuses revoking
/// its own key at `#10040` commit time).
fn revoke_agent_pubkey_out_of_band(db_path: &Path, agent_id: &str) {
    let admin = Connection::open(db_path).expect("open unarmed admin handle");
    admin
        .busy_timeout(std::time::Duration::from_secs(5))
        .expect("admin busy_timeout");
    db::revoke_agent_pubkey(&admin, agent_id).expect("revoke bound key out-of-band");
}

#[test]
fn synthesis_update_post_reseal_delete_failure_rolls_back_ledger_rows_10408() {
    if crate::config::run_env_isolated_child_or_spawn(
        "mcp::store::synthesis::reseal_txn_10408_tests::synthesis_update_post_reseal_delete_failure_rolls_back_ledger_rows_10408",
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

/// #10408 (P3-SEC-1, P3-SEC-2, P3-SEC-3): verify `execute_pending_action_gated`
/// `"store"` session-signer path enforces:
/// 1. `AI_MEMORY_REQUIRE_WHY_TRACE=1` on same-owner `(title, namespace)` collisions.
/// 2. `metadata.agent_id` parity with `pa.requested_by` (refuses mismatched
///    `metadata.agent_id` even when top-level `agent_id` matches, and stamps
///    `metadata.agent_id` when omitted).
/// 3. Pre-lookup `redact_before_sign` so idempotent replay matches the redacted
///    title under `AI_MEMORY_SECRET_SCREEN_MODE=redact`.
#[test]
fn pending_store_collision_enforces_why_trace_agent_id_and_redaction_10408() {
    const CHILD_ROLE_ENV: &str = "AI_MEMORY_TEST_10408_PENDING_P3_CHILD";
    const CHILD_DB_ENV: &str = "AI_MEMORY_TEST_10408_PENDING_P3_DB";
    const EXACT_PATH: &str = "mcp::store::synthesis::reseal_txn_10408_tests::pending_store_collision_enforces_why_trace_agent_id_and_redaction_10408";
    let approver = "ai:approver-p3-10408";
    let unkeyed_strict_agent = "ai:unkeyed-strict-10408";
    if std::env::var(CHILD_ROLE_ENV).as_deref() != Ok("child") {
        let _ = crate::identity::test_key_dir::install();
        let sandbox = crate::test_support::TestSandbox::new();
        let db_file = sandbox.root().join("p3_pending_10408.db");
        {
            let conn = db::open(&db_file).expect("open seed db");
            db::register_agent(&conn, AGENT_SYNTH_10408, "nhi", &[]).expect("register");
            db::register_agent(&conn, approver, "nhi", &[]).expect("register approver");
            db::register_agent(&conn, unkeyed_strict_agent, "nhi", &[])
                .expect("register unkeyed strict agent");
        }
        let output = crate::test_support::SandboxedTestChild::new(
            "tests::pending_store_collision_enforces_why_trace_agent_id_and_redaction_10408",
            &sandbox,
        )
        .args(["--exact", EXACT_PATH, "--nocapture", "--test-threads=1"])
        .env(CHILD_ROLE_ENV, "child")
        .env(CHILD_DB_ENV, &db_file)
        .env(db::REQUIRE_WHY_TRACE_ENV, "1")
        .env("AI_MEMORY_SECRET_SCREEN_MODE", "redact")
        .env("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "1")
        .run_bounded(
            crate::test_support::TEST_CHILD_TIMEOUT,
            "pending_store_collision_10408",
        )
        .expect("spawn isolated child");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed") && !stdout.contains("0 passed"),
            "child test failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        return;
    }

    let kp = keypair::generate(AGENT_SYNTH_10408).expect("keypair");
    // #10171: provision the agent's public key in the child's isolated
    // out-of-database trust anchor (empty key dir is refused fail-closed).
    let anchor_dir = keypair::resolved_default_key_dir_path().expect("child key dir");
    keypair::save(&kp, &anchor_dir).expect("anchor keypair");
    crate::secret_screen::set_screen_mode(crate::secret_screen::SecretScreenMode::Redact);
    let db_path = std::env::var(CHILD_DB_ENV).expect("child db path");
    let ns = "approve-p3-10408";
    let entity_probe = format!("{}-{}-{}", "sk", "proj", "ZyXwVu9876543210ZyXwVu9876");
    let victim_raw = format!("victim-entity-secret-{entity_probe}");
    let victim_redacted = crate::secret_screen::redact_for_storage(&victim_raw)
        .expect("secret screen must redact victim_raw");
    // #10012: bind BEFORE installing the session signer, and seed the foreign
    // victim row on the unkeyed setup connection before arming the write-seal
    // funnel (under AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1 an armed connection
    // refuses writing a row owned by a different agent).
    let victim_id = {
        let boot = db::open(Path::new(&db_path)).expect("open seeded db for bind");
        db::bind_agent_pubkey_with_keypair(&boot, AGENT_SYNTH_10408, &kp).expect("bind");
        let victim_now = attest::now_attestable_rfc3339();
        let victim_mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: ns.to_string(),
            title: victim_redacted,
            content: "Victim non-entity body untouched.".to_string(),
            created_at: victim_now.clone(),
            updated_at: victim_now,
            metadata: json!({
                crate::META_KEY_AGENT_ID: "ai:victim-owner-10408",
                "why_trace": "victim row"
            }),
            ..Memory::default()
        };
        db::insert(&boot, &victim_mem).expect("seed victim non-entity row")
    };
    assert_eq!(
        session_signer::install_for_lib_test(AGENT_SYNTH_10408, kp.clone()),
        AGENT_SYNTH_10408
    );
    let conn = db::open(Path::new(&db_path)).expect("open seeded db");

    let mk_payload = |title: &str, content: &str, metadata: serde_json::Value| {
        let now = attest::now_attestable_rfc3339();
        serde_json::to_value(Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: ns.to_string(),
            title: title.to_string(),
            content: content.to_string(),
            metadata,
            created_at: now.clone(),
            updated_at: now,
            ..Memory::default()
        })
        .expect("serialize memory payload")
    };

    // P3-SEC-2 + P3-SEC-3: direct pending store with omitted `metadata.agent_id`
    // and a credential-shaped value in title + valid `why_trace` stamps
    // `metadata.agent_id == requested_by`, redacts title, and seals cleanly.
    let redacted_probe = format!("{}-{}-{}", "sk", "proj", "AbCdEf0123456789AbCdEf0123");
    let raw_title = format!("pending-secret-title {redacted_probe}");
    let seed_payload = mk_payload(
        &raw_title,
        "Initial approved body with why_trace.",
        json!({ "why_trace": "approved seed for P3-SEC-1/2/3" }),
    );
    let pa_seed = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        AGENT_SYNTH_10408,
        &seed_payload,
    )
    .expect("create seed pending");
    db::decide_pending_action(&conn, &pa_seed, true, approver).expect("approve seed");
    let stored_id = db::execute_pending_action(&conn, &pa_seed)
        .expect("execute seed pending")
        .expect("stored id");
    let stored = db::get(&conn, &stored_id).expect("get").expect("exists");
    assert_eq!(
        stored
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str),
        Some(AGENT_SYNTH_10408),
        "P3-SEC-2: omitted metadata.agent_id must be stamped with pa.requested_by"
    );
    assert!(
        !stored.title.contains(&redacted_probe),
        "P3-SEC-3: title must be redacted before persisting: {}",
        stored.title
    );
    assert_signature_verifies(&conn, &stored, "P3-SEC-2/3 seed store");
    assert_eq!(ledger_count(&conn), 1);

    // P3-SEC-1 + P3-SEC-3: same-owner collision WITHOUT `why_trace` (using raw
    // unredacted title!) must hit the collision branch via pre-lookup redaction
    // AND be refused by `consult_why_trace_gate` under `AI_MEMORY_REQUIRE_WHY_TRACE=1`.
    let no_trace_payload = mk_payload(
        &raw_title,
        "Attempted overwrite without why_trace.",
        json!({ "agent_id": AGENT_SYNTH_10408 }),
    );
    let pa_no_trace = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        AGENT_SYNTH_10408,
        &no_trace_payload,
    )
    .expect("create no-trace pending");
    db::decide_pending_action(&conn, &pa_no_trace, true, approver).expect("approve no-trace");
    let err_why = db::execute_pending_action(&conn, &pa_no_trace)
        .expect_err("P3-SEC-1: collision without why_trace must be refused");
    assert!(
        format!("{err_why:#}").contains("why_trace"),
        "expected why_trace refusal, got: {err_why:#}"
    );
    assert_eq!(
        ledger_count(&conn),
        1,
        "P3-SEC-1: refused collision must leave 0 new ledger rows"
    );
    let after_refusal = db::get(&conn, &stored_id).expect("get").expect("exists");
    assert_eq!(
        after_refusal.content,
        "Initial approved body with why_trace."
    );

    // P3-SEC-3 positive replay: same raw unredacted title WITH `why_trace` matches
    // the redacted row in place, updates it, and re-seals cleanly.
    let replay_payload = mk_payload(
        &raw_title,
        "Updated approved body with why_trace.",
        json!({ "why_trace": "legit replay update" }),
    );
    let pa_replay = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        AGENT_SYNTH_10408,
        &replay_payload,
    )
    .expect("create replay pending");
    db::decide_pending_action(&conn, &pa_replay, true, approver).expect("approve replay");
    let replayed_id = db::execute_pending_action(&conn, &pa_replay)
        .expect("P3-SEC-3: redacted title replay with why_trace must succeed")
        .expect("replayed id");
    assert_eq!(replayed_id, stored_id);
    let replayed = db::get(&conn, &replayed_id).expect("get").expect("exists");
    assert_eq!(replayed.content, "Updated approved body with why_trace.");
    assert_signature_verifies(&conn, &replayed, "P3-SEC-3 redacted replay");
    assert_eq!(ledger_count(&conn), 2);

    // P3-SEC-2 negative: mismatched `metadata.agent_id` alongside matching top-level
    // `agent_id` (which short-circuits `verify_payload_agent_id`) must fail closed
    // with `ApproverLaundering` and add 0 ledger rows.
    let mut spoofed_payload = mk_payload(
        "spoofed-meta-agent-10408",
        "Spoofed metadata.agent_id body.",
        json!({
            "agent_id": "ai:impersonated-victim-10408",
            "why_trace": "spoof attempt"
        }),
    );
    spoofed_payload
        .as_object_mut()
        .expect("payload obj")
        .insert("agent_id".to_string(), json!(AGENT_SYNTH_10408));
    let pa_spoof = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        AGENT_SYNTH_10408,
        &spoofed_payload,
    )
    .expect("create spoofed pending");
    db::decide_pending_action(&conn, &pa_spoof, true, approver).expect("approve spoofed");
    let err_spoof = db::execute_pending_action(&conn, &pa_spoof)
        .expect_err("P3-SEC-2: mismatched metadata.agent_id must fail closed");
    assert!(
        err_spoof
            .downcast_ref::<db::StorageError>()
            .is_some_and(|e| matches!(e, db::StorageError::ApproverLaundering { .. })),
        "expected StorageError::ApproverLaundering, got: {err_spoof:#}"
    );
    assert_eq!(
        ledger_count(&conn),
        2,
        "P3-SEC-2: spoofed write adds 0 ledger rows"
    );
    // P4-CODE-M1 / P4-SEC-2: refusal must also append the S5-H4 signed audit event.
    let audit_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            rusqlite::params!["pending_action.refused_agent_id_mismatch"],
            |r| r.get(0),
        )
        .expect("count signed_events");
    assert_eq!(
        audit_rows, 1,
        "P4-CODE-M1: metadata.agent_id mismatch refusal must emit signed_events audit row"
    );

    // P4-SEC-1: entity_register under SecretScreenMode::Redact must:
    // (a) match its own redacted canonical_name on idempotent re-register (0 extra ledger rows,
    //     signature stays strictly valid), and
    // (b) detect a non-entity row occupying the redacted title, returning UniqueConflict (409)
    //     without overwriting the victim row or spending a ledger row.
    let entity_raw = format!("entity-secret-{entity_probe}");
    let ent_reg = db::entity_register(
        &conn,
        &entity_raw,
        ns,
        &[],
        &json!({ "why_trace": "P4-SEC-1 redact entity seed" }),
        Some(AGENT_SYNTH_10408),
    )
    .expect("P4-SEC-1: initial secret-bearing entity_register must succeed");
    assert!(ent_reg.created);
    assert_eq!(ledger_count(&conn), 3);
    let ent_row = db::get(&conn, &ent_reg.entity_id)
        .expect("get ent")
        .expect("ent exists");
    assert!(
        !ent_row.title.contains(&entity_probe),
        "P4-SEC-1: entity title must be redacted: {}",
        ent_row.title
    );
    assert_signature_verifies(&conn, &ent_row, "P4-SEC-1 initial entity");

    let ent_reg_2 = db::entity_register(
        &conn,
        &entity_raw,
        ns,
        &[],
        &json!({ "why_trace": "P4-SEC-1 redact entity idempotent replay" }),
        Some(AGENT_SYNTH_10408),
    )
    .expect("P4-SEC-1: re-registering raw secret-bearing entity must be idempotent");
    assert_eq!(ent_reg_2.entity_id, ent_reg.entity_id);
    assert!(!ent_reg_2.created);
    assert_eq!(
        ledger_count(&conn),
        3,
        "P4-SEC-1: idempotent redacted entity_register must spend 0 extra ledger rows"
    );
    let ent_after = db::get(&conn, &ent_reg.entity_id)
        .expect("get ent")
        .expect("ent exists");
    assert_signature_verifies(&conn, &ent_after, "P4-SEC-1 post-replay entity");

    // Victim non-entity row was seeded above before arming the session signer.
    let err_collision = db::entity_register(
        &conn,
        &victim_raw,
        ns,
        &[],
        &json!({ "why_trace": "P4-SEC-1 collision attempt" }),
        Some(AGENT_SYNTH_10408),
    )
    .expect_err("P4-SEC-1: entity_register colliding with redacted non-entity row must fail");
    assert!(
        err_collision
            .downcast_ref::<db::StorageError>()
            .is_some_and(|e| matches!(e, db::StorageError::UniqueConflict { .. })),
        "expected StorageError::UniqueConflict, got: {err_collision:#}"
    );
    assert_eq!(
        ledger_count(&conn),
        3,
        "P4-SEC-1: colliding redacted entity_register must spend 0 ledger rows"
    );
    let victim_after = db::get(&conn, &victim_id)
        .expect("get victim")
        .expect("victim exists");
    assert_eq!(victim_after.content, "Victim non-entity body untouched.");
    assert_eq!(
        victim_after
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str),
        Some("ai:victim-owner-10408")
    );

    // #10408 strict-attestation regression: an unsigned pending store for an
    // unkeyed agent carrying `attest_level="claimed"` + a stray forged
    // `write_signature` MUST NOT bypass `gate_unsigned_surface_attestation`
    // under `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`.
    let stray_unkeyed_payload = mk_payload(
        "unkeyed-stray-sig-strict-10408",
        "Claimed pending row carrying stray write_signature under strict mode.",
        json!({
            crate::META_KEY_AGENT_ID: unkeyed_strict_agent,
            "attest_level": "claimed",
            "write_signature": "Zm9yZ2VkLXN0cmljdA==",
            "why_trace": "strict stray-sig bypass regression"
        }),
    );
    let pa_strict_stray = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        unkeyed_strict_agent,
        &stray_unkeyed_payload,
    )
    .expect("queue unkeyed stray-sig pending");
    db::decide_pending_action(&conn, &pa_strict_stray, true, approver)
        .expect("approve unkeyed stray-sig pending");
    let err_strict_stray = db::execute_pending_action(&conn, &pa_strict_stray)
        .expect_err("stray write_signature on claimed pending row must refuse under REQUIRE=1");
    assert!(
        format!("{err_strict_stray:#}").contains("ATTESTATION_FAILED"),
        "expected ATTESTATION_FAILED under strict mode, got: {err_strict_stray:#}"
    );
    assert!(
        db::find_by_title_namespace(&conn, "unkeyed-stray-sig-strict-10408", ns, None)
            .expect("lookup strict stray")
            .is_none(),
        "refused strict stray-sig pending row must not land in memories"
    );
}

/// #10408 / #9953 F2: direct SQLite+Postgres parity unit test for
/// `storage::prepare_pending_store_memory`.
#[test]
fn prepare_pending_store_memory_enforces_metadata_scrub_and_signed_preservation_10408() {
    let requester = "ai:parity-requester-10408";

    // 1. Null metadata coerces to `{}` and stamps `metadata.agent_id = requested_by`.
    let mut null_mem = Memory {
        metadata: serde_json::Value::Null,
        ..Memory::default()
    };
    let is_signed_null = crate::storage::prepare_pending_store_memory(&mut null_mem, requester)
        .expect("null metadata coerces cleanly");
    assert!(!is_signed_null);
    assert_eq!(
        null_mem
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str),
        Some(requester)
    );

    // 2. Non-object metadata fails closed with `StorageError::InvalidArgument`.
    let mut bad_mem = Memory {
        metadata: json!(["not", "an", "object"]),
        ..Memory::default()
    };
    let bad_err = crate::storage::prepare_pending_store_memory(&mut bad_mem, requester)
        .expect_err("non-object metadata must fail closed");
    assert!(
        bad_err
            .downcast_ref::<db::StorageError>()
            .is_some_and(|e| matches!(e, db::StorageError::InvalidArgument { .. })),
        "expected StorageError::InvalidArgument, got: {bad_err:#}"
    );

    // 3. `claimed` payload carrying a stray `write_signature` returns `Ok(false)`
    // and scrubs BOTH `attest_level` and `write_signature` in place (protecting
    // both SQLite and PostgreSQL callers).
    let mut stray_mem = Memory {
        metadata: json!({
            "attest_level": "claimed",
            "write_signature": "Zm9yZ2VkLXBnLXN0cmF5"
        }),
        ..Memory::default()
    };
    let is_signed_stray = crate::storage::prepare_pending_store_memory(&mut stray_mem, requester)
        .expect("stray claimed payload prepares cleanly");
    assert!(!is_signed_stray);
    assert!(stray_mem.metadata.get("attest_level").is_none());
    assert!(stray_mem.metadata.get("write_signature").is_none());
    assert_eq!(
        stray_mem
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str),
        Some(requester)
    );

    // 4. Verified `agent_attested` payload with valid RFC3339 `created_at`
    // returns `Ok(true)` and preserves `created_at` and `write_signature` verbatim.
    let signed_ts = "2026-12-01T12:00:00.123456+00:00";
    let mut signed_mem = Memory {
        created_at: signed_ts.to_string(),
        metadata: json!({
            "attest_level": "agent_attested",
            "write_signature": "dmFsaWQtc2ln"
        }),
        ..Memory::default()
    };
    let is_signed = crate::storage::prepare_pending_store_memory(&mut signed_mem, requester)
        .expect("signed payload prepares cleanly");
    assert!(is_signed);
    assert_eq!(signed_mem.created_at, signed_ts);
    assert_eq!(
        signed_mem
            .metadata
            .get("write_signature")
            .and_then(serde_json::Value::as_str),
        Some("dmFsaWQtc2ln")
    );
    assert_eq!(
        signed_mem
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str),
        Some(requester)
    );
}
