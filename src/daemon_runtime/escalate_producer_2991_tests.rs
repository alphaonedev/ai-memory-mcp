// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #2991 — the L1-6 escalate PRODUCER decision
//! ([`super::route_or_block_escalated_write`]): keyless fail-closed
//! guardrail, key-enrolled routing to the signed-approval gate, and the
//! single-use CID-bound post-quorum replay exemption. Exercised directly
//! (no process-global hook install needed).
use super::route_or_block_escalated_write;
use crate::models::Memory;

fn mem(ns: &str, content: &str) -> Memory {
    Memory {
        namespace: ns.to_string(),
        title: "t".to_string(),
        content: content.to_string(),
        metadata: serde_json::json!({ "agent_id": "ai:worker" }),
        ..Memory::default()
    }
}

fn approver_pubkey_b64(seed: u8) -> String {
    use base64::Engine as _;
    let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_bytes())
}

mod escalate_under_write_lock_4116_tests;
fn set_approver_env(key: Option<&str>) {
    let env = crate::approvals::signed::APPROVER_PUBKEYS_ENV;
    // SAFETY: only called in an env-isolated single-test child (#2991/#4116 cells).
    unsafe { std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY") };
    key.map_or_else(
        || unsafe { std::env::remove_var(env) },
        |k| unsafe { std::env::set_var(env, k) },
    );
}

#[test]
fn keyless_escalation_blocks_without_queuing_a_pending() {
    // Env-isolated: asserts the KEYLESS state, so no concurrent test's
    // approver-key env may leak in.
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::escalate_producer_2991_tests::keyless_escalation_blocks_without_queuing_a_pending",
    ) {
        return;
    }
    set_approver_env(None);
    // Also neutralise any on-disk operator key so the fleet is TRULY keyless
    // (a dev host may have staged an operator.key.pub).
    let _no_pk = crate::governance::rules_store::force_no_operator_pubkey_for_test();
    let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open");
    let m = mem("keyless-ns", "body-keyless");
    let r = route_or_block_escalated_write(&conn, &m, "ai:worker", "rule-kl", "escalated");
    assert!(r.is_err(), "keyless escalation must fail closed (block)");
    let pend = crate::db::list_pending_actions(&conn, Some("pending"), 100).expect("list");
    assert!(
        pend.is_empty(),
        "the keyless guardrail must NOT queue an un-approvable pending: {pend:?}"
    );
}

#[test]
fn keyed_escalation_queues_store_signed_pending_and_blocks() {
    if crate::config::run_env_isolated_child_or_spawn(
        "daemon_runtime::escalate_producer_2991_tests::keyed_escalation_queues_store_signed_pending_and_blocks",
    ) {
        return;
    }
    set_approver_env(Some(&approver_pubkey_b64(9)));
    let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open");
    let m = mem("gov-ns", "body-keyed");
    let r = route_or_block_escalated_write(&conn, &m, "ai:worker", "rule-kd", "escalated reason");
    let err = r.expect_err("keyed escalation blocks the current write (queued for approval)");
    assert!(
        err.contains("pending_id="),
        "block message names the queued pending: {err}"
    );
    let pend = crate::db::list_pending_actions(&conn, Some("pending"), 100).expect("list");
    assert_eq!(pend.len(), 1, "exactly one signed-approval pending queued");
    assert_eq!(pend[0].action_type, "store", "queued as a store replay");
    assert!(
        crate::approvals::signed::pending_requires_signed_approval(&pend[0].payload),
        "queued pending must carry the signed-approval requirement"
    );
    // Byte-shape: the payload deserializes back to the same Memory.
    let back: Memory =
        serde_json::from_value(pend[0].payload.clone()).expect("payload is a Memory");
    assert_eq!(back.content, "body-keyed");
    assert_eq!(back.namespace, "gov-ns");
    set_approver_env(None);
}

#[test]
fn matching_exemption_lets_the_approved_replay_through() {
    // Env-independent: the exemption short-circuits BEFORE the keyless/route
    // steps, and the CID is unique to this test's content.
    let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open");
    let m = mem("exempt-prod-ns", "body-exempt-unique");
    let cid = crate::approvals::signed::execution_exemption_cid(&m);
    let _guard = crate::approvals::signed::register_execution_exemption("pa-replay", &cid);
    let r = route_or_block_escalated_write(&conn, &m, "ai:worker", "rule-ex", "escalated");
    assert!(
        r.is_ok(),
        "a matching exemption must let the approved replay through once"
    );
    let pend = crate::db::list_pending_actions(&conn, Some("pending"), 100).expect("list");
    assert!(
        pend.is_empty(),
        "the exemption path must not queue a new pending: {pend:?}"
    );
}

#[test]
fn nonmatching_exemption_never_admits_a_different_write() {
    // Env-independent: whether or not keys are enrolled, a write whose CID
    // is not the registered one is BLOCKED (routed or hard-blocked) — never
    // admitted through a foreign exemption (the CWE-306 replay class).
    let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open");
    let other = mem("exempt-prod-ns2", "the-DIFFERENT-approved-content");
    let _guard = crate::approvals::signed::register_execution_exemption(
        "pa-other",
        &crate::approvals::signed::execution_exemption_cid(&other),
    );
    let m = mem("exempt-prod-ns2", "an-unapproved-write");
    let r = route_or_block_escalated_write(&conn, &m, "ai:worker", "rule-nm", "escalated");
    assert!(
        r.is_err(),
        "a non-matching exemption must never admit a different write"
    );
}
