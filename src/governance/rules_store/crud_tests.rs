// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `governance_rules` CRUD and signed mutation transactions.

use super::tests::{fresh_conn, make_rule, signed_rule};
use super::*;

#[test]
fn insert_then_get_roundtrip() {
    let conn = fresh_conn();
    let rule = make_rule("R1", "bash", true);
    insert(&conn, &rule).unwrap();
    let got = get(&conn, "R1").unwrap();
    assert_eq!(got.as_ref(), Some(&rule));
}

#[test]
fn get_returns_none_when_missing() {
    let conn = fresh_conn();
    assert_eq!(get(&conn, "nope").unwrap(), None);
}

#[test]
fn insert_duplicate_id_errors() {
    let conn = fresh_conn();
    let rule = make_rule("R1", "bash", true);
    insert(&conn, &rule).unwrap();
    assert!(insert(&conn, &rule).is_err());
}

#[test]
fn list_orders_by_id_ascending() {
    let conn = fresh_conn();
    insert(&conn, &make_rule("R3", "bash", true)).unwrap();
    insert(&conn, &make_rule("R1", "bash", true)).unwrap();
    insert(&conn, &make_rule("R2", "bash", true)).unwrap();
    let all = list(&conn).unwrap();
    let ids: Vec<&str> = all.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, vec!["R1", "R2", "R3"]);
}

#[test]
fn list_enabled_by_kind_filters_correctly() {
    // #1263 — on dev hosts where the operator already has an
    // `operator.key.pub` configured, the substrate's enrichment
    // hook reads + applies signed-rule semantics that this test
    // doesn't seed; the result is a spurious failure isolated to
    // dev hosts. Pin the no-pubkey posture via the RAII guard
    // pattern documented in `governance/agent_action.rs::no_operator_pubkey`.
    let _no_pubkey = force_no_operator_pubkey_for_test();
    let conn = fresh_conn();
    insert(&conn, &make_rule("R1", "bash", true)).unwrap();
    insert(&conn, &make_rule("R2", "bash", false)).unwrap();
    insert(&conn, &make_rule("R3", "filesystem_write", true)).unwrap();
    let bash_rules = list_enabled_by_kind(&conn, "bash").unwrap();
    assert_eq!(bash_rules.len(), 1);
    assert_eq!(bash_rules[0].id, "R1");
    let fs_rules = list_enabled_by_kind(&conn, "filesystem_write").unwrap();
    assert_eq!(fs_rules.len(), 1);
    assert_eq!(fs_rules[0].id, "R3");
    let other = list_enabled_by_kind(&conn, "network_request").unwrap();
    assert!(other.is_empty());
}

#[test]
fn remove_returns_true_on_hit_false_on_miss() {
    let conn = fresh_conn();
    insert(&conn, &make_rule("R1", "bash", true)).unwrap();
    assert!(remove(&conn, "R1").unwrap());
    assert!(!remove(&conn, "R1").unwrap());
    assert_eq!(get(&conn, "R1").unwrap(), None);
}

/// Build a connection carrying BOTH the `governance_rules` table
/// (from [`fresh_conn`]) and the `signed_events` audit table so the
/// [`remove_signed`] audit emission has somewhere to land.
fn fresh_conn_with_audit() -> Connection {
    let conn = fresh_conn();
    conn.execute_batch(
        "CREATE TABLE signed_events (
             id TEXT PRIMARY KEY,
             agent_id TEXT NOT NULL,
             event_type TEXT NOT NULL,
             payload_hash BLOB NOT NULL,
             signature BLOB,
             attest_level TEXT NOT NULL DEFAULT 'unsigned',
             timestamp TEXT NOT NULL,
             prev_hash BLOB,
             sequence INTEGER, cause_hash BLOB
         );
         CREATE UNIQUE INDEX idx_signed_events_sequence ON signed_events(sequence);",
    )
    .unwrap();
    conn
}

/// v0.7.0 SR regression — `remove_signed` must (1) delete the rule
/// and (2) leave an operator-signed `governance.rule_removed` row on
/// the audit chain whose signature verifies against the operator
/// pubkey over the removed rule's canonical payload hash. Pre-fix the
/// CLI called the bare `remove`, deleting the rule with zero audit
/// residue.
#[test]
fn remove_signed_emits_operator_signed_audit_event_and_deletes() {
    use ed25519_dalek::Verifier;
    let conn = fresh_conn_with_audit();
    let rule = make_rule("R1", "bash", true);
    insert(&conn, &rule).unwrap();

    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let operator_pubkey = signing.verifying_key();

    let removed = remove_signed(&conn, "R1", &signing, "operator").unwrap();
    assert!(removed, "remove_signed must report the row was deleted");
    assert_eq!(get(&conn, "R1").unwrap(), None, "rule row must be gone");

    // Exactly one audit row, of the expected type + operator level.
    let (event_type, attest_level, payload_hash, sig): (String, String, Vec<u8>, Vec<u8>) = conn
        .query_row(
            "SELECT event_type, attest_level, payload_hash, signature FROM signed_events",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            },
        )
        .expect("exactly one signed_events row must exist");
    assert_eq!(
        event_type,
        crate::signed_events::event_types::GOVERNANCE_RULE_REMOVED
    );
    assert_eq!(attest_level, OPERATOR_SIGNED_ATTEST_LEVEL);

    // payload_hash must be the SHA-256 over the removed rule's
    // canonical bytes, and the signature must verify against it.
    let expected_hash =
        crate::signed_events::payload_hash(&canonical_bytes_for_signing(&rule).unwrap());
    assert_eq!(payload_hash, expected_hash);
    assert_eq!(
        sig.len(),
        ed25519_dalek::SIGNATURE_LENGTH,
        "signature must be 64 bytes"
    );
    let mut sig_arr = [0u8; ed25519_dalek::SIGNATURE_LENGTH];
    sig_arr.copy_from_slice(&sig);
    let signature = ed25519_dalek::Signature::from_bytes(&sig_arr);
    operator_pubkey
        .verify(&payload_hash, &signature)
        .expect("operator signature over payload_hash must verify");
}

/// v0.7.0 SR regression — `remove_signed` on a missing id returns
/// `false` and emits NO audit event (no spurious chain rows).
#[test]
fn remove_signed_missing_id_returns_false_and_emits_nothing() {
    let conn = fresh_conn_with_audit();
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);

    let removed = remove_signed(&conn, "nope", &signing, "operator").unwrap();
    assert!(!removed);
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM signed_events", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0, "no audit row may be emitted for a no-op removal");
}

/// v0.9.0 §25.3 S3 (F-40) — `set_enabled_signed` DISABLE must (1)
/// flip `enabled` to false, (2) leave exactly one operator-signed
/// `governance.rule_disabled` audit row whose signature verifies over
/// the payload hash, and (3) persist a rule-column signature that
/// still verifies via `verify_rule_signature` (the L1-6 gate) over
/// the post-state canonical bytes — all atomically.
#[test]
fn set_enabled_signed_disable_emits_audit_and_flips_atomically() {
    use ed25519_dalek::Verifier;
    let conn = fresh_conn_with_audit();
    insert(&conn, &make_rule("R1", "bash", true)).unwrap();

    let signing = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    let operator_pubkey = signing.verifying_key();

    let ok = set_enabled_signed(&conn, "R1", false, &signing, "operator").unwrap();
    assert!(ok, "row must be reported updated");
    let got = get(&conn, "R1").unwrap().unwrap();
    assert!(!got.enabled, "enabled flipped to false");
    assert_eq!(got.attest_level, OPERATOR_SIGNED_ATTEST_LEVEL);

    // Rule-column signature verifies over the post-state canonical
    // bytes (the L1-6 gate keeps accepting the rule).
    verify_rule_signature(&got, &operator_pubkey)
        .expect("post-state rule signature must verify over canonical bytes");

    // Exactly one governance.rule_disabled audit row (plus the policy
    // advance row); its signature verifies over the payload hash.
    let (event_type, attest_level, payload_hash, sig): (String, String, Vec<u8>, Vec<u8>) = conn
        .query_row(
            "SELECT event_type, attest_level, payload_hash, signature FROM signed_events
             WHERE event_type = ?1",
            [crate::signed_events::event_types::GOVERNANCE_RULE_DISABLED],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            },
        )
        .expect("exactly one governance.rule_disabled row");
    assert_eq!(
        event_type,
        crate::signed_events::event_types::GOVERNANCE_RULE_DISABLED
    );
    assert_eq!(attest_level, OPERATOR_SIGNED_ATTEST_LEVEL);
    let expected_hash =
        crate::signed_events::payload_hash(&canonical_bytes_for_signing(&got).unwrap());
    assert_eq!(payload_hash, expected_hash);
    let mut sig_arr = [0u8; ed25519_dalek::SIGNATURE_LENGTH];
    sig_arr.copy_from_slice(&sig);
    operator_pubkey
        .verify(
            &payload_hash,
            &ed25519_dalek::Signature::from_bytes(&sig_arr),
        )
        .expect("event signature verifies over payload hash");
}

/// v0.9.0 §25.3 S3 — the ENABLE twin emits `governance.rule_enabled`.
#[test]
fn set_enabled_signed_enable_emits_enabled_event() {
    let conn = fresh_conn_with_audit();
    insert(&conn, &make_rule("R1", "bash", false)).unwrap();
    let signing = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);

    assert!(set_enabled_signed(&conn, "R1", true, &signing, "operator").unwrap());
    assert!(get(&conn, "R1").unwrap().unwrap().enabled);
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            [crate::signed_events::event_types::GOVERNANCE_RULE_ENABLED],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "exactly one governance.rule_enabled row");
}

/// v0.9.0 §25.3 S3 — a missing id returns false and emits NOTHING
/// (no rule event, no policy advance).
#[test]
fn set_enabled_signed_missing_id_returns_false_and_emits_nothing() {
    let conn = fresh_conn_with_audit();
    let signing = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    assert!(!set_enabled_signed(&conn, "nope", false, &signing, "operator").unwrap());
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM signed_events", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0, "no audit rows for a no-op flip");
}

/// v0.9.0 §25.3 S3 — tampering the post-state rule row (direct SQL
/// mutation after the signed flip) must fail `verify_rule_signature`.
#[test]
fn set_enabled_signed_tampered_post_state_fails_verification() {
    let conn = fresh_conn_with_audit();
    insert(&conn, &make_rule("R1", "bash", true)).unwrap();
    let signing = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    let operator_pubkey = signing.verifying_key();
    set_enabled_signed(&conn, "R1", false, &signing, "operator").unwrap();

    // Bypass the signed path: directly flip enabled back to true
    // WITHOUT re-signing. The stored signature now commits to the
    // wrong post-state and must be rejected.
    conn.execute(
        "UPDATE governance_rules SET enabled = 1 WHERE id = 'R1'",
        [],
    )
    .unwrap();
    let tampered = get(&conn, "R1").unwrap().unwrap();
    assert!(
        verify_rule_signature(&tampered, &operator_pubkey).is_err(),
        "a post-signing direct SQL mutation must fail verification"
    );
}

#[test]
fn set_enabled_toggles() {
    let conn = fresh_conn();
    insert(&conn, &make_rule("R1", "bash", false)).unwrap();
    assert!(set_enabled(&conn, "R1", true).unwrap());
    assert!(get(&conn, "R1").unwrap().unwrap().enabled);
    assert!(set_enabled(&conn, "R1", false).unwrap());
    assert!(!get(&conn, "R1").unwrap().unwrap().enabled);
}

#[test]
fn set_enabled_missing_returns_false() {
    let conn = fresh_conn();
    assert!(!set_enabled(&conn, "nope", true).unwrap());
}

#[test]
fn update_signature_persists_blob_and_attest_level() {
    let conn = fresh_conn();
    insert(&conn, &make_rule("R1", "bash", true)).unwrap();
    let sig = vec![1u8, 2, 3, 4];
    assert!(update_signature(&conn, "R1", &sig, "operator_signed").unwrap());
    let got = get(&conn, "R1").unwrap().unwrap();
    assert_eq!(got.signature, Some(sig));
    assert_eq!(got.attest_level, "operator_signed");
}

#[test]
fn update_signature_missing_returns_false() {
    let conn = fresh_conn();
    assert!(!update_signature(&conn, "nope", &[1, 2, 3], "operator_signed").unwrap());
}

#[test]
fn severity_check_constraint_rejects_unknown() {
    let conn = fresh_conn();
    let mut rule = make_rule("R1", "bash", true);
    rule.severity = "unknown".to_string();
    assert!(insert(&conn, &rule).is_err());
}

#[test]
fn set_enabled_refuses_to_flip_an_operator_signed_row_3430() {
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let pk = signing.verifying_key();
    let conn = fresh_conn();
    insert(&conn, &signed_rule("R1", false, &signing)).unwrap();

    // DENIED: the unsigned flip that produced #3430.
    let err = set_enabled(&conn, "R1", true)
        .expect_err("#3430: flipping a signed row unsigned must be refused");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("#3430") && msg.contains("set_enabled_signed"),
        "refusal must name the control + the remedy; got: {msg}"
    );
    // Fail closed: the row is untouched, so its signature still
    // verifies against the state it commits to.
    let after = get(&conn, "R1").unwrap().unwrap();
    assert!(!after.enabled, "refused write must not land");
    assert!(verify_rule_signature(&after, &pk).is_ok());

    // ALLOWED: a no-op "flip" to the value already stored is not a
    // mutation and must not be refused (idempotent callers).
    assert!(set_enabled(&conn, "R1", false).unwrap());

    // ALLOWED: unsigned rows keep the plain flip (pre-L1-6 posture,
    // and every fixture that stages rule state).
    insert(&conn, &make_rule("R2", "bash", false)).unwrap();
    assert!(set_enabled(&conn, "R2", true).unwrap());
    assert!(get(&conn, "R2").unwrap().unwrap().enabled);

    // Missing row stays a benign `false`, not a refusal.
    assert!(!set_enabled(&conn, "nope", true).unwrap());
}

#[test]
fn count_enabled_rules_returns_zero_when_table_empty() {
    let conn = fresh_conn();
    assert_eq!(count_enabled_rules(&conn).unwrap(), 0);
}

#[test]
fn count_enabled_rules_counts_only_enabled_rows() {
    let conn = fresh_conn();
    insert(&conn, &make_rule("R1", "bash", true)).unwrap();
    insert(&conn, &make_rule("R2", "bash", false)).unwrap();
    insert(&conn, &make_rule("R3", "filesystem_write", true)).unwrap();
    // Two of three rows are enabled = 1.
    assert_eq!(count_enabled_rules(&conn).unwrap(), 2);
}

#[test]
fn count_enabled_rules_single_enabled_row() {
    let conn = fresh_conn();
    insert(&conn, &make_rule("R1", "bash", true)).unwrap();
    assert_eq!(count_enabled_rules(&conn).unwrap(), 1);
}
