// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn strongest_attest_picks_peer_attested_over_self_signed() {
    // Construct a peer-attested row by hand-rolling the
    // create_link_inbound path so we don't depend on a remote
    // signature. The CHECK trigger requires a 64-byte sig blob
    // for `peer_attested` — fabricate one.
    let conn = test_db();
    let src = make_memory("attest-pa-src", "test", Tier::Long, 5);
    let a = make_memory("attest-pa-a", "test", Tier::Long, 5);
    let b = make_memory("attest-pa-b", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &a).unwrap();
    insert(&conn, &b).unwrap();
    // Self-signed link.
    let kp = crate::identity::keypair::generate("alice").unwrap();
    create_link_signed(&conn, &src.id, &a.id, "related_to", Some(&kp)).unwrap();
    // Hand-inject a peer_attested row with a 64-byte signature so
    // the CHECK trigger admits it.
    let now = chrono::Utc::now().to_rfc3339();
    let sig = vec![0xAB_u8; 64];
    conn.execute(
        "INSERT INTO memory_links \
            (source_id, target_id, relation, created_at, valid_from, signature, attest_level, observed_by) \
         VALUES (?1, ?2, 'related_to', ?3, ?3, ?4, 'peer_attested', 'peer-bob')",
        params![&src.id, &b.id, &now, &sig],
    )
    .unwrap();
    let got = strongest_attest_level_for_source(&conn, &src.id).unwrap();
    assert_eq!(got, "peer_attested", "peer_attested beats self_signed");
}

#[test]
fn ck_trigger_refuses_self_signed_insert_without_signature() {
    // BUG-A regression test — a direct INSERT that claims
    // `self_signed` with NULL signature must fail at the SQLite
    // trigger layer. Closes the phantom-attest-level defect at
    // the substrate boundary even when a future caller (or
    // operator UPDATE) bypasses `create_link_signed`'s match arm.
    let conn = test_db();
    let s = make_memory("ck-src", "test", Tier::Long, 5);
    let t = make_memory("ck-tgt", "test", Tier::Long, 5);
    insert(&conn, &s).unwrap();
    insert(&conn, &t).unwrap();
    let now = chrono::Utc::now().to_rfc3339();
    let res = conn.execute(
        "INSERT INTO memory_links \
            (source_id, target_id, relation, created_at, valid_from, signature, attest_level) \
         VALUES (?1, ?2, 'related_to', ?3, ?3, NULL, 'self_signed')",
        params![&s.id, &t.id, &now],
    );
    let err = res.expect_err("CHECK trigger must reject self_signed + NULL signature");
    let msg = format!("{err}");
    assert!(
        msg.contains("CHECK constraint failed")
            || msg.contains("attest_level")
            || msg.contains("64-byte signature"),
        "trigger error must name the failure mode, got: {msg}"
    );
}

#[test]
fn ck_trigger_refuses_self_signed_insert_with_wrong_length_signature() {
    // Same defense for a non-NULL but wrong-length signature
    // (e.g. truncated by a partial wire-read or a malformed
    // operator INSERT).
    let conn = test_db();
    let s = make_memory("ck-src-wlen", "test", Tier::Long, 5);
    let t = make_memory("ck-tgt-wlen", "test", Tier::Long, 5);
    insert(&conn, &s).unwrap();
    insert(&conn, &t).unwrap();
    let now = chrono::Utc::now().to_rfc3339();
    let res = conn.execute(
        "INSERT INTO memory_links \
            (source_id, target_id, relation, created_at, valid_from, signature, attest_level) \
         VALUES (?1, ?2, 'related_to', ?3, ?3, ?4, 'self_signed')",
        params![&s.id, &t.id, &now, &[0u8; 8][..]],
    );
    assert!(
        res.is_err(),
        "CHECK trigger must reject wrong-length signature"
    );
}

#[test]
fn ck_trigger_refuses_update_to_self_signed_without_signature() {
    // The CHECK trigger fires on UPDATE as well as INSERT — a
    // post-hoc UPDATE that flips an unsigned row to self_signed
    // without supplying signature bytes must be refused.
    //
    // #2165 — same shared-state race as
    // `ck_trigger_admits_unsigned_with_null_signature`: this test's
    // `create_link_signed(...).unwrap()` seed-write is equally exposed
    // to `a3_create_link_inbound_peer_attested_bypasses_governance`'s
    // transient global deny-all-links rule. Hold the same gate.
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(crate::config::PermissionsMode::Off);
    crate::permissions::clear_active_permission_rules_for_test();

    let conn = test_db();
    let s = make_memory("ck-upd-src", "test", Tier::Long, 5);
    let t = make_memory("ck-upd-tgt", "test", Tier::Long, 5);
    insert(&conn, &s).unwrap();
    insert(&conn, &t).unwrap();
    create_link_signed(&conn, &s.id, &t.id, "related_to", None).unwrap();
    let res = conn.execute(
        "UPDATE memory_links SET attest_level = 'self_signed' \
         WHERE source_id = ?1 AND target_id = ?2",
        params![&s.id, &t.id],
    );
    assert!(
        res.is_err(),
        "CHECK trigger must reject UPDATE to self_signed with NULL signature"
    );
}

#[test]
fn ck_trigger_admits_unsigned_with_null_signature() {
    // The trigger's `WHEN` clause is scoped to self_signed /
    // peer_attested — the unsigned path with NULL signature
    // (the v0.6.4 default) must still admit. Negative-control
    // test pinning the trigger's narrow scope.
    //
    // #2165 — `a3_create_link_inbound_peer_attested_bypasses_governance`
    // installs a process-wide `**`/`memory_link`/Deny rule under
    // `lock_permissions_mode_for_test()` for the duration of its body.
    // Without holding the same gate here, a parallel `cargo test --lib`
    // scheduler can interleave this test's `create_link_signed` call
    // inside that window and see the unsigned create wrongly refused.
    // Pin mode to Off + clear rules so we observe a clean baseline
    // (either pre- or post-a3, never mid-a3).
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(crate::config::PermissionsMode::Off);
    crate::permissions::clear_active_permission_rules_for_test();

    let conn = test_db();
    let s = make_memory("ck-unsigned-src", "test", Tier::Long, 5);
    let t = make_memory("ck-unsigned-tgt", "test", Tier::Long, 5);
    insert(&conn, &s).unwrap();
    insert(&conn, &t).unwrap();
    // create_link_signed's unsigned branch sets (NULL, "unsigned");
    // confirm it still works under the new trigger.
    create_link_signed(&conn, &s.id, &t.id, "related_to", None)
        .expect("unsigned create must still succeed under the new CHECK trigger");
}

// -----------------------------------------------------------------
// #626 Layer-3 (Task 1.3 / C3) — bind_agent_pubkey + agent_pubkey
// -----------------------------------------------------------------

#[test]
fn agent_pubkey_none_before_bind_and_some_after() {
    let conn = test_db();
    register_agent(&conn, "ai:curator", "ai:generic", &[]).expect("register");
    // Registered but unbound → permissive None.
    assert_eq!(agent_pubkey(&conn, "ai:curator").unwrap(), None);

    let kp = crate::identity::keypair::generate("ai:curator").expect("generate");
    let b64 = kp.public_base64();
    bind_agent_pubkey_with_keypair(&conn, "ai:curator", &kp).expect("bind");
    assert_eq!(agent_pubkey(&conn, "ai:curator").unwrap(), Some(b64));
}

#[test]
fn agent_pubkey_none_for_unregistered_agent() {
    let conn = test_db();
    // Never registered → None (collapses to "no key to verify").
    assert_eq!(agent_pubkey(&conn, "ai:ghost").unwrap(), None);
}

#[test]
fn bind_agent_pubkey_rejects_unregistered_agent() {
    let conn = test_db();
    let kp = crate::identity::keypair::generate("ai:ghost").expect("generate");
    let err = bind_agent_pubkey_with_keypair(&conn, "ai:ghost", &kp).unwrap_err();
    assert!(
        err.to_string().contains("not registered"),
        "binding to an unregistered agent must be rejected; got: {err}",
    );
}

#[test]
fn bind_agent_pubkey_refuses_candidate_only_rotation() {
    let conn = test_db();
    register_agent(&conn, "ai:curator", "ai:generic", &[]).expect("register");
    let kp1 = crate::identity::keypair::generate("ai:curator").unwrap();
    let kp2 = crate::identity::keypair::generate("ai:curator").unwrap();
    let k1 = kp1.public_base64();
    let k2 = kp2.public_base64();
    assert_ne!(k1, k2, "two fresh keys differ");
    bind_agent_pubkey_with_keypair(&conn, "ai:curator", &kp1).expect("bind k1");
    assert_eq!(agent_pubkey(&conn, "ai:curator").unwrap(), Some(k1.clone()));
    let error = bind_agent_pubkey_with_keypair(&conn, "ai:curator", &kp2)
        .expect_err("a distinct replacement requires signed lineage authority");
    assert!(
        error
            .downcast_ref::<crate::identity::pubkey_bind::BindProofError>()
            .is_some(),
        "refusal must remain typed: {error:#}"
    );
    assert_eq!(agent_pubkey(&conn, "ai:curator").unwrap(), Some(k1.clone()));
    let history = agent_pubkey_versions(&conn, "ai:curator").expect("history");
    assert_eq!(history.len(), 1, "refusal must not mutate history");
    assert_eq!(history[0].pubkey_b64, k1);
    assert_eq!(history[0].version, 1);
    assert!(
        history[0].superseded_at.is_none(),
        "the live key stays open"
    );
    drop(k2);
}

#[test]
fn historical_attestation_key_uses_window_and_never_current_on_gap_3464() {
    let conn = test_db();
    register_agent(&conn, "ai:curator", "ai:generic", &[]).expect("register");
    let title = crate::models::agent_registration_title("ai:curator");
    let keys: Vec<_> = ["old", "next", "current"]
        .map(|label| {
            crate::identity::keypair::generate(label)
                .unwrap()
                .public_base64()
        })
        .into();
    conn.execute(
        "INSERT INTO agent_pubkey_history
            (agent_id, version, pubkey_b64, bind_authority, proof_nonce,
             bound_at, superseded_at)
         VALUES
            ('ai:curator', 1, ?1, 'legacy_unproven', NULL,
             '2026-01-01T00:00:00+00:00', '2026-02-01T00:00:00+00:00'),
            ('ai:curator', 2, ?2, 'lineage_succession', NULL,
             '2026-02-01T00:00:00+00:00', '2026-03-01T00:00:00+00:00'),
            ('ai:curator', 3, ?3, 'lineage_succession', NULL,
             '2026-04-01T00:00:00+00:00', NULL)",
        params![&keys[0], &keys[1], &keys[2]],
    )
    .unwrap();
    // v102 guard (#8341): seed the flat mirrors (keys[2]) as the projection.
    use agent_projection::{CONTENT_BODY as C, META_BODY as M, with_row};
    let (m, c) = (with_row(M, "memories."), with_row(C, "memories."));
    let sql = format!("UPDATE memories SET metadata = {m}, content = {c} WHERE title = ?1");
    conn.execute(&sql, params![title]).unwrap();

    let old =
        agent_pubkey_for_attestation_at(&conn, "ai:curator", "2026-01-15T00:00:00+00:00").unwrap();
    assert!(old.history_exists);
    assert_eq!(old.candidate_pubkeys_b64, [keys[0].clone()]);

    let at_old_bound =
        agent_pubkey_for_attestation_at(&conn, "ai:curator", "2026-01-01T00:00:00+00:00").unwrap();
    assert_eq!(at_old_bound.candidate_pubkeys_b64, [keys[0].clone()]);
    let exact_handoff =
        agent_pubkey_for_attestation_at(&conn, "ai:curator", "2026-02-01T00:00:00+00:00").unwrap();
    assert_eq!(
        exact_handoff.candidate_pubkeys_b64,
        [keys[0].clone(), keys[1].clone()],
        "both adjacent keys are eligible at handoff; the signature selects exactly one"
    );

    let revoked_gap =
        agent_pubkey_for_attestation_at(&conn, "ai:curator", "2026-03-15T00:00:00+00:00").unwrap();
    assert!(revoked_gap.history_exists);
    assert_eq!(
        revoked_gap.candidate_pubkeys_b64,
        Vec::<String>::new(),
        "history miss must not substitute the different current flat key"
    );
}

#[test]
fn historical_attestation_key_refuses_overlapping_history_3464() {
    let conn = test_db();
    let keys: Vec<_> = ["one", "two"]
        .map(|label| {
            crate::identity::keypair::generate(label)
                .unwrap()
                .public_base64()
        })
        .into();
    conn.execute(
        "INSERT INTO agent_pubkey_history
            (agent_id, version, pubkey_b64, bind_authority, proof_nonce,
             bound_at, superseded_at)
         VALUES
            ('ai:ambiguous', 1, ?1, 'legacy_unproven', NULL,
             '2026-01-01T00:00:00+00:00', '2026-04-01T00:00:00+00:00'),
            ('ai:ambiguous', 2, ?2, 'lineage_succession', NULL,
             '2026-03-01T00:00:00+00:00', NULL)",
        params![&keys[0], &keys[1]],
    )
    .unwrap();
    let error = agent_pubkey_for_attestation_at(&conn, "ai:ambiguous", "2026-03-15T00:00:00+00:00")
        .expect_err("overlapping history is ambiguous and must fail closed");
    assert!(error.to_string().contains("overlapping pubkey history"));

    conn.execute(
        "UPDATE agent_pubkey_history SET superseded_at = '2026-03-01T00:00:00+00:00'
         WHERE agent_id = 'ai:ambiguous' AND version = 1",
        [],
    )
    .unwrap();
    conn.execute(
        "DELETE FROM agent_pubkey_history
         WHERE agent_id = 'ai:ambiguous' AND version = 1",
        [],
    )
    .unwrap();
    let error = agent_pubkey_for_attestation_at(&conn, "ai:ambiguous", "2026-03-15T00:00:00+00:00")
        .expect_err("missing history version must fail closed");
    assert!(
        error
            .to_string()
            .contains("missing or out-of-order version")
    );
}

#[test]
fn bind_agent_pubkey_preserves_registration_fields() {
    // Binding a key must not clobber agent_type / capabilities /
    // registered_at — list_agents must still see the full row.
    let conn = test_db();
    register_agent(
        &conn,
        "ai:curator",
        "ai:claude-opus",
        &["recall".to_string(), "write".to_string()],
    )
    .expect("register");
    let before = list_agents(&conn).expect("list before");
    let kp = crate::identity::keypair::generate("ai:curator").unwrap();
    bind_agent_pubkey_with_keypair(&conn, "ai:curator", &kp).expect("bind");
    let after = list_agents(&conn).expect("list after");

    let a_before = before
        .iter()
        .find(|a| a.agent_id == "ai:curator")
        .expect("present before");
    let a_after = after
        .iter()
        .find(|a| a.agent_id == "ai:curator")
        .expect("present after");
    assert_eq!(a_after.agent_type, a_before.agent_type);
    assert_eq!(a_after.capabilities, a_before.capabilities);
    assert_eq!(a_after.registered_at, a_before.registered_at);
}

// -----------------------------------------------------------------
// #626 Layer-3 (Task 1.3 / C5) — revoke_agent_pubkey
// -----------------------------------------------------------------

#[test]
fn revoke_agent_pubkey_clears_bound_key() {
    let conn = test_db();
    register_agent(&conn, "ai:curator", "ai:generic", &[]).expect("register");
    let kp = crate::identity::keypair::generate("ai:curator").unwrap();
    bind_agent_pubkey_with_keypair(&conn, "ai:curator", &kp).expect("bind");
    assert!(agent_pubkey(&conn, "ai:curator").unwrap().is_some());
    revoke_agent_pubkey(&conn, "ai:curator").expect("revoke");
    assert_eq!(agent_pubkey(&conn, "ai:curator").unwrap(), None);
}

#[test]
fn revoke_agent_pubkey_is_idempotent_without_bound_key() {
    let conn = test_db();
    register_agent(&conn, "ai:curator", "ai:generic", &[]).expect("register");
    // No key ever bound — revoke still succeeds and stays None.
    revoke_agent_pubkey(&conn, "ai:curator").expect("revoke unbound");
    assert_eq!(agent_pubkey(&conn, "ai:curator").unwrap(), None);
}

#[test]
fn revoke_agent_pubkey_rejects_unregistered_agent() {
    let conn = test_db();
    let err = revoke_agent_pubkey(&conn, "ai:ghost").unwrap_err();
    assert!(
        err.to_string().contains("not registered"),
        "revoking an unregistered agent must be rejected; got: {err}",
    );
}

#[test]
fn revoke_agent_pubkey_preserves_registration_fields() {
    let conn = test_db();
    register_agent(
        &conn,
        "ai:curator",
        "ai:claude-opus",
        &["recall".to_string(), "write".to_string()],
    )
    .expect("register");
    let kp = crate::identity::keypair::generate("ai:curator").unwrap();
    bind_agent_pubkey_with_keypair(&conn, "ai:curator", &kp).expect("bind");
    revoke_agent_pubkey(&conn, "ai:curator").expect("revoke");
    let after = list_agents(&conn).expect("list after");
    let a = after
        .iter()
        .find(|a| a.agent_id == "ai:curator")
        .expect("present after revoke");
    assert_eq!(a.agent_type, "ai:claude-opus");
    assert_eq!(
        a.capabilities,
        vec!["recall".to_string(), "write".to_string()]
    );
}

#[test]
fn revoke_then_candidate_rebind_is_refused() {
    let conn = test_db();
    register_agent(&conn, "ai:curator", "ai:generic", &[]).expect("register");
    let kp1 = crate::identity::keypair::generate("ai:curator").unwrap();
    let k1 = kp1.public_base64();
    bind_agent_pubkey_with_keypair(&conn, "ai:curator", &kp1).expect("bind k1");
    revoke_agent_pubkey(&conn, "ai:curator").expect("revoke");
    assert_eq!(agent_pubkey(&conn, "ai:curator").unwrap(), None);
    let kp2 = crate::identity::keypair::generate("ai:curator").unwrap();
    let error = bind_agent_pubkey_with_keypair(&conn, "ai:curator", &kp2)
        .expect_err("a closed identity can only recover through lineage authority");
    assert!(
        error
            .downcast_ref::<crate::identity::pubkey_bind::BindProofError>()
            .is_some(),
        "refusal must remain typed: {error:#}"
    );
    assert_eq!(agent_pubkey(&conn, "ai:curator").unwrap(), None);
    let history = agent_pubkey_versions(&conn, "ai:curator").expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].pubkey_b64, k1);
    assert!(
        history[0].superseded_at.is_some(),
        "revoke closed the window"
    );
}

#[test]
fn sync_state_merge_applies_pointwise_max_and_never_regresses() {
    // v0.8.0 Pillar-3 (#1709) / #224 Task 3a.1 — fold an incoming
    // peer clock into the persisted sync-state via pointwise max:
    // a NEW peer is added, a NEWER timestamp advances an existing
    // peer, and an OLDER incoming timestamp must NOT regress a newer
    // stored entry.
    let conn = test_db();
    let local = "ai:receiver";
    // Seed the receiver clock: p-existing at a mid timestamp.
    sync_state_observe(&conn, local, "p-existing", "2026-03-01T00:00:00Z").expect("seed");
    sync_state_observe(&conn, local, "p-stable", "2026-05-01T00:00:00Z").expect("seed2");

    let mut incoming = crate::models::VectorClock::default();
    incoming.observe("p-existing", "2026-04-01T00:00:00Z"); // newer → wins
    incoming.observe("p-stable", "2026-01-01T00:00:00Z"); // older → must NOT regress
    incoming.observe("p-new", "2026-02-01T00:00:00Z"); // new peer → added

    sync_state_merge(&conn, local, &incoming).expect("merge");

    let merged = sync_state_load(&conn, local).expect("reload");
    assert_eq!(
        merged.latest_from("p-existing"),
        Some("2026-04-01T00:00:00Z")
    );
    assert_eq!(merged.latest_from("p-stable"), Some("2026-05-01T00:00:00Z"));
    assert_eq!(merged.latest_from("p-new"), Some("2026-02-01T00:00:00Z"));
}

#[test]
fn sync_state_merge_authorized_folds_only_the_sender_own_key_2718() {
    // v1.0.0 #2718 / CB-14 (relates #2670) — the per-key-authorized
    // fold: only the entry keyed by `authorized_peer` is folded; every
    // other key in the incoming clock is DROPPED so a peer cannot
    // advance (poison) a key that is not its own.
    let conn = test_db();
    let local = "ai:receiver";
    // Peer B has an established, legitimate clock entry.
    sync_state_observe(&conn, local, "ai:peer-b", "2026-04-01T00:00:00Z").expect("seed B");

    // Peer A pushes a clock advancing its OWN key AND poisoning B's.
    let mut incoming = crate::models::VectorClock::default();
    incoming.observe("ai:peer-a", "2026-04-05T00:00:00Z"); // own → folded
    incoming.observe("ai:peer-b", "9999-12-31T23:59:59Z"); // foreign → DROPPED

    sync_state_merge_authorized(&conn, local, "ai:peer-a", &incoming).expect("gated merge");

    let merged = sync_state_load(&conn, local).expect("reload");
    // A advanced its own key.
    assert_eq!(
        merged.latest_from("ai:peer-a"),
        Some("2026-04-05T00:00:00Z")
    );
    // B is UNCHANGED — A could not poison it.
    assert_eq!(
        merged.latest_from("ai:peer-b"),
        Some("2026-04-01T00:00:00Z")
    );
}

#[test]
fn memories_updated_since_counted_reports_raw_pre_drop_row_count_2718() {
    // v1.0.0 #2718 / CB-14 / F7 — the counted variant reports the RAW
    // pre-drop SQL row count so the tie-group watermark guard is
    // correct. On a clean (no-drop) corpus the raw count equals the
    // delivered length; the drop path is exercised end-to-end by the
    // handler + `next_since_watermark` unit tests.
    let conn = test_db();
    for i in 0..3 {
        insert(
            &conn,
            &make_memory(&format!("row-{i}"), "ns-2718", Tier::Long, 5),
        )
        .unwrap();
    }
    let (mems, raw_count) = memories_updated_since_counted(&conn, None, 10).expect("counted");
    assert_eq!(mems.len(), 3);
    assert_eq!(raw_count, 3, "raw count matches SQL rows on a clean corpus");
    // Delegating wrapper returns the same rows without the count.
    assert_eq!(memories_updated_since(&conn, None, 10).unwrap().len(), 3);
}

#[test]
fn cl100k_linear_chunking_handles_64k_unbroken_runs_fast() {
    // Warm the OnceLock table before timing the pathological runs.
    assert_eq!(
        count_tokens_cl100k("The quick brown fox jumps over the lazy dog."),
        10
    );
    // Special token immediately after 127 punctuation bytes must stay intact
    // (127 '!' + 1 `<|endoftext|>` token, not split between '<' and '|').
    let prefix = "!".repeat(127);
    let prefix_tokens = count_tokens_cl100k(&prefix);
    assert_eq!(
        count_tokens_cl100k(&format!("{prefix}<|endoftext|>")),
        prefix_tokens + 1
    );

    let cases: [(&str, String); 5] = [
        ("ascii_letters", "x".repeat(65_530)),
        ("ascii_spaces", " ".repeat(65_530)),
        ("ascii_punct", "!".repeat(65_530)),
        ("ascii_pipes", "|".repeat(65_530)),
        ("utf8_letters", "é".repeat(32_765)),
    ];
    let started = std::time::Instant::now();
    for (label, text) in &cases {
        let count = count_tokens_cl100k(text);
        assert!(count > 0, "{label}: expected non-zero token count");
        assert_eq!(
            count,
            count_tokens_cl100k(text),
            "{label}: token count must be deterministic"
        );
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "all five 64 KiB unbroken runs must complete in linear time (took {:?})",
        started.elapsed()
    );
}
