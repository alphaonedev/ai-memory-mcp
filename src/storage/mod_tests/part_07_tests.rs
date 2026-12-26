// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

// v0.7 H2 — no-keypair path: signature stays NULL, attest_level
// is recorded as "unsigned". This is the v0.6.4 backward-compat
// contract — operators that haven't generated a keypair keep the
// pre-H2 behaviour.
#[test]
fn create_link_signed_without_keypair_is_unsigned() {
    let conn = test_db();
    let src = make_memory("h2-src-unsigned", "test", Tier::Long, 5);
    let tgt = make_memory("h2-tgt-unsigned", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();

    let level = create_link_signed(&conn, &src.id, &tgt.id, "related_to", None).unwrap();
    assert_eq!(level, "unsigned");

    let (sig, attest): (Option<Vec<u8>>, Option<String>) = conn
        .query_row(
            "SELECT signature, attest_level FROM memory_links \
             WHERE source_id = ?1 AND target_id = ?2",
            params![&src.id, &tgt.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(sig.is_none(), "no keypair → signature must be NULL");
    assert_eq!(attest.as_deref(), Some("unsigned"));
}

// v0.7 H2 — happy path: with an active keypair, every link write
// gets a 64-byte Ed25519 signature in the `signature` column and
// attest_level = "self_signed". The signature must verify against
// the keypair's public key over the canonical CBOR payload.
#[test]
fn create_link_signed_with_keypair_persists_valid_signature() {
    use crate::identity::{keypair, sign as link_sign};
    use ed25519_dalek::Verifier;

    let conn = test_db();
    let src = make_memory("h2-src-signed", "test", Tier::Long, 5);
    let tgt = make_memory("h2-tgt-signed", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();

    let kp = keypair::generate("alice").unwrap();
    let level = create_link_signed(&conn, &src.id, &tgt.id, "supersedes", Some(&kp)).unwrap();
    assert_eq!(level, "self_signed");

    // Read back the persisted row and confirm the signature shape.
    let (sig, attest, created_at, valid_from, source_cid, target_cid): (
        Option<Vec<u8>>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = conn
        .query_row(
            "SELECT signature, attest_level, created_at, valid_from, source_cid, target_cid \
             FROM memory_links WHERE source_id = ?1 AND target_id = ?2",
            params![&src.id, &tgt.id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .unwrap();
    let sig_bytes = sig.expect("signature must be present when keypair is provided");
    assert_eq!(sig_bytes.len(), 64, "Ed25519 signature is 64 bytes");
    assert_eq!(attest.as_deref(), Some("self_signed"));
    let valid_from = valid_from.expect("valid_from must be set on the insert path");

    // Re-derive the canonical bytes the writer signed over (`SignableLinkV2`,
    // #10830 S3-P2-4) and verify with the keypair's public key.
    let signable = link_sign::SignableLinkV2 {
        v1: link_sign::SignableLink {
            src_id: &src.id,
            dst_id: &tgt.id,
            relation: "supersedes",
            observed_by: Some(kp.agent_id.as_str()),
            created_at: created_at.as_deref(),
            valid_from: Some(valid_from.as_str()),
            valid_until: None,
        },
        source_cid: source_cid.as_deref(),
        target_cid: target_cid.as_deref(),
    };
    let payload = link_sign::canonical_cbor_link_v2(&signable).unwrap();
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig_obj = ed25519_dalek::Signature::from_bytes(&sig_arr);
    kp.public
        .verify(&payload, &sig_obj)
        .expect("persisted signature must verify against the writer's public key");
}

// v0.7.0 H6 (round-2) — regression: the SQLite write path must
// truncate `valid_from` to microsecond precision BEFORE signing
// and persisting, so the row a federation peer receives serialises
// back to the same canonical RFC3339 string regardless of the
// adapter that wrote it. We assert two properties:
//
// 1. The `valid_from` column NEVER contains a 9-digit fractional
//    second (nanoseconds), only at most 6 digits (microseconds).
// 2. The persisted signature verifies against canonical CBOR
//    derived from the same microsecond-truncated string the row
//    holds — i.e. the round-trip is byte-stable.
#[test]
fn h6_create_link_signed_truncates_valid_from_to_microseconds() {
    use crate::identity::{keypair, sign as link_sign};
    use ed25519_dalek::Verifier;

    let conn = test_db();
    let src = make_memory("h6-src", "test", Tier::Long, 5);
    let tgt = make_memory("h6-tgt", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();

    let kp = keypair::generate("alice").unwrap();
    let level = create_link_signed(&conn, &src.id, &tgt.id, "related_to", Some(&kp)).unwrap();
    assert_eq!(level, "self_signed");

    let (sig, created_at, valid_from, source_cid, target_cid): (
        Option<Vec<u8>>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = conn
        .query_row(
            "SELECT signature, created_at, valid_from, source_cid, target_cid FROM memory_links \
             WHERE source_id = ?1 AND target_id = ?2",
            params![&src.id, &tgt.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    let valid_from = valid_from.expect("valid_from set on signed insert path");

    // RFC3339 fractional-second precision check. The string looks
    // like `2026-05-10T12:34:56.123456+00:00` (microsecond) or
    // `...:56.123456789+00:00` (nanosecond). After H6, the maximum
    // length of the fractional run must be 6.
    if let Some(dot) = valid_from.find('.') {
        let after = &valid_from[dot + 1..];
        let frac_len = after.chars().take_while(|c| c.is_ascii_digit()).count();
        assert!(
            frac_len <= 6,
            "H6 regression: valid_from has {frac_len}-digit fractional second; expected ≤ 6 (microseconds). Value: {valid_from}"
        );
    }

    // Round-trip the signature against canonical CBOR computed
    // from the EXACT string stored in the row. If the writer
    // signed over a nanosecond-precision string but the column
    // round-trips at microsecond precision, this verify fails —
    // which is exactly the postgres-G3 failure mode SQLite is now
    // immunised against.
    let sig_bytes = sig.expect("signature persisted");
    let signable = link_sign::SignableLinkV2 {
        v1: link_sign::SignableLink {
            src_id: &src.id,
            dst_id: &tgt.id,
            relation: "related_to",
            observed_by: Some(kp.agent_id.as_str()),
            created_at: created_at.as_deref(),
            valid_from: Some(valid_from.as_str()),
            valid_until: None,
        },
        source_cid: source_cid.as_deref(),
        target_cid: target_cid.as_deref(),
    };
    let payload = link_sign::canonical_cbor_link_v2(&signable).unwrap();
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig_obj = ed25519_dalek::Signature::from_bytes(&sig_arr);
    kp.public.verify(&payload, &sig_obj).expect(
        "H6 regression: signature must verify against canonical CBOR \
         derived from the stored (microsecond-truncated) valid_from",
    );
}

// v0.7.0 fix-campaign A3 (LINK-PARITY, #690) — the cycle check
// refuses a `reflects_on` edge whose target already transitively
// reflects back on the source. This is the storage-layer
// invariant the HTTP / SAL / federation paths now share with the
// MCP path.
#[test]
fn a3_validate_link_pre_create_refuses_reflection_cycle() {
    use crate::config::{
        PermissionsMode, lock_permissions_mode_for_test, override_active_permissions_mode_for_test,
    };
    let _lineage = crate::test_support::no_lineage_dag_guard();
    // The active permissions mode is process-wide; hold the
    // serialisation guard so parallel lib tests cannot flip the
    // mode out from under us. See `pin_governance_enforce_for_test`
    // in handlers/mod.rs for the same pattern.
    let _gate = lock_permissions_mode_for_test();
    // Pin mode to Off so the K9 evaluator stays out of the way —
    // this test only exercises the cycle gate.
    override_active_permissions_mode_for_test(PermissionsMode::Off);

    let conn = test_db();
    let a = make_memory("a3-a", "ns", Tier::Long, 5);
    let b = make_memory("a3-b", "ns", Tier::Long, 5);
    let c = make_memory("a3-c", "ns", Tier::Long, 5);
    insert(&conn, &a).unwrap();
    insert(&conn, &b).unwrap();
    insert(&conn, &c).unwrap();

    // Build chain: a --reflects_on--> b --reflects_on--> c.
    create_link(&conn, &a.id, &b.id, "reflects_on").unwrap();
    create_link(&conn, &b.id, &c.id, "reflects_on").unwrap();

    // Attempting c --reflects_on--> a would close the cycle.
    let err = create_link(&conn, &c.id, &a.id, "reflects_on")
        .expect_err("cycle-closing reflects_on must be refused");
    let msg = err.to_string();
    assert!(
        msg.starts_with(LINK_CYCLE_ERR_PREFIX),
        "expected {LINK_CYCLE_ERR_PREFIX} prefix, got: {msg}"
    );

    // A `related_to` edge between the same pair is still allowed —
    // only `reflects_on` participates in the DAG invariant.
    create_link(&conn, &c.id, &a.id, "related_to")
        .expect("related_to is not gated by the cycle check");
}

// v0.7.0 fix-campaign A3 (LINK-PARITY, #690) — the K9 permission
// pipeline gates link writes at the storage layer (not just at
// the MCP entry point). A `Deny` rule on `memory_link` refuses
// the write through `create_link` / `create_link_signed`.
#[test]
fn a3_validate_link_pre_create_respects_governance_deny() {
    use crate::config::{
        PermissionsMode, lock_permissions_mode_for_test, override_active_permissions_mode_for_test,
    };
    use crate::permissions::{
        PermissionRule, RuleDecision, clear_active_permission_rules_for_test,
        set_active_permission_rules,
    };
    let _gate = lock_permissions_mode_for_test();
    override_active_permissions_mode_for_test(PermissionsMode::Enforce);
    clear_active_permission_rules_for_test();
    set_active_permission_rules(vec![PermissionRule {
        namespace_pattern: "a3-deny/**".to_string(),
        op: "memory_link".to_string(),
        agent_pattern: "*".to_string(),
        decision: RuleDecision::Deny,
        reason: Some("test: link denied by a3 rule".to_string()),
    }]);

    let conn = test_db();
    let s = make_memory("a3-src", "a3-deny/scope", Tier::Long, 5);
    let t = make_memory("a3-tgt", "a3-deny/scope", Tier::Long, 5);
    insert(&conn, &s).unwrap();
    insert(&conn, &t).unwrap();

    let err = create_link(&conn, &s.id, &t.id, "related_to")
        .expect_err("a Deny rule must refuse the link write");
    let msg = err.to_string();
    assert!(
        msg.starts_with(LINK_PERMISSION_DENIED_ERR_PREFIX),
        "expected {LINK_PERMISSION_DENIED_ERR_PREFIX} prefix, got: {msg}"
    );

    // Cleanup so the global registry does not leak into other tests
    // running in the same process.
    clear_active_permission_rules_for_test();
    override_active_permissions_mode_for_test(PermissionsMode::Advisory);
}

// v0.7.0 fix-campaign A3 (LINK-PARITY, #690) — federation receive
// path: peer-attested inbound links bypass the K9 governance
// gate (the peer is trusted by mTLS + Ed25519 attestation), but
// the cycle check ALWAYS runs even on peer writes.
#[test]
fn a3_create_link_inbound_peer_attested_bypasses_governance() {
    use crate::config::{
        PermissionsMode, lock_permissions_mode_for_test, override_active_permissions_mode_for_test,
    };
    use crate::permissions::{
        PermissionRule, RuleDecision, clear_active_permission_rules_for_test,
        set_active_permission_rules,
    };
    let _gate = lock_permissions_mode_for_test();
    override_active_permissions_mode_for_test(PermissionsMode::Enforce);
    clear_active_permission_rules_for_test();
    // #2165 — this rule used to be namespace_pattern "**" (matching
    // EVERY namespace). Since `_gate` only serialises against other
    // `lock_permissions_mode_for_test()` holders, a sibling test that
    // does NOT take that lock (e.g. storage::tests::ck_trigger_* /
    // create_link_* success-path tests) could interleave with THIS
    // test's live Enforce+Deny window under parallel `cargo test --lib`
    // scheduling and see its own unrelated link create wrongly refused.
    // Scoping the pattern to this test's own "a3-fed" namespace (the
    // only namespace this test writes into) preserves full coverage —
    // peer_attested still bypasses a namespace-matching Deny — while
    // eliminating collateral denial of every other storage test.
    set_active_permission_rules(vec![PermissionRule {
        namespace_pattern: "a3-fed".to_string(),
        op: "memory_link".to_string(),
        agent_pattern: "*".to_string(),
        decision: RuleDecision::Deny,
        reason: Some("test: every link denied".to_string()),
    }]);

    let conn = test_db();
    let s = make_memory("inbound-src", "a3-fed", Tier::Long, 5);
    let t = make_memory("inbound-tgt", "a3-fed", Tier::Long, 5);
    insert(&conn, &s).unwrap();
    insert(&conn, &t).unwrap();

    // v0.7.0 issue #810 / #813 — the CHECK trigger on memory_links
    // refuses any peer_attested row whose signature blob is NULL /
    // wrong-length. The pre-#810 test passed a NULL signature here
    // because the legacy invariant did not police that pairing;
    // now we synthesise a 64-byte fake signature blob so the row
    // satisfies the trigger's WHEN clause. The K9-bypass property
    // under test is orthogonal to whether the signature bytes
    // actually verify (verification is `memory_verify`'s job, not
    // this insertion path's).
    let link = MemoryLink {
        source_id: s.id.clone(),
        target_id: t.id.clone(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: Some("peer:remote".to_string()),
        signature: Some(vec![0xAB_u8; 64]),
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };

    // Peer-attested inbound bypasses the K9 deny.
    create_link_inbound(&conn, &link, "peer_attested")
        .expect("peer_attested must bypass K9 governance");

    // But an unsigned inbound link is still gated locally.
    let link2 = MemoryLink {
        source_id: t.id.clone(),
        target_id: s.id.clone(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: Some("peer:remote".to_string()),
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    let err = create_link_inbound(&conn, &link2, "unsigned")
        .expect_err("unsigned inbound must NOT bypass governance");
    assert!(
        err.to_string()
            .starts_with(LINK_PERMISSION_DENIED_ERR_PREFIX)
    );

    clear_active_permission_rules_for_test();
    override_active_permissions_mode_for_test(PermissionsMode::Advisory);
}

// v0.7.0 fix-campaign A3 (LINK-PARITY, #690) — even a trusted
// peer cannot extend a `reflects_on` cycle on the receiver. The
// cycle gate runs regardless of attest_level.
#[test]
fn a3_create_link_inbound_peer_attested_still_refuses_cycle() {
    use crate::config::{
        PermissionsMode, lock_permissions_mode_for_test, override_active_permissions_mode_for_test,
    };
    let _lineage = crate::test_support::no_lineage_dag_guard();
    let _gate = lock_permissions_mode_for_test();
    override_active_permissions_mode_for_test(PermissionsMode::Off);

    let conn = test_db();
    // #3577 — insert the pre-seed TARGET first so a --reflects_on--> b
    // is newer→older (admitted under both LINEAGE_DAG values).
    let b = make_memory("inbound-cycle-b", "ns", Tier::Long, 5);
    let a = make_memory("inbound-cycle-a", "ns", Tier::Long, 5);
    insert(&conn, &b).unwrap();
    insert(&conn, &a).unwrap();
    create_link(&conn, &a.id, &b.id, "reflects_on").unwrap();

    let cycle_link = MemoryLink {
        source_id: b.id.clone(),
        target_id: a.id.clone(),
        relation: crate::models::MemoryLinkRelation::ReflectsOn,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: Some("peer:remote".to_string()),
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    let err = create_link_inbound(&conn, &cycle_link, "peer_attested")
        .expect_err("cycle check must run even on peer_attested inbound");
    assert!(err.to_string().starts_with(LINK_CYCLE_ERR_PREFIX));
}

// v0.7.0 H6 (round-2) — pure-function test: the truncation helper
// itself must collapse only sub-microsecond digits and leave
// microsecond-aligned inputs unchanged.
#[test]
fn h6_truncate_to_microseconds_drops_nanos() {
    use chrono::{TimeZone, Timelike};
    let ns = Utc.with_ymd_and_hms(2026, 5, 10, 12, 34, 56).unwrap();
    let ns = ns.with_nanosecond(123_456_789).unwrap();
    let truncated = truncate_to_microseconds(ns);
    // 123_456_789 ns → 123_456 µs → 123_456_000 ns.
    assert_eq!(truncated.nanosecond(), 123_456_000);
    // Round-trip through to_rfc3339 must produce a 6-digit
    // fractional second (the property H6 commits to).
    let s = truncated.to_rfc3339();
    let dot = s.find('.').expect("fractional second present");
    let frac = &s[dot + 1..];
    let frac_len = frac.chars().take_while(|c| c.is_ascii_digit()).count();
    assert_eq!(frac_len, 6, "expected exactly 6-digit fractional; got: {s}");
}

#[test]
fn kg_timeline_returns_events_ordered_by_valid_from_ascending() {
    let conn = test_db();
    let src = make_memory("alpha", "kg/projects/alpha", Tier::Long, 5);
    let s1 = make_memory("kickoff", "kg/projects/alpha", Tier::Long, 5);
    let s2 = make_memory("design phase", "kg/projects/alpha", Tier::Long, 5);
    let s3 = make_memory("implementation", "kg/projects/alpha", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &s1).unwrap();
    insert(&conn, &s2).unwrap();
    insert(&conn, &s3).unwrap();

    // Insert in a deliberately-shuffled order so ORDER BY isn't
    // a happy accident of insertion order.
    insert_link_at(
        &conn,
        &src.id,
        &s2.id,
        "supersedes",
        "2026-02-03T00:00:00+00:00",
    );
    insert_link_at(
        &conn,
        &src.id,
        &s1.id,
        "related_to",
        "2026-01-15T00:00:00+00:00",
    );
    insert_link_at(
        &conn,
        &src.id,
        &s3.id,
        "supersedes",
        "2026-03-22T00:00:00+00:00",
    );

    let events = kg_timeline(&conn, &src.id, None, None, None).unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].target_id, s1.id);
    assert_eq!(events[1].target_id, s2.id);
    assert_eq!(events[2].target_id, s3.id);
    assert_eq!(events[0].title, "kickoff");
    assert_eq!(events[1].relation, "supersedes");
    assert_eq!(events[0].target_namespace, "kg/projects/alpha");
}

#[test]
fn kg_timeline_filters_by_since_inclusive() {
    let conn = test_db();
    let src = make_memory("e", "ns", Tier::Long, 5);
    let t1 = make_memory("e1", "ns", Tier::Long, 5);
    let t2 = make_memory("e2", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &t1).unwrap();
    insert(&conn, &t2).unwrap();
    insert_link_at(
        &conn,
        &src.id,
        &t1.id,
        "related_to",
        "2026-01-01T00:00:00+00:00",
    );
    insert_link_at(
        &conn,
        &src.id,
        &t2.id,
        "related_to",
        "2026-03-01T00:00:00+00:00",
    );

    let events = kg_timeline(
        &conn,
        &src.id,
        Some("2026-02-01T00:00:00+00:00"),
        None,
        None,
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].target_id, t2.id);

    // Boundary: since == valid_from should match (inclusive).
    let on_boundary = kg_timeline(
        &conn,
        &src.id,
        Some("2026-03-01T00:00:00+00:00"),
        None,
        None,
    )
    .unwrap();
    assert_eq!(on_boundary.len(), 1);
}

#[test]
fn kg_timeline_filters_by_until_inclusive() {
    let conn = test_db();
    let src = make_memory("e", "ns", Tier::Long, 5);
    let t1 = make_memory("e1", "ns", Tier::Long, 5);
    let t2 = make_memory("e2", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &t1).unwrap();
    insert(&conn, &t2).unwrap();
    insert_link_at(
        &conn,
        &src.id,
        &t1.id,
        "related_to",
        "2026-01-01T00:00:00+00:00",
    );
    insert_link_at(
        &conn,
        &src.id,
        &t2.id,
        "related_to",
        "2026-03-01T00:00:00+00:00",
    );

    let events = kg_timeline(
        &conn,
        &src.id,
        None,
        Some("2026-02-01T00:00:00+00:00"),
        None,
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].target_id, t1.id);
}

#[test]
fn kg_timeline_skips_links_with_null_valid_from() {
    let conn = test_db();
    let src = make_memory("s", "ns", Tier::Long, 5);
    let t1 = make_memory("t1", "ns", Tier::Long, 5);
    let t2 = make_memory("t2", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &t1).unwrap();
    insert(&conn, &t2).unwrap();
    // Direct insert with NULL valid_from to simulate an external
    // writer that bypassed `create_link`.
    let now = chrono::Utc::now().to_rfc3339();
    // v0.7.0 fix campaign R1-M2 — direct-SQL writer must use a
    // value in the closed-set; the trigger now refuses 'rel'.
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at, valid_from) \
         VALUES (?1, ?2, 'related_to', ?3, NULL)",
        params![&src.id, &t1.id, &now],
    )
    .unwrap();
    insert_link_at(
        &conn,
        &src.id,
        &t2.id,
        "supersedes",
        "2026-01-01T00:00:00+00:00",
    );

    let events = kg_timeline(&conn, &src.id, None, None, None).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].target_id, t2.id);
}

#[test]
fn kg_timeline_excludes_links_where_source_is_target() {
    // The query is anchored on `source_id`; inbound edges (where the
    // entity is the target) are intentionally NOT part of the
    // timeline. This guards against accidentally widening the
    // contract to a bidirectional view.
    let conn = test_db();
    let entity = make_memory("entity", "ns", Tier::Long, 5);
    let other = make_memory("other", "ns", Tier::Long, 5);
    insert(&conn, &entity).unwrap();
    insert(&conn, &other).unwrap();
    insert_link_at(
        &conn,
        &other.id,
        &entity.id,
        "related_to",
        "2026-01-01T00:00:00+00:00",
    );
    let events = kg_timeline(&conn, &entity.id, None, None, None).unwrap();
    assert!(events.is_empty());
}

#[test]
fn kg_timeline_limit_clamped_to_max() {
    let conn = test_db();
    let src = make_memory("s", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    for i in 0..5 {
        let t = make_memory(&format!("t{i}"), "ns", Tier::Long, 5);
        insert(&conn, &t).unwrap();
        insert_link_at(
            &conn,
            &src.id,
            &t.id,
            "related_to",
            &format!("2026-01-0{}T00:00:00+00:00", i + 1),
        );
    }
    // Caller passes a wildly oversized limit — should be clamped
    // to KG_TIMELINE_MAX_LIMIT (i.e. accepted, not errored), and
    // since the row count is small, should return all 5.
    let events = kg_timeline(&conn, &src.id, None, None, Some(usize::MAX)).unwrap();
    assert_eq!(events.len(), 5);

    // Caller passes 0 — clamp to 1.
    let one = kg_timeline(&conn, &src.id, None, None, Some(0)).unwrap();
    assert_eq!(one.len(), 1);
}

#[test]
fn kg_timeline_carries_observed_by_and_valid_until() {
    let conn = test_db();
    let src = make_memory("s", "ns", Tier::Long, 5);
    let t = make_memory("t", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &t).unwrap();
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at, valid_from, valid_until, observed_by) \
         VALUES (?1, ?2, 'supersedes', ?3, '2026-01-01T00:00:00+00:00', '2026-12-31T23:59:59+00:00', 'agent-pm-1')",
        params![&src.id, &t.id, &now],
    )
    .unwrap();
    let events = kg_timeline(&conn, &src.id, None, None, None).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].observed_by.as_deref(), Some("agent-pm-1"));
    // #3809 - the reader emits the canonical `Z` stamp.
    assert_eq!(
        events[0].valid_until.as_deref(),
        Some("2026-12-31T23:59:59Z")
    );
}

#[test]
fn kg_timeline_empty_for_unknown_source() {
    let conn = test_db();
    let events = kg_timeline(&conn, "nonexistent-id", None, None, None).unwrap();
    assert!(events.is_empty());
}

// -- Pillar 2 / Stream C — kg_invalidate -------------------------------

#[test]
fn invalidate_link_sets_valid_until_to_provided_timestamp() {
    let conn = test_db();
    let src = make_memory("inv-s", "test", Tier::Long, 5);
    let tgt = make_memory("inv-t", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();
    create_link(&conn, &src.id, &tgt.id, "related_to").unwrap();
    let stamp = "2026-12-31T23:59:59+00:00";
    let res = invalidate_link(&conn, &src.id, &tgt.id, "related_to", Some(stamp), None)
        .unwrap()
        .expect("link must exist");
    assert_eq!(res.valid_until, stamp);
    assert!(res.previous_valid_until.is_none());
    let stored: Option<String> = conn
        .query_row(
            "SELECT valid_until FROM memory_links \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3",
            params![&src.id, &tgt.id, "related_to"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored.as_deref(), Some(stamp));
}

#[test]
fn invalidate_link_defaults_to_now_when_no_timestamp_provided() {
    let conn = test_db();
    let src = make_memory("inv-s", "test", Tier::Long, 5);
    let tgt = make_memory("inv-t", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();
    create_link(&conn, &src.id, &tgt.id, "related_to").unwrap();
    let res = invalidate_link(&conn, &src.id, &tgt.id, "related_to", None, None)
        .unwrap()
        .expect("link must exist");
    // The default is wall-clock now; assert it parses as RFC3339 and
    // is within a small window of the test's "now" (allow 60s skew
    // to accommodate slow runners).
    let parsed = chrono::DateTime::parse_from_rfc3339(&res.valid_until)
        .expect("default valid_until must be RFC3339");
    let now = chrono::Utc::now();
    let drift = now.signed_duration_since(parsed.with_timezone(&chrono::Utc));
    assert!(
        drift.num_seconds().abs() < 60,
        "default valid_until {} should be near now {now}",
        res.valid_until
    );
}

#[test]
fn invalidate_link_returns_none_for_unknown_triple() {
    let conn = test_db();
    // No memories or links created.
    let res = invalidate_link(
        &conn,
        "missing-src",
        "missing-tgt",
        "related_to",
        None,
        None,
    )
    .unwrap();
    assert!(res.is_none());
}

#[test]
fn invalidate_link_returns_none_when_relation_does_not_match() {
    // Link exists for ("related_to") but caller asks for ("supersedes").
    let conn = test_db();
    let src = make_memory("inv-s", "test", Tier::Long, 5);
    let tgt = make_memory("inv-t", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();
    create_link(&conn, &src.id, &tgt.id, "related_to").unwrap();
    let res = invalidate_link(&conn, &src.id, &tgt.id, "supersedes", None, None).unwrap();
    assert!(res.is_none(), "must not match across relation values");
}

#[test]
fn invalidate_link_overwrites_existing_valid_until_and_reports_prior() {
    let conn = test_db();
    let src = make_memory("inv-s", "test", Tier::Long, 5);
    let tgt = make_memory("inv-t", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();
    create_link(&conn, &src.id, &tgt.id, "related_to").unwrap();
    let first = "2026-06-01T00:00:00+00:00";
    let second = "2026-12-01T00:00:00+00:00";
    let r1 = invalidate_link(&conn, &src.id, &tgt.id, "related_to", Some(first), None)
        .unwrap()
        .unwrap();
    assert!(r1.previous_valid_until.is_none());
    let r2 = invalidate_link(&conn, &src.id, &tgt.id, "related_to", Some(second), None)
        .unwrap()
        .unwrap();
    assert_eq!(r2.previous_valid_until.as_deref(), Some(first));
    assert_eq!(r2.valid_until, second);
}

#[test]
fn invalidate_link_distinguishes_relation_when_multiple_links_share_endpoints() {
    // Two links between the same pair, different relations. Invalidating
    // one must not affect the other.
    let conn = test_db();
    let src = make_memory("inv-s", "test", Tier::Long, 5);
    let tgt = make_memory("inv-t", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();
    create_link(&conn, &src.id, &tgt.id, "related_to").unwrap();
    create_link(&conn, &src.id, &tgt.id, "supersedes").unwrap();
    let stamp = "2026-07-15T12:00:00+00:00";
    invalidate_link(&conn, &src.id, &tgt.id, "related_to", Some(stamp), None)
        .unwrap()
        .unwrap();
    let related: Option<String> = conn
        .query_row(
            "SELECT valid_until FROM memory_links \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = 'related_to'",
            params![&src.id, &tgt.id],
            |r| r.get(0),
        )
        .unwrap();
    let supers: Option<String> = conn
        .query_row(
            "SELECT valid_until FROM memory_links \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = 'supersedes'",
            params![&src.id, &tgt.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(related.as_deref(), Some(stamp));
    assert!(
        supers.is_none(),
        "the sibling 'supersedes' link must remain valid"
    );
}

#[test]
fn invalidate_link_preserves_other_columns() {
    // valid_from, observed_by, created_at, signature must not be
    // touched by the invalidate UPDATE.
    let conn = test_db();
    let src = make_memory("inv-s", "test", Tier::Long, 5);
    let tgt = make_memory("inv-t", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO memory_links \
         (source_id, target_id, relation, created_at, valid_from, observed_by) \
         VALUES (?1, ?2, 'related_to', ?3, '2026-01-01T00:00:00+00:00', 'agent-x')",
        params![&src.id, &tgt.id, &now],
    )
    .unwrap();
    invalidate_link(
        &conn,
        &src.id,
        &tgt.id,
        "related_to",
        Some("2026-12-31T23:59:59+00:00"),
        None,
    )
    .unwrap()
    .unwrap();
    let (vf, ob, ca): (Option<String>, Option<String>, String) = conn
        .query_row(
            "SELECT valid_from, observed_by, created_at FROM memory_links \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = 'related_to'",
            params![&src.id, &tgt.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(vf.as_deref(), Some("2026-01-01T00:00:00+00:00"));
    assert_eq!(ob.as_deref(), Some("agent-x"));
    assert_eq!(ca, now);
}

#[test]
fn kg_query_default_excludes_invalidated_edges() {
    // NHI-P3-T7 regression: prior versions returned invalidated
    // edges in default kg_query results. The "current view" filter
    // must exclude any edge whose `valid_until` lies in the past.
    let conn = test_db();
    let src = make_memory("inv-src", "ns", Tier::Long, 5);
    let live = make_memory("inv-live", "ns", Tier::Long, 5);
    let dead = make_memory("inv-dead", "ns", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &live).unwrap();
    insert(&conn, &dead).unwrap();
    // Live edge — no valid_until.
    insert_link_full(&conn, &src.id, &live.id, "related_to", None, None, None);
    // Dead edge — valid_until set in the past.
    insert_link_full(
        &conn,
        &src.id,
        &dead.id,
        "supersedes",
        None,
        Some("2020-01-01T00:00:00+00:00"),
        None,
    );

    // Default ("current view"): only the live edge shows up.
    let current = kg_query(&conn, &src.id, 1, None, None, None, false).unwrap();
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].target_id, live.id);

    // Opt-in: include_invalidated=true returns both edges.
    let full = kg_query(&conn, &src.id, 1, None, None, None, true).unwrap();
    assert_eq!(full.len(), 2);
}
