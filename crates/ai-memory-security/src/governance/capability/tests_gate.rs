// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for capability gate joiners, audit emission, and edge parsing.

use super::tests_token::{cfg_with, mint_fixture, req, signing_key};
use super::*;
use crate::governance::types::Decision;

#[test]
fn apply_grant_deny_is_terminal_ask_flips_on_valid_token() {
    // #3111 — a token that fully verifies AND covers the tuple must NOT
    // flip an operator/rule-derived Deny; only an Ask (pending court) is
    // liftable.
    let (tok, cfg, _, _) = mint_fixture(vec![
        Caveat::OpCeiling(OpLevel::Write),
        Caveat::ExpiresAt(9_999_999_999),
    ]);
    let r = req("Store", "n", "a", 1);
    // Deny is TERMINAL: base unchanged, and the token is never even
    // consulted (NoOp, not Granted/Rejected).
    let (d, out) =
        apply_capability_grant(Decision::Deny("nope".into()), &cfg, true, Some(&tok), &r);
    assert_eq!(d, Decision::Deny("nope".into()), "operator Deny must stand");
    assert_eq!(
        out,
        GrantOutcome::NoOp,
        "a covering token must not turn a Deny into a grant/reject"
    );
    // Ask(pending) → Allow (no regression: the legitimate court lift).
    let (d2, out2) =
        apply_capability_grant(Decision::Ask("court".into()), &cfg, true, Some(&tok), &r);
    assert_eq!(d2, Decision::Allow);
    assert!(matches!(out2, GrantOutcome::Granted { .. }));
}

#[test]
fn apply_grant_identity_when_off_or_allow_or_no_token() {
    let (tok, mut cfg, _, _) = mint_fixture(vec![Caveat::ExpiresAt(9_999)]);
    let r = req("Store", "n", "a", 1);
    // base Allow → unchanged, NoOp
    let (d, out) = apply_capability_grant(Decision::Allow, &cfg, true, Some(&tok), &r);
    assert_eq!(d, Decision::Allow);
    assert_eq!(out, GrantOutcome::NoOp);
    // disabled → unchanged
    cfg.enabled = false;
    let (d2, out2) = apply_capability_grant(Decision::Deny("x".into()), &cfg, true, Some(&tok), &r);
    assert_eq!(d2, Decision::Deny("x".into()));
    assert_eq!(out2, GrantOutcome::NoOp);
    cfg.enabled = true;
    // not enforce → unchanged
    let (d3, _) = apply_capability_grant(Decision::Deny("x".into()), &cfg, false, Some(&tok), &r);
    assert_eq!(d3, Decision::Deny("x".into()));
    // no token → unchanged
    let (d4, out4) = apply_capability_grant(Decision::Deny("x".into()), &cfg, true, None, &r);
    assert_eq!(d4, Decision::Deny("x".into()));
    assert_eq!(out4, GrantOutcome::NoOp);
}

#[test]
fn apply_grant_reject_leaves_base_unchanged() {
    let (tok, cfg, _, _) = mint_fixture(vec![Caveat::ExpiresAt(100)]);
    let r = req("Store", "n", "a", 500); // expired
    // An Ask base DOES reach `verify`; a failed verify leaves it unchanged
    // and audits a reject.
    let (d, out) =
        apply_capability_grant(Decision::Ask("court".into()), &cfg, true, Some(&tok), &r);
    assert_eq!(d, Decision::Ask("court".into()));
    assert_eq!(out, GrantOutcome::Rejected(CapReject::Expired));
    // #3111 — a Deny base short-circuits to NoOp BEFORE `verify`, so an
    // expired (or any) token never produces a Rejected outcome from a
    // Deny: the terminal-Deny property holds structurally.
    let (d2, out2) =
        apply_capability_grant(Decision::Deny("orig".into()), &cfg, true, Some(&tok), &r);
    assert_eq!(d2, Decision::Deny("orig".into()));
    assert_eq!(out2, GrantOutcome::NoOp);
}

#[test]
fn pending_ask_flip_requires_adequate_issuer_ceiling() {
    // An Admin/approve-gated op (Ask base) with only a Write-ceiling
    // issuer must NOT flip — the bare Write token cannot skip the court.
    let key = signing_key(7);
    let secret = b"s".to_vec();
    let tok = mint_with_secret(
        &key,
        &secret,
        "ai:issuer",
        "r",
        vec![Caveat::OpCeiling(OpLevel::Admin), Caveat::ExpiresAt(9_999)],
    )
    .unwrap();
    let cfg = cfg_with("ai:issuer", &key, &secret, OpLevel::Write);
    let r = req("ns-admin-op", "n", "a", 1); // Admin op
    let (d, out) =
        apply_capability_grant(Decision::Ask("court".into()), &cfg, true, Some(&tok), &r);
    assert_eq!(d, Decision::Ask("court".into()));
    assert!(matches!(out, GrantOutcome::Rejected(_)));
}

// -----------------------------------------------------------------
// G10.1-WIRING (T5–T8) unit tests
// -----------------------------------------------------------------

#[test]
fn governed_action_name_is_the_op_level_vocabulary() {
    use crate::models::GovernedAction;
    // The SSOT invariant: the names the gates feed `op_level_of`
    // map to the intended levels (NOT the fail-closed Admin arm).
    assert_eq!(
        op_level_of(governed_action_name(GovernedAction::Store)),
        OpLevel::Write
    );
    assert_eq!(
        op_level_of(governed_action_name(GovernedAction::Delete)),
        OpLevel::Write
    );
    assert_eq!(
        op_level_of(governed_action_name(GovernedAction::Promote)),
        OpLevel::Write
    );
    assert_eq!(
        op_level_of(governed_action_name(GovernedAction::Reflect)),
        OpLevel::Read
    );
    // The lowercase `as_str()` spellings would fail closed HIGH —
    // pinning why `governed_action_name` (not `as_str`) is the SSOT.
    assert_eq!(op_level_of(GovernedAction::Store.as_str()), OpLevel::Admin);
}

#[test]
fn op_level_parse_and_as_str_round_trip() {
    for level in [OpLevel::None, OpLevel::Read, OpLevel::Write, OpLevel::Admin] {
        assert_eq!(OpLevel::parse(level.as_str()), Some(level));
    }
    assert_eq!(OpLevel::parse(" WRITE "), Some(OpLevel::Write));
    assert_eq!(OpLevel::parse("supreme"), None);
    assert_eq!(OpLevel::parse(""), None);
}

fn refusal(reason: &str) -> crate::models::GovernanceDecision {
    use crate::models::{GovernanceLevel, GovernedAction};
    crate::models::GovernanceDecision::Deny(crate::governance::refusal::GovernanceRefusal::new(
        GovernedAction::Store,
        GovernanceLevel::Owner,
        "ai:mallory",
        reason,
    ))
}

#[test]
fn gov_joiner_deny_terminal_pending_flips_preserves_base_on_reject() {
    use crate::models::GovernanceDecision;
    let (tok, cfg, _, _) = mint_fixture(vec![
        Caveat::OpCeiling(OpLevel::Write),
        Caveat::ExpiresAt(9_999_999_999),
    ]);
    let r = req("Store", "n", "a", 1);
    // #3111 — an operator/rule-derived Deny is TERMINAL: even a fully
    // covering token must NOT flip it. The token is never consulted
    // (NoOp, not Granted), and the ORIGINAL refusal envelope stands.
    let (d, out) = apply_capability_grant_gov(refusal("nope"), &cfg, true, Some(&tok), &r);
    match d {
        GovernanceDecision::Deny(refu) => {
            assert_eq!(
                refu.reason, "nope",
                "the operator Deny must stand unchanged"
            );
        }
        other => panic!("operator Deny must stay terminal, got {other:?}"),
    }
    assert_eq!(
        out,
        GrantOutcome::NoOp,
        "a covering token must not turn a Deny into a grant/reject"
    );
    // Pending → Allow on a valid token.
    let (d2, out2) = apply_capability_grant_gov(
        GovernanceDecision::Pending(String::new()),
        &cfg,
        true,
        Some(&tok),
        &r,
    );
    assert_eq!(d2, GovernanceDecision::Allow);
    assert!(matches!(out2, GrantOutcome::Granted { .. }));
    // Reject (expired) on the only base that reaches `verify` — a
    // Pending court — returns the ORIGINAL base byte-identical with a
    // Rejected outcome (reject preserves the base envelope).
    let expired = req("Store", "n", "a", 99_999_999_999);
    let (d3, out3) = apply_capability_grant_gov(
        GovernanceDecision::Pending("court-7".into()),
        &cfg,
        true,
        Some(&tok),
        &expired,
    );
    match d3 {
        GovernanceDecision::Pending(id) => assert_eq!(id, "court-7"),
        other => panic!("base must be unchanged on reject, got {other:?}"),
    }
    assert_eq!(out3, GrantOutcome::Rejected(CapReject::Expired));
    // #3111 — a Deny base short-circuits to NoOp BEFORE `verify`, so even
    // an expired (would-reject) token never turns that Deny into a
    // Rejected outcome: the terminal-Deny envelope is returned verbatim.
    let (dd, outd) =
        apply_capability_grant_gov(refusal("original"), &cfg, true, Some(&tok), &expired);
    match dd {
        GovernanceDecision::Deny(refu) => assert_eq!(refu.reason, "original"),
        other => panic!("operator Deny must stay terminal, got {other:?}"),
    }
    assert_eq!(outd, GrantOutcome::NoOp);
    // Allow base → identity NoOp.
    let (d4, out4) =
        apply_capability_grant_gov(GovernanceDecision::Allow, &cfg, true, Some(&tok), &r);
    assert_eq!(d4, GovernanceDecision::Allow);
    assert_eq!(out4, GrantOutcome::NoOp);
}

#[test]
fn apply_at_gate_identity_without_token_or_when_disabled() {
    use crate::models::{GovernanceDecision, GovernedAction};
    let _cap = crate::config::lock_capability_config_for_test();
    crate::config::clear_capability_config_for_test();
    // No token — never consults the config, base unchanged.
    let base = refusal("keep");
    let d = apply_at_gate(base, GovernedAction::Store, "ns", "ai:x", None);
    match d {
        GovernanceDecision::Deny(r) => assert_eq!(r.reason, "keep"),
        other => panic!("expected unchanged Deny, got {other:?}"),
    }
    // Token presented but the process-wide config is the compiled
    // default (DISABLED) — still identity.
    let (tok, _, _, _) = mint_fixture(vec![Caveat::ExpiresAt(9_999_999_999)]);
    let d2 = apply_at_gate(
        refusal("still-kept"),
        GovernedAction::Store,
        "ns",
        "ai:x",
        Some(&tok),
    );
    match d2 {
        GovernanceDecision::Deny(r) => assert_eq!(r.reason, "still-kept"),
        other => panic!("expected unchanged Deny, got {other:?}"),
    }
}

#[test]
fn apply_at_gate_operator_deny_terminal_pending_flips() {
    use crate::models::{GovernanceDecision, GovernedAction};
    // #6119: the pending-lift below emits a `capability-grant` row via
    // `audit_grant_outcome`; hold the forensic sink lock (taken before the
    // capability-config lock; no test takes them in the reverse order).
    let _sink = crate::governance::audit::forensic_sink_test_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _cap = crate::config::lock_capability_config_for_test();
    let (tok, cfg, _, _) = mint_fixture(vec![
        Caveat::OpCeiling(OpLevel::Write),
        Caveat::ExpiresAt(9_999_999_999),
    ]);
    crate::config::set_active_capability_config(cfg);
    // #3111 — an operator Deny is TERMINAL at the gate: a fully covering
    // token confers nothing, the refusal envelope is returned verbatim.
    let d = apply_at_gate(
        refusal("deny"),
        GovernedAction::Store,
        "ns",
        "ai:x",
        Some(&tok),
    );
    match d {
        GovernanceDecision::Deny(r) => {
            assert_eq!(r.reason, "deny", "operator Deny is terminal at the gate");
        }
        other => panic!("operator Deny must stand at the gate, got {other:?}"),
    }
    // Positive path still works: a legitimate pending court IS liftable at
    // the gate by the same covering token (the gate is not a blanket
    // no-op — only Deny is terminal).
    let dp = apply_at_gate(
        GovernanceDecision::Pending(String::new()),
        GovernedAction::Store,
        "ns",
        "ai:x",
        Some(&tok),
    );
    assert_eq!(
        dp,
        GovernanceDecision::Allow,
        "a pending court must lift on a covering token"
    );
    // An expired presentation leaves the base unchanged.
    let (past, cfg2, _, _) = mint_fixture(vec![Caveat::ExpiresAt(1)]);
    crate::config::set_active_capability_config(cfg2);
    let d2 = apply_at_gate(
        refusal("kept"),
        GovernedAction::Store,
        "ns",
        "ai:x",
        Some(&past),
    );
    assert!(
        matches!(d2, GovernanceDecision::Deny(ref r) if r.reason == "kept"),
        "expired token must confer nothing, got {d2:?}"
    );
    crate::config::clear_capability_config_for_test();
}

#[test]
fn parse_presented_token_is_feature_gated_and_fail_closed() {
    let _cap = crate::config::lock_capability_config_for_test();
    crate::config::clear_capability_config_for_test();
    // Absent/blank ⇒ Ok(None) regardless of the flag — the bare-ACL
    // path for a caller that presents NO credential is unchanged.
    assert_eq!(parse_presented_token(None, "a"), Ok(None));
    assert_eq!(parse_presented_token(Some("   "), "a"), Ok(None));
    // Disabled ⇒ Ok(None) WITHOUT parsing, even for garbage AND even
    // for a well-formed token (zero behavioural delta while off).
    let (tok, cfg, _, _) = mint_fixture(vec![Caveat::ExpiresAt(9_999_999_999)]);
    let wire = tok.to_wire().unwrap();
    assert_eq!(
        parse_presented_token(Some("cap1:!!!garbage"), "a"),
        Ok(None)
    );
    assert_eq!(parse_presented_token(Some(&wire), "a"), Ok(None));
    // Enabled ⇒ a valid token parses.
    crate::config::set_active_capability_config(cfg);
    assert_eq!(parse_presented_token(Some(&wire), "a"), Ok(Some(tok)));
    crate::config::clear_capability_config_for_test();
}

/// REGRESSION (fail-open fix): a PRESENTED-but-unparseable credential
/// must be a typed refusal, never silently downgraded to "anonymous,
/// bare ACL decides". Pre-fix this returned `None` — byte-identical to
/// presenting nothing at all.
#[test]
fn presented_but_unparseable_token_is_refused_not_downgraded() {
    // #6119: this test appends to the process-global forensic sink; hold the
    // sink lock FIRST, then the capability-config lock (order: forensic -> cap).
    let _sink = crate::governance::audit::forensic_sink_test_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _cap = crate::config::lock_capability_config_for_test();
    crate::config::clear_capability_config_for_test();
    let (_tok, cfg, _, _) = mint_fixture(vec![Caveat::ExpiresAt(9_999_999_999)]);
    crate::config::set_active_capability_config(cfg);
    let err = parse_presented_token(Some("cap1:!!!garbage"), "a")
        .expect_err("a presented-but-unparseable credential must FAIL CLOSED");
    // The rejection is typed and carries a stable audit code.
    assert!(!err.code().is_empty());
    // The operator-facing message names the remedy.
    let msg = edge_reject_message(&err);
    assert!(
        msg.contains(EDGE_REJECT_REMEDY),
        "message must be actionable: {msg}"
    );
    // A DIFFERENT well-formed-but-wrong-version envelope also refuses.
    assert!(parse_presented_token(Some("cap9:aGk="), "a").is_err());
    crate::config::clear_capability_config_for_test();
}

#[test]
fn audit_grant_outcome_noop_emits_nothing() {
    // #6119: the Granted / Rejected calls below append rows to the
    // process-global forensic sink when a sibling `governance::audit`
    // test has it initialised. Serialise against those tests.
    let _sink = crate::governance::audit::forensic_sink_test_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    // NoOp must not panic and must not attempt any I/O; the sink may be
    // initialised by a sibling `governance::audit` test (hence the lock
    // above), and `record_decision` is a no-op when it is not.
    let r = req("Store", "n", "a", 1);
    audit_grant_outcome(&r, "deny", &GrantOutcome::NoOp);
    audit_grant_outcome(
        &r,
        "deny",
        &GrantOutcome::Granted {
            root_id: "rid".into(),
            issuer: "iss".into(),
            op_level: OpLevel::Write,
        },
    );
    audit_grant_outcome(&r, "pending", &GrantOutcome::Rejected(CapReject::Expired));
}

#[test]
fn capability_and_issuer_config_debug_redact_root_secret() {
    let signing = ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32]);
    let sentinel = "cap-root-sentinel-bytes-01234567";
    let issuer = IssuerConfig {
        pubkey: signing.verifying_key(),
        root_secret: sentinel.as_bytes().to_vec(),
        max_op: OpLevel::Write,
        namespace_prefix: Some("team/".to_string()),
    };
    let issuer_dbg = format!("{issuer:?}");
    assert!(issuer_dbg.contains("IssuerConfig"), "{issuer_dbg}");
    assert!(issuer_dbg.contains("<redacted>"), "{issuer_dbg}");
    assert!(issuer_dbg.contains("max_op"), "{issuer_dbg}");
    assert!(issuer_dbg.contains("namespace_prefix"), "{issuer_dbg}");
    assert!(
        !issuer_dbg.contains(sentinel),
        "root_secret must never appear in Debug: {issuer_dbg}"
    );

    let mut issuers = std::collections::BTreeMap::new();
    issuers.insert("ai:iss".to_string(), issuer);
    let cfg = CapabilityConfig {
        enabled: true,
        issuers,
    };
    assert_eq!(cfg.issuer_count(), 1);
    let cfg_dbg = format!("{cfg:?}");
    assert!(cfg_dbg.contains("CapabilityConfig"), "{cfg_dbg}");
    assert!(cfg_dbg.contains("enabled: true"), "{cfg_dbg}");
    assert!(cfg_dbg.contains("issuer_count: 1"), "{cfg_dbg}");
}
