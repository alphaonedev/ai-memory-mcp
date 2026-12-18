// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::identity::keypair as kp_mod;
use crate::identity::sign::{self, SignableCheckpointResolution, SignableTransition};

fn fixture<'a>(action_id: &'a str, claimed_by: Option<&'a str>) -> SignableTransition<'a> {
    SignableTransition {
        action_id,
        namespace: "_act",
        from_state: "pending",
        to_state: "claimed",
        claimed_by,
        nonce: b"nonce-0001",
        created_at: 1_700_000_000,
    }
}

#[test]
fn signed_with_enrolled_key_accepts() {
    let kp = kp_mod::generate("alice").unwrap();
    let s = fixture("a1", Some("alice"));
    let sig = sign::sign_transition(&kp, &s).unwrap();
    assert_eq!(
        authorize_remote_transition(&s, &sig, Some(&kp.public), None, true),
        TransitionAuthz::Accept
    );
}

#[test]
fn unsigned_rejected_when_required_accepted_when_permissive() {
    let s = fixture("a1", Some("alice"));
    assert_eq!(
        authorize_remote_transition(&s, &[], None, None, true),
        TransitionAuthz::RejectUnsigned
    );
    assert_eq!(
        authorize_remote_transition(&s, &[], None, None, false),
        TransitionAuthz::AcceptUnverified
    );
}

#[test]
fn signed_but_actor_not_enrolled_rejects_when_required() {
    let kp = kp_mod::generate("alice").unwrap();
    let s = fixture("a1", Some("alice"));
    let sig = sign::sign_transition(&kp, &s).unwrap();
    // No enrolled key for the actor → fail-closed reject; permissive accept.
    assert_eq!(
        authorize_remote_transition(&s, &sig, None, None, true),
        TransitionAuthz::RejectNotEnrolled
    );
    assert_eq!(
        authorize_remote_transition(&s, &sig, None, None, false),
        TransitionAuthz::AcceptUnverified
    );
}

#[test]
fn forged_signature_rejected_even_when_permissive() {
    let signer = kp_mod::generate("mallory").unwrap();
    let victim = kp_mod::generate("alice").unwrap();
    let s = fixture("a1", Some("alice"));
    // Mallory signs, but we verify against alice's enrolled key → forged.
    let sig = sign::sign_transition(&signer, &s).unwrap();
    assert_eq!(
        authorize_remote_transition(&s, &sig, Some(&victim.public), None, true),
        TransitionAuthz::RejectForged
    );
    // Forged is rejected unconditionally — permissive mode does not relax it.
    assert_eq!(
        authorize_remote_transition(&s, &sig, Some(&victim.public), None, false),
        TransitionAuthz::RejectForged
    );
}

#[test]
fn tampered_surface_rejected() {
    let kp = kp_mod::generate("alice").unwrap();
    let s = fixture("a1", Some("alice"));
    let sig = sign::sign_transition(&kp, &s).unwrap();
    // Same signature, but the to_state was tampered after signing.
    let tampered = SignableTransition {
        to_state: "done",
        ..fixture("a1", Some("alice"))
    };
    assert_eq!(
        authorize_remote_transition(&tampered, &sig, Some(&kp.public), None, true),
        TransitionAuthz::RejectForged
    );
}

#[test]
fn require_signal_sig_default_strict_and_falsy_opts_out() {
    // #1801→#1954 item 5 — the signal lane flipped `false → true` at
    // v1.0.0: UNSET now resolves STRICT; an explicit FALSY token is the
    // `=0` escape-hatch opt-out; truthy opts in. Any other set value falls
    // through to the (now strict) default — a typo never weakens it.
    // SAFETY: single-threaded mutation of a var no other test reads.
    unsafe { std::env::remove_var(REQUIRE_SIGNAL_SIG_ENV) };
    assert!(require_signal_sig_enabled(), "unset → strict (v1.0.0 flip)");
    // Unset → the boot notice still fires (now announcing the ACTIVE flip).
    assert!(
        signal_sig_flip_notice().is_some(),
        "unset → flip notice armed"
    );
    warn_fed_sig_default_flip_once();
    for truthy in ["1", "true", "yes", "on", "  on  "] {
        unsafe { std::env::set_var(REQUIRE_SIGNAL_SIG_ENV, truthy) };
        assert!(require_signal_sig_enabled(), "{truthy:?} → strict");
    }
    for falsy in ["0", "false", "no", "off"] {
        unsafe { std::env::set_var(REQUIRE_SIGNAL_SIG_ENV, falsy) };
        assert!(
            !require_signal_sig_enabled(),
            "{falsy:?} → permissive opt-out"
        );
        // Any explicit set value (opt-in OR opt-out) suppresses the notice.
        assert!(signal_sig_flip_notice().is_none(), "{falsy:?} → suppressed");
    }
    // An unrecognized set value falls through to the strict default.
    unsafe { std::env::set_var(REQUIRE_SIGNAL_SIG_ENV, "garbage") };
    assert!(
        require_signal_sig_enabled(),
        "garbage → strict default (fail-closed)"
    );
    unsafe { std::env::remove_var(REQUIRE_SIGNAL_SIG_ENV) };
}

#[test]
fn require_write_sig_default_strict_and_falsy_opts_out() {
    // #1801→#1954 item 5/6 — the write lane flipped `false → true` at
    // v1.0.0: UNSET now resolves STRICT; `AI_MEMORY_FED_REQUIRE_WRITE_SIG=0`
    // (or any falsy token) is the byte-identical pre-flip permissive
    // opt-out (regression test (d)); truthy opts in. SAFETY: single-
    // threaded mutation of a var no other test reads.
    unsafe { std::env::remove_var(REQUIRE_WRITE_SIG_ENV) };
    assert!(require_write_sig_enabled(), "unset → strict (v1.0.0 flip)");
    assert!(
        write_sig_flip_notice().is_some(),
        "unset → flip notice armed"
    );
    for truthy in ["1", "true", "yes", "on", "  on  "] {
        unsafe { std::env::set_var(REQUIRE_WRITE_SIG_ENV, truthy) };
        assert!(require_write_sig_enabled(), "{truthy:?} → strict");
    }
    for falsy in ["0", "false", "no", "off"] {
        unsafe { std::env::set_var(REQUIRE_WRITE_SIG_ENV, falsy) };
        assert!(
            !require_write_sig_enabled(),
            "{falsy:?} → permissive opt-out"
        );
        assert!(write_sig_flip_notice().is_none(), "{falsy:?} → suppressed");
    }
    unsafe { std::env::set_var(REQUIRE_WRITE_SIG_ENV, "garbage") };
    assert!(
        require_write_sig_enabled(),
        "garbage → strict default (fail-closed)"
    );
    unsafe { std::env::remove_var(REQUIRE_WRITE_SIG_ENV) };
}

#[test]
fn require_push_namespace_scope_default_strict_and_falsy_opts_out() {
    // #2447 — the write-lane sibling of the two resolver tests above, and
    // the co-located precedence pin the env-table row 147 points at (this
    // is a direct-read knob, so it takes no `config_precedence` entry —
    // the #84/#85/#87/#94/#96/#123/#125/#132 pattern). SAFETY: single-
    // threaded mutation of a var no other test reads.
    unsafe { std::env::remove_var(REQUIRE_PUSH_NAMESPACE_SCOPE_ENV) };
    assert!(
        require_push_namespace_scope_enabled(),
        "unset → strict; a FED_REQUIRE_* knob defaulting permissive would \
         be grammar-illegal (all 7 siblings are default-ON at v1.0.0)"
    );
    for truthy in ["1", "true", "yes", "on", "  on  "] {
        unsafe { std::env::set_var(REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, truthy) };
        assert!(
            require_push_namespace_scope_enabled(),
            "{truthy:?} → strict"
        );
    }
    for falsy in ["0", "false", "no", "off", "  off  "] {
        unsafe { std::env::set_var(REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, falsy) };
        assert!(
            !require_push_namespace_scope_enabled(),
            "{falsy:?} → the staged-rollout opt-out"
        );
    }
    // The shared `env_flag_default_on` grammar trims but does NOT
    // case-fold, so an uppercase token is unrecognised and therefore
    // fail-closed — identical to all 7 sibling FED_REQUIRE_* knobs.
    unsafe { std::env::set_var(REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, "OFF") };
    assert!(
        require_push_namespace_scope_enabled(),
        "\"OFF\" is not a recognised falsy token → stays strict"
    );
    unsafe { std::env::set_var(REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, "garbage") };
    assert!(
        require_push_namespace_scope_enabled(),
        "garbage → strict default (a typo must never silently widen scope)"
    );
    unsafe { std::env::remove_var(REQUIRE_PUSH_NAMESPACE_SCOPE_ENV) };
}

/// #2447/#3582 — absent allowlists refuse required scope; configured
/// scopes still enforce both claimed and stored namespaces.
#[test]
fn inbound_write_namespace_verdict_layers() {
    use crate::federation::peer_attestation::{PeerAttestationConfig, PeerScope};

    let zero_config = PeerAttestationConfig::default();
    assert!(
        !inbound_write_namespace_authorized(
            "memories",
            "id-1",
            "secure/ops",
            None,
            &zero_config,
            Some("peer-1"),
            true,
        ),
        "#3582: required namespace scope refuses without an allowlist"
    );

    let mut scoped = PeerAttestationConfig::default();
    scoped.peers.insert(
        "peer-1".to_string(),
        PeerScope {
            allowed_sender_agent_ids: vec![],
            allowed_namespaces: vec!["public/*".to_string()],
        },
    );
    assert!(
        inbound_write_namespace_authorized(
            "memories",
            "id-1",
            "public/ok",
            None,
            &scoped,
            Some("peer-1"),
            true,
        ),
        "Layer 1: in-scope claimed namespace accepted"
    );
    assert!(
        !inbound_write_namespace_authorized(
            "memories",
            "id-1",
            "secure/ops",
            None,
            &scoped,
            Some("peer-1"),
            true,
        ),
        "Layer 1: out-of-scope claimed namespace refused"
    );
    assert!(
        !inbound_write_namespace_authorized(
            "memories",
            "id-1",
            "public/loot",
            Some("secure/ops"),
            &scoped,
            Some("peer-1"),
            true,
        ),
        "Layer 1: an in-scope CLAIM cannot launder an out-of-scope STORED \
         namespace — this is the merge-clobber bypass"
    );

    let mut unscoped = PeerAttestationConfig::default();
    unscoped.peers.insert(
        "peer-1".to_string(),
        PeerScope {
            allowed_sender_agent_ids: vec!["a".to_string()],
            allowed_namespaces: vec![],
        },
    );
    assert!(
        !inbound_write_namespace_authorized(
            "memories",
            "id-1",
            "public/ok",
            None,
            &unscoped,
            Some("peer-1"),
            true,
        ),
        "Layer 2 ON: an enrolled peer declaring no scope is refused"
    );
    assert!(
        inbound_write_namespace_authorized(
            "memories",
            "id-1",
            "public/ok",
            None,
            &unscoped,
            Some("peer-1"),
            false,
        ),
        "Layer 2 OFF: the staged-rollout opt-out restores the legacy posture"
    );
}

/// #2649 / #2650 — crypto lanes must share the same Layer-1 namespace choke
/// as memories (authentication is not authorization). Pins the lane tokens
/// the receive loop passes so a rename cannot silently drop confinement.
#[test]
fn inbound_write_namespace_refuses_crypto_lanes_out_of_scope_2649_2650() {
    use crate::federation::peer_attestation::{PeerAttestationConfig, PeerScope};

    let mut scoped = PeerAttestationConfig::default();
    scoped.peers.insert(
        "peer-1".to_string(),
        PeerScope {
            allowed_sender_agent_ids: vec![],
            allowed_namespaces: vec!["public/*".to_string()],
        },
    );

    // #2649 — action_transitions subject is the **stored** action namespace.
    assert!(
        inbound_write_namespace_authorized(
            LANE_ACTION_TRANSITIONS,
            "act-1",
            "public/ok",
            Some("public/ok"),
            &scoped,
            Some("peer-1"),
            true,
        ),
        "in-scope stored action namespace accepted"
    );
    assert!(
        !inbound_write_namespace_authorized(
            LANE_ACTION_TRANSITIONS,
            "act-1",
            "secure/ops",
            Some("secure/ops"),
            &scoped,
            Some("peer-1"),
            true,
        ),
        "#2649: out-of-scope stored action namespace refused"
    );

    // #2650 — checkpoints subject is the wire-claimed freeze-anchor ns.
    assert!(
        inbound_write_namespace_authorized(
            LANE_CHECKPOINTS,
            "cp-1",
            "public/ok",
            None,
            &scoped,
            Some("peer-1"),
            true,
        ),
        "in-scope checkpoint namespace accepted"
    );
    assert!(
        !inbound_write_namespace_authorized(
            LANE_CHECKPOINTS,
            "cp-1",
            "secure/ops",
            None,
            &scoped,
            Some("peer-1"),
            true,
        ),
        "#2650: out-of-scope checkpoint namespace refused"
    );
}

/// #2488 — the by-id verdict's `Option<&str>` contract, exercised without
/// any HTTP/DB plumbing. The `None` arms are the whole point of the type
/// change: one must reach Layer 2 (the shape whose gate #2488 skipped), the
/// other must fail CLOSED (the shape a fabricated `unwrap_or("")` would have
/// silently glob-matched into a Layer-1 accept-or-refuse on an empty string).
#[test]
fn inbound_by_id_verdict_option_contract_2488() {
    use crate::federation::peer_attestation::{PeerAttestationConfig, PeerScope};

    // #3582: required scope refuses absent configuration whether or not
    // the caller resolved a stored namespace.
    let zero_config = PeerAttestationConfig::default();
    for stored in [None, Some("secure/ops")] {
        assert!(
            !inbound_by_id_namespace_authorized(
                LANE_DELETIONS,
                "id-1",
                stored,
                &zero_config,
                Some("peer-1"),
                true,
            ),
            "#3582: required namespace scope refuses without an allowlist"
        );
    }

    // ENROLLED + UNSCOPED — #2488. Layer 1 is NOT armed, so the caller
    // legitimately elides the probe and passes `None`; the verdict must
    // still reach Layer 2 rather than skipping all checking.
    let mut unscoped = PeerAttestationConfig::default();
    unscoped.peers.insert(
        "peer-1".to_string(),
        PeerScope {
            allowed_sender_agent_ids: vec!["a".to_string()],
            allowed_namespaces: vec![],
        },
    );
    assert!(
        !inbound_by_id_namespace_authorized(
            LANE_DELETIONS,
            "id-1",
            None,
            &unscoped,
            Some("peer-1"),
            true,
        ),
        "#2488: an enrolled peer declaring no scope must be REFUSED on the \
         by-id lane even though the stored namespace was never read — this is \
         the arm the read-elision predicate made unreachable"
    );
    assert!(
        inbound_by_id_namespace_authorized(
            LANE_DELETIONS,
            "id-1",
            None,
            &unscoped,
            Some("peer-1"),
            false,
        ),
        "#2488: the env-row-147 rollout opt-out must be REACHABLE on this lane"
    );

    // ENROLLED + SCOPED — Layer 1 armed. `Some` behaves as before, and
    // `None` (a caller that wrongly elided a load-bearing probe) must fail
    // CLOSED rather than be waved through.
    let mut scoped = PeerAttestationConfig::default();
    scoped.peers.insert(
        "peer-1".to_string(),
        PeerScope {
            allowed_sender_agent_ids: vec![],
            allowed_namespaces: vec!["public/*".to_string()],
        },
    );
    assert!(
        inbound_by_id_namespace_authorized(
            LANE_DELETIONS,
            "id-1",
            Some("public/ok"),
            &scoped,
            Some("peer-1"),
            true,
        ),
        "Layer 1: an in-scope stored namespace is applied"
    );
    assert!(
        !inbound_by_id_namespace_authorized(
            LANE_DELETIONS,
            "id-1",
            Some("secure/ops"),
            &scoped,
            Some("peer-1"),
            true,
        ),
        "Layer 1: an out-of-scope stored namespace is refused (#1934)"
    );
    assert!(
        !inbound_by_id_namespace_authorized(
            LANE_DELETIONS,
            "id-1",
            None,
            &scoped,
            Some("peer-1"),
            true,
        ),
        "#2488 fail-closed: `None` while Layer 1 IS armed means the caller \
         elided a load-bearing probe; the stored namespace decides on that \
         path, so an absent value must never be admitted"
    );

    // #2497 — the two peer shapes the knob must NEVER govern. Under an
    // ENROLLED posture, a header-absent (`None`) or unenrolled peer is
    // refused UNCONDITIONALLY: both knob states, both allowlist shapes,
    // both `stored_namespace` values. The knob-OFF arms are the
    // regression — the first #2488 fix returned `true` for every one of
    // them, granting an anonymous or unknown peer unbounded delete-by-id.
    for cfg in [&unscoped, &scoped] {
        for peer in [None, Some("peer-not-enrolled"), Some("   ")] {
            for require in [true, false] {
                for stored in [None, Some("public/ok"), Some("secure/ops")] {
                    assert!(
                        !inbound_by_id_namespace_authorized(
                            LANE_DELETIONS,
                            "id-1",
                            stored,
                            cfg,
                            peer,
                            require,
                        ),
                        "#2497: under an enrolled posture a header-absent / \
                         unenrolled / whitespace-only peer must be REFUSED \
                         unconditionally — the rollout knob governs only an \
                         ENROLLED peer that declared no allowed_namespaces. \
                         require={require} stored={stored:?}"
                    );
                    // Same contract on the WRITE lane's shared entry point,
                    // so the two lanes cannot disagree about these shapes.
                    assert!(
                        !inbound_write_namespace_authorized(
                            "memories",
                            "id-1",
                            "public/ok",
                            stored,
                            cfg,
                            peer,
                            require,
                        ),
                        "#2497: the write lane must refuse the same shapes \
                         identically. require={require}"
                    );
                }
            }
        }
    }

    // #3582: removing the allowlist cannot bypass required scope,
    // regardless of the header shape.
    for peer in [None, Some("peer-not-enrolled")] {
        assert!(
            !inbound_by_id_namespace_authorized(
                LANE_DELETIONS,
                "id-1",
                None,
                &zero_config,
                peer,
                true,
            ),
            "#3582: required namespace scope refuses without an allowlist"
        );
    }
}

#[test]
fn fed_require_sig_defaults_flipped_strict_at_v1_0_0() {
    // #1801→#1954 item 5 — the v1.0.0 flip: BOTH lane consts are now `true`
    // (required), split out of the former single `FED_REQUIRE_SIG_DEFAULT`
    // so each lane is independently revertable (set its const back to
    // `false`). Federation inbound IS the network surface (ruling 9e9c3cf2).
    assert!(
        FED_REQUIRE_WRITE_SIG_DEFAULT,
        "v1.0.0 flips the write-sig lane to required"
    );
    assert!(
        FED_REQUIRE_SIGNAL_SIG_DEFAULT,
        "v1.0.0 flips the signal-sig lane to required"
    );
}

#[test]
fn fed_sig_flip_warning_messages_cite_ruling_and_opt_out() {
    // #1954: the named-const flip WARNs carry the load-bearing facts —
    // the v1.0.0 flip, the 9e9c3cf2 network-surface ruling, and the =1/=0
    // opt path. Pure (no env mutation): the unset/set gating is asserted
    // in the per-var owner tests so exactly one test mutates each var.
    for msg in [
        FED_REQUIRE_WRITE_SIG_FLIP_WARNING,
        FED_REQUIRE_SIGNAL_SIG_FLIP_WARNING,
    ] {
        assert!(msg.contains("v1.0.0"), "names the flip release");
        assert!(msg.contains("9e9c3cf2"), "cites the network-surface ruling");
        assert!(msg.contains("REQUIRED"), "states the flipped posture");
        assert!(msg.contains("=0"), "names the permissive opt-out");
    }
}

#[test]
fn quarantine_unattributed_default_permissive_and_truthy_opts_in() {
    // #1948 — mirrors the #1464 write-sig knob shape: default OFF
    // (permissive), truthy (`1`/`true`/`yes`/`on`) opts in. SAFETY:
    // single-threaded mutation of a var no other test reads.
    unsafe { std::env::remove_var(FED_QUARANTINE_UNATTRIBUTED_ENV) };
    assert!(
        !quarantine_unattributed_enabled(),
        "unset → permissive default"
    );
    for truthy in ["1", "true", "yes", "on", "  on  "] {
        unsafe { std::env::set_var(FED_QUARANTINE_UNATTRIBUTED_ENV, truthy) };
        assert!(quarantine_unattributed_enabled(), "{truthy:?} → opt-in");
    }
    for falsy in ["0", "false", "no", "off", ""] {
        unsafe { std::env::set_var(FED_QUARANTINE_UNATTRIBUTED_ENV, falsy) };
        assert!(!quarantine_unattributed_enabled(), "{falsy:?} → permissive");
    }
    unsafe { std::env::remove_var(FED_QUARANTINE_UNATTRIBUTED_ENV) };
}

#[test]
fn local_lease_held_by_other_rejects_before_signature() {
    let kp = kp_mod::generate("alice").unwrap();
    let s = fixture("a1", Some("alice"));
    let sig = sign::sign_transition(&kp, &s).unwrap();
    // A valid signature does NOT override a conflicting local lease holder.
    assert_eq!(
        authorize_remote_transition(&s, &sig, Some(&kp.public), Some("bob"), true),
        TransitionAuthz::RejectLeaseConflict
    );
    // Matching holder is fine.
    assert_eq!(
        authorize_remote_transition(&s, &sig, Some(&kp.public), Some("alice"), true),
        TransitionAuthz::Accept
    );
}

// ---- FED-RQ-01 (#1936) — authorize_remote_checkpoint_resolution ----

fn cp_fixture(verdict: &'static str) -> SignableCheckpointResolution<'static> {
    SignableCheckpointResolution {
        checkpoint_id: "cp-1",
        namespace: "_epoch",
        state: "resolved",
        resolved_by: "alice",
        resolution: Some(verdict),
        resolved_at: 1_700_000_900,
    }
}

#[test]
fn checkpoint_signed_with_enrolled_key_accepts() {
    let kp = kp_mod::generate("alice").unwrap();
    let r = cp_fixture("approved");
    let sig = sign::sign_checkpoint_resolution(&kp, &r).unwrap();
    assert_eq!(
        authorize_remote_checkpoint_resolution(&r, &sig, Some(&kp.public), true),
        CheckpointResolutionAuthz::Accept(kp.public)
    );
}

#[test]
fn checkpoint_unsigned_rejected_when_required_accepted_when_permissive() {
    let r = cp_fixture("approved");
    assert_eq!(
        authorize_remote_checkpoint_resolution(&r, &[], None, true),
        CheckpointResolutionAuthz::RejectUnsigned
    );
    assert_eq!(
        authorize_remote_checkpoint_resolution(&r, &[], None, false),
        CheckpointResolutionAuthz::AcceptUnverified
    );
}

#[test]
fn checkpoint_signed_but_resolver_not_enrolled_rejects_when_required() {
    let kp = kp_mod::generate("alice").unwrap();
    let r = cp_fixture("approved");
    let sig = sign::sign_checkpoint_resolution(&kp, &r).unwrap();
    assert_eq!(
        authorize_remote_checkpoint_resolution(&r, &sig, None, true),
        CheckpointResolutionAuthz::RejectNotEnrolled
    );
    assert_eq!(
        authorize_remote_checkpoint_resolution(&r, &sig, None, false),
        CheckpointResolutionAuthz::AcceptUnverified
    );
}

/// v1.0.0 #3164 (ERRORS-09) — `Accept` CARRIES the key that verified the
/// resolution, and the permissive branches can no longer produce it. The
/// old shape returned a bare `Accept` from three different branches, only
/// one of which had actually authenticated anything — which is what made
/// `mcp::tools::checkpoint`'s `.expect("Accept implies an enrolled
/// verifying key")` one config flag away from a remote-triggerable panic.
#[test]
fn checkpoint_accept_carries_the_verifying_key_and_permissive_cannot_produce_it_3164() {
    let kp = kp_mod::generate("alice").unwrap();
    let r = cp_fixture("approved");
    let sig = sign::sign_checkpoint_resolution(&kp, &r).unwrap();

    match authorize_remote_checkpoint_resolution(&r, &sig, Some(&kp.public), true) {
        CheckpointResolutionAuthz::Accept(verified) => assert_eq!(
            verified, kp.public,
            "Accept must carry the ENROLLED key the signature verified against"
        ),
        other => panic!("expected an authenticated Accept, got {other:?}"),
    }

    // Both permissive branches: applied, but NOT authenticated. Neither can
    // be pattern-matched as `Accept(_)`, so no caller can extract a key
    // that was never verified.
    for verdict in [
        authorize_remote_checkpoint_resolution(&r, &[], None, false),
        authorize_remote_checkpoint_resolution(&r, &sig, None, false),
    ] {
        assert_eq!(verdict, CheckpointResolutionAuthz::AcceptUnverified);
        assert!(
            !matches!(verdict, CheckpointResolutionAuthz::Accept(_)),
            "#3164: an unauthenticated permissive accept must be unrepresentable as Accept"
        );
    }
}

#[test]
fn checkpoint_forged_signature_rejected_even_when_permissive() {
    let mallory = kp_mod::generate("mallory").unwrap();
    let alice = kp_mod::generate("alice").unwrap();
    let r = cp_fixture("approved");
    // Mallory signs, but we verify against alice's enrolled key → forged.
    let sig = sign::sign_checkpoint_resolution(&mallory, &r).unwrap();
    assert_eq!(
        authorize_remote_checkpoint_resolution(&r, &sig, Some(&alice.public), true),
        CheckpointResolutionAuthz::RejectForged
    );
    // Forged is rejected unconditionally — permissive mode does not relax it.
    assert_eq!(
        authorize_remote_checkpoint_resolution(&r, &sig, Some(&alice.public), false),
        CheckpointResolutionAuthz::RejectForged
    );
}

#[test]
fn checkpoint_tampered_verdict_rejected() {
    let kp = kp_mod::generate("alice").unwrap();
    let signed_over = cp_fixture("approved");
    let sig = sign::sign_checkpoint_resolution(&kp, &signed_over).unwrap();
    // Same signature, but the verdict was flipped after signing.
    let tampered = cp_fixture("rejected");
    assert_eq!(
        authorize_remote_checkpoint_resolution(&tampered, &sig, Some(&kp.public), true),
        CheckpointResolutionAuthz::RejectForged
    );
}

// ---- FED-RQ-03 (#1947) — policy_version REFUSE-STALE gate ----

#[test]
fn policy_freshness_refuses_only_detected_stale() {
    use PolicyFreshnessVerdict::{Accept, RefuseStale};
    // Absent sender epoch → fail-OPEN regardless of local seq or require.
    assert_eq!(
        evaluate_inbound_policy_freshness(None, 5, true),
        Accept,
        "absent epoch → fail-open (undeterminable, rollout safety)"
    );
    // Stale (strictly behind) + required → the sole refusal.
    assert_eq!(
        evaluate_inbound_policy_freshness(Some(3), 5, true),
        RefuseStale {
            sender_seq: 3,
            local_seq: 5
        },
        "sender behind local + required → RefuseStale"
    );
    // Equal → not stale → accept (contrast epoch-apply's `==`-bind).
    assert_eq!(
        evaluate_inbound_policy_freshness(Some(5), 5, true),
        Accept,
        "sender == local → not stale"
    );
    // Ahead → not stale → accept.
    assert_eq!(
        evaluate_inbound_policy_freshness(Some(9), 5, true),
        Accept,
        "sender ahead of local → not stale"
    );
    // Opt-out: even a stale sender is accepted when the gate is disabled.
    assert_eq!(
        evaluate_inbound_policy_freshness(Some(3), 5, false),
        Accept,
        "opt-out accepts even a DETECTED-stale sender"
    );
    // Genesis receiver (local seq 0) can never see a strictly-lower seq.
    assert_eq!(
        evaluate_inbound_policy_freshness(Some(0), 0, true),
        Accept,
        "seq 0 vs seq 0 → not stale (genesis, fail-open floor)"
    );
}

#[test]
fn require_policy_current_default_on_and_falsy_opts_out() {
    // Mirrors the #1936 checkpoint knob: default ON (fail-closed for the
    // detected-stale case), falsy opts out. SAFETY: single-threaded
    // mutation of a var no other test reads.
    unsafe { std::env::remove_var(REQUIRE_POLICY_CURRENT_ENV) };
    assert!(
        require_policy_current_enabled(),
        "unset → fail-closed default (GA-hard FED-RQ-03)"
    );
    for falsy in ["0", "false", "no", "off", "  off  "] {
        unsafe { std::env::set_var(REQUIRE_POLICY_CURRENT_ENV, falsy) };
        assert!(!require_policy_current_enabled(), "{falsy:?} → opt-out");
    }
    for truthy in ["1", "true", "yes", "on", ""] {
        unsafe { std::env::set_var(REQUIRE_POLICY_CURRENT_ENV, truthy) };
        assert!(require_policy_current_enabled(), "{truthy:?} → strict");
    }
    unsafe { std::env::remove_var(REQUIRE_POLICY_CURRENT_ENV) };
}

#[test]
fn require_checkpoint_sig_default_fail_closed_and_falsy_opts_out() {
    // FED-RQ-01 — mirrors the #1718 transition knob: default ON
    // (fail-closed), falsy (`0`/`false`/`no`/`off`) opts out. SAFETY:
    // single-threaded mutation of a var no other test reads.
    unsafe { std::env::remove_var(REQUIRE_CHECKPOINT_SIG_ENV) };
    assert!(
        require_checkpoint_sig_enabled(),
        "unset → fail-closed default"
    );
    for falsy in ["0", "false", "no", "off", "  off  "] {
        unsafe { std::env::set_var(REQUIRE_CHECKPOINT_SIG_ENV, falsy) };
        assert!(!require_checkpoint_sig_enabled(), "{falsy:?} → permissive");
    }
    for truthy in ["1", "true", "yes", "on", ""] {
        unsafe { std::env::set_var(REQUIRE_CHECKPOINT_SIG_ENV, truthy) };
        assert!(require_checkpoint_sig_enabled(), "{truthy:?} → strict");
    }
    unsafe { std::env::remove_var(REQUIRE_CHECKPOINT_SIG_ENV) };
}

// ---- #2340 (FBL-32) — redact-before-attestation disposition ----
//
// These exercise the pure core `apply_screened_inbound` with a
// hand-built screened clone so they never touch the process-global
// screen-mode `OnceLock` (lib unit tests share one process; seeding
// `Redact` here would leak into unrelated storage-funnel tests). The
// real-screen wiring is pinned by the integration twins in
// `tests/federation_write_sig_emit_1801.rs` (a Redact-seeded binary).

use crate::identity::attest;
use crate::models::Memory;
use base64::Engine as _;

fn signed_secret_mem(author: &str) -> (Memory, crate::identity::keypair::AgentKeypair) {
    let kp = kp_mod::generate(author).unwrap();
    let mut mem = Memory {
        id: "m-2340".to_string(),
        namespace: "team/alpha".to_string(),
        title: "deploy notes".to_string(),
        content: "deploy with ghp_abcdefghijklmnopqrstuvwxyz0123456789 then restart".to_string(),
        created_at: "2026-07-01T12:00:00+00:00".to_string(),
        metadata: serde_json::json!({ "agent_id": author }),
        ..Memory::default()
    };
    // Off-mode origin: sign over the RAW bytes and EMIT the signature.
    let sig = attest::sign_memory_write(&kp, &mem, author).unwrap();
    attest::persist_write_signature(&mut mem, &sig);
    (mem, kp)
}

fn pk_b64(kp: &crate::identity::keypair::AgentKeypair) -> String {
    base64::engine::general_purpose::STANDARD.encode(kp.public.to_bytes())
}

/// Cross-mode: the screen mutated the SIGNED surface, so the stale
/// raw-bytes signature is dropped and the attestation step lands the
/// row honestly at `claimed` — never a false `agent_attested` over
/// bytes that differ from what is stored.
#[test]
fn screened_signed_surface_drops_stale_signature_and_lands_claimed_2340() {
    let author = "ai:origin-off-2340";
    let (mut mem, kp) = signed_secret_mem(author);
    let screened = Memory {
        content: "deploy with [REDACTED:github_token] then restart".to_string(),
        ..mem.clone()
    };
    assert!(super::apply_screened_inbound(&mut mem, Some(screened)));
    assert!(
        mem.metadata
            .get(crate::models::field_names::WRITE_SIGNATURE)
            .is_none(),
        "stale raw-bytes write_signature must be dropped"
    );
    // The funnel then attests with NO presented signature (the drop) →
    // permissive lands `claimed`.
    let level =
        attest::stamp_attestation(&mut mem, author, Some(&pk_b64(&kp)), None, false).unwrap();
    assert_eq!(level.as_str(), "claimed");
    assert_eq!(mem.metadata["attest_level"], "claimed");
}

/// Same-mode / clean traffic: no screen hit (`None`) keeps the presented
/// signature intact, and it still verifies to `agent_attested` over the
/// unchanged (persisted) bytes.
#[test]
fn clean_screen_keeps_signature_and_agent_attested_2340() {
    let author = "ai:origin-clean-2340";
    let (mut mem, kp) = signed_secret_mem(author);
    assert!(!super::apply_screened_inbound(&mut mem, None));
    let presented = mem
        .metadata
        .get(crate::models::field_names::WRITE_SIGNATURE)
        .and_then(serde_json::Value::as_str)
        .map(|s| base64::engine::general_purpose::STANDARD.decode(s).unwrap())
        .expect("signature retained");
    let level = attest::stamp_attestation(
        &mut mem,
        author,
        Some(&pk_b64(&kp)),
        Some(&presented),
        false,
    )
    .unwrap();
    assert_eq!(level.as_str(), "agent_attested");
}

/// A screen hit that mutates ONLY unsigned surfaces (tags / metadata
/// values) keeps the signature: the `SignableWrite` envelope commits to
/// content + title only, so the signature still covers the persisted
/// signed bytes.
#[test]
fn unsigned_surface_only_redaction_keeps_signature_2340() {
    let author = "ai:origin-meta-2340";
    let (mut mem, _kp) = signed_secret_mem(author);
    let mut screened = mem.clone();
    screened.tags = vec!["[REDACTED:bearer_token]".to_string()];
    assert!(!super::apply_screened_inbound(&mut mem, Some(screened)));
    assert!(
        mem.metadata
            .get(crate::models::field_names::WRITE_SIGNATURE)
            .is_some(),
        "signature covering unmutated content+title must be retained"
    );
    assert_eq!(mem.tags, vec!["[REDACTED:bearer_token]".to_string()]);
}
