// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Exhaustive Rust <-> Lean 4 differential oracle for Pillars 2–17
//! (`proofs/lean/ecosystem_diff_oracle.csv`) + 100% exhaustive MCP tool-family
//! bijection test across EVERY registered MCP tool in `ai-memory`.

use std::collections::BTreeSet;

use crate::models::security_floor_flags::SynchronousLevel;
use crate::models::sovereign_class::ClassificationLevel;
use crate::models::verifier_kind::{QuorumProfile, VerifierKind};
use crate::profile::{ALWAYS_ON_TOOLS, Family, Profile};
use crate::trust_kernel::audit_chain::{chain_hash_v2_enabled_policy, evaluate_audit_chain_step};
use crate::trust_kernel::authority_rbac::{
    MtlsBindingModeKind, PubkeyBindOutcome, evaluate_pubkey_bind_admission,
    resolve_mtls_binding_mode_bytes,
};
use crate::trust_kernel::boid_quorum::{BoidClaimDisposition, decide_boid_claim};
use crate::trust_kernel::crypto_spine_and_floors::{
    EquivocationDecisionKind, ReAnchorStepOutcome, evaluate_equivocation_verdict,
    evaluate_re_anchor_step, evaluate_subkey_validity_window, is_falsy_env_bytes,
    is_truthy_env_bytes, plaintext_peers_hatch_safe_bytes, secret_screen_refuse_bytes,
};
use crate::trust_kernel::egress_and_screen::{
    EgressPolicyMode, evaluate_egress_policy, should_drop_write_signature_after_screen,
};
use crate::trust_kernel::envelope_crypto::{
    EnvelopeV3HeaderOutcome, EnvelopeVersionDispatch, bound_open_admitted,
    classify_envelope_version, unbound_open_admitted, validate_envelope_v3_header,
};
use crate::trust_kernel::federation_authz::{
    InboundTaintAction, PushSigOutcome, RemoteTransitionOutcome, TaintLifecycleKind,
    evaluate_inbound_taint_transition, evaluate_push_sig_matrix, evaluate_remote_transition_authz,
};
use crate::trust_kernel::global_posture_and_tools::{
    GlobalConfigError, GlobalDeploymentConfig, evaluate_global_deployment,
};
use crate::trust_kernel::governance_rules::{
    AgentActionStepOutcome, GovCombinedOutcome, RuleMatcherStatusKind, RuleSeverityKind,
    combine_governance_decisions, evaluate_agent_action_step,
};
use crate::trust_kernel::identity_spine::{
    D11VerdictKind, LineageVerdictKind, evaluate_d11_cross_org_gate, evaluate_lineage_precedence,
};
use crate::trust_kernel::pqc_suite::{
    GlobalSuiteError, GlobalSuiteKind, TlsProfileKind, tls_profile_requirements,
    verify_no_downgrade_kernel, verify_suite_binding_kernel,
};
use crate::trust_kernel::quorum_and_cap::{
    BaseDecisionKind, CapGateTransition, MofNQuorumOutcome, evaluate_capability_gate,
    evaluate_m_of_n_threshold,
};
use crate::trust_kernel::replay_and_backoff::{
    compute_auth_backoff_secs, evaluate_has_other_in_flight, evaluate_nonce_leave,
    evaluate_quota_admission,
};
use crate::trust_kernel::sovereign_export::{
    ExportChannelKind, ExportGateInput, ExportRefusalKind, evaluate_sovereign_export,
};
use crate::trust_kernel::swarm_fsm::{
    SwarmAdmission, SwarmFsmState, SwarmPostWriteOutcome, SwarmTripTrigger,
    evaluate_swarm_admission, evaluate_swarm_thresholds,
};
use crate::trust_kernel::visibility_iso::{
    VisScopeArm, classify_scope_bytes, evaluate_private_visible, evaluate_scope_agent_visibility,
    namespace_subtree_contains_bytes,
};

fn parse_suite(s: &str) -> GlobalSuiteKind {
    match s {
        "ed25519" => GlobalSuiteKind::Ed25519Sha256,
        "hybrid" => GlobalSuiteKind::HybridEd25519MlDsa87,
        "mldsa87" => GlobalSuiteKind::MlDsa87,
        other => panic!("unexpected suite: {other}"),
    }
}

fn parse_tls(s: &str) -> TlsProfileKind {
    match s {
        "interop" => TlsProfileKind::Interop,
        "cnsa2" => TlsProfileKind::Cnsa2,
        "classical" => TlsProfileKind::Classical,
        other => panic!("unexpected tls: {other}"),
    }
}

fn parse_cls(s: &str) -> ClassificationLevel {
    match s {
        "pub" => ClassificationLevel::Public,
        "int" => ClassificationLevel::Internal,
        "conf" => ClassificationLevel::Confidential,
        "rest" => ClassificationLevel::Restricted,
        other => panic!("unexpected class: {other}"),
    }
}

fn cls_tag(c: ClassificationLevel) -> &'static str {
    match c {
        ClassificationLevel::Public => "pub",
        ClassificationLevel::Internal => "int",
        ClassificationLevel::Confidential => "conf",
        ClassificationLevel::Restricted => "rest",
    }
}

fn from_hex_oracle(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "even hex length");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex byte"))
        .collect()
}

#[test]
fn rust_matches_lean4_ecosystem_differential_oracle_exhaustively_10874() {
    let raw = include_str!("../../../../proofs/lean/ecosystem_diff_oracle.csv");
    let mut checked = 0usize;

    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let cols: Vec<&str> = line.split(',').collect();
        match cols[0] {
            "BOID" => {
                let kind = match cols[1] {
                    "tool" => VerifierKind::DeterministicTool,
                    "sensor" => VerifierKind::Sensor,
                    "human" => VerifierKind::Human,
                    "llm" => VerifierKind::DistinctModelFamily,
                    other => panic!("unexpected kind: {other}"),
                };
                let prof = match cols[2] {
                    "hard" => QuorumProfile::HardEnforced,
                    "adv" => QuorumProfile::AdvisoryLocalSingleton,
                    other => panic!("unexpected prof: {other}"),
                };
                let d = decide_boid_claim(
                    kind,
                    prof,
                    cols[3] == "true",
                    cols[4] == "true",
                    cols[5] == "true",
                    cols[6] == "true",
                    cols[7] == "true",
                );
                let got = match d {
                    BoidClaimDisposition::CollapsedEcho => "ECHO".to_string(),
                    BoidClaimDisposition::MissingFamilyZeroWeight => "BLANK".to_string(),
                    BoidClaimDisposition::RejectedUnattested => "UNATT".to_string(),
                    BoidClaimDisposition::Accepted {
                        records_family,
                        advisory_unattested,
                    } => format!("ACC:{records_family}:{advisory_unattested}"),
                };
                assert_eq!(got, cols[8], "BOID mismatch on {line}");
            }
            "SYNC" => {
                let v: i64 = cols[1].parse().expect("i64");
                let got = match SynchronousLevel::from_pragma(v) {
                    None => "NONE".to_string(),
                    Some(lvl) => format!("OK:{}", lvl.meets_certified_floor()),
                };
                assert_eq!(got, cols[2], "SYNC mismatch on {line}");
            }
            "SWARM_ADM" => {
                let st = if cols[1] == "closed" {
                    SwarmFsmState::Closed
                } else if let Some(cd) = cols[1].strip_prefix("tripped:") {
                    SwarmFsmState::Tripped {
                        cooldown_until_secs: cd.parse().expect("cd"),
                    }
                } else if let Some(rest) = cols[1].strip_prefix("ho:") {
                    let parts: Vec<&str> = rest.split(':').collect();
                    SwarmFsmState::HalfOpen {
                        probe_in_flight: parts[0] == "true",
                        probe_started_at_secs: parts[1].parse().expect("started"),
                    }
                } else {
                    panic!("bad swarm state: {}", cols[1]);
                };
                let batch: usize = cols[2].parse().expect("batch");
                let now: u64 = cols[3].parse().expect("now");
                let lease: u64 = cols[4].parse().expect("lease");
                let got = match evaluate_swarm_admission(st, batch, now, lease) {
                    SwarmAdmission::AllowClosed => "ALLOW_CLOSED",
                    SwarmAdmission::AllowHalfOpenProbe { .. } => "ALLOW_HO",
                    SwarmAdmission::Deny { .. } => "DENY",
                };
                assert_eq!(got, cols[5], "SWARM_ADM mismatch on {line}");
            }
            "SWARM_THR" => {
                let w: usize = cols[1].parse().expect("w");
                let t: u64 = cols[2].parse().expect("t");
                let c: usize = cols[3].parse().expect("c");
                let ho = cols[4] == "true";
                let got = match evaluate_swarm_thresholds(w, 5, t, 10, c, 0, ho, 100, 60) {
                    SwarmPostWriteOutcome::Trip {
                        trigger: SwarmTripTrigger::WriteBurst,
                        ..
                    } => "TRIP_W",
                    SwarmPostWriteOutcome::Trip {
                        trigger: SwarmTripTrigger::TokenBurnVelocity,
                        ..
                    } => "TRIP_T",
                    SwarmPostWriteOutcome::Trip {
                        trigger: SwarmTripTrigger::ContradictionStorm,
                        ..
                    } => "TRIP_C",
                    SwarmPostWriteOutcome::CloseFromHalfOpen => "CLOSE_HO",
                    SwarmPostWriteOutcome::RemainClosed => "CLOSED",
                };
                assert_eq!(got, cols[5], "SWARM_THR mismatch on {line}");
            }
            "SUITE_BIND" => {
                let en = parse_suite(cols[1]);
                let tag: u64 = cols[2].parse().expect("tag");
                let got = match verify_suite_binding_kernel(en, tag) {
                    Ok(()) => "OK",
                    Err(GlobalSuiteError::UnknownTag { .. }) => "ERR:UnknownTag",
                    Err(GlobalSuiteError::TagMismatch { .. }) => "ERR:TagMismatch",
                };
                assert_eq!(got, cols[3], "SUITE_BIND mismatch on {line}");
            }
            "SUITE_DOWN" => {
                let fl = parse_suite(cols[1]);
                let ca = parse_suite(cols[2]);
                let got = match verify_no_downgrade_kernel(fl, ca) {
                    Ok(()) => "OK",
                    Err(_) => "ERR:TagMismatch",
                };
                assert_eq!(got, cols[3], "SUITE_DOWN mismatch on {line}");
            }
            "TLS" => {
                let r = tls_profile_requirements(parse_tls(cols[1]));
                let got = format!(
                    "{},{},{},{},{}",
                    r.tls13_only,
                    r.pq_kx_enabled,
                    r.forbids_classical_kx_fallback,
                    r.requires_sha384_pins,
                    r.aes256_gcm_sha384_only
                );
                let exp = format!(
                    "{},{},{},{},{}",
                    cols[2], cols[3], cols[4], cols[5], cols[6]
                );
                assert_eq!(got, exp, "TLS mismatch on {line}");
            }
            "LATTICE" => {
                let a = parse_cls(cols[1]);
                let b = parse_cls(cols[2]);
                assert_eq!(a.dominates(b).to_string(), cols[3], "LATTICE dom on {line}");
                assert_eq!(cls_tag(a.join(b)), cols[4], "LATTICE join on {line}");
            }
            "EXPORT" => {
                let ch = match cols[1] {
                    "E1" => ExportChannelKind::E1Sync,
                    "E2" => ExportChannelKind::E2LatentA2a,
                    "E3" => ExportChannelKind::E3ArrowFlight,
                    "E4" => ExportChannelKind::E4ColdTier,
                    other => panic!("bad ch: {other}"),
                };
                let inp = ExportGateInput {
                    channel: ch,
                    row_class: parse_cls(cols[2]),
                    target_clearance: parse_cls(cols[3]),
                    is_local_only: cols[4] == "true",
                    intra_org: cols[5] == "true",
                    jurisdiction_matches_origin: cols[6] == "true",
                    shadow_mode: cols[7] == "true",
                    has_grant: cols[8] == "true",
                    grant_dual_operator_verified: cols[9] == "true",
                    grant_unexpired: cols[10] == "true",
                    grant_domains_match: cols[11] == "true",
                    grant_max_data_class: parse_cls(cols[12]),
                };
                let got = match evaluate_sovereign_export(inp) {
                    Ok(p) => format!("OK:{}:{}", p.intra_org, p.shadow_would_deny),
                    Err(r) => format!(
                        "ERR:{}",
                        match r {
                            ExportRefusalKind::LocalOnlyBlocked => "LocalOnlyBlocked",
                            ExportRefusalKind::JurisdictionOriginMismatch =>
                                "JurisdictionOriginMismatch",
                            ExportRefusalKind::InsufficientClearance => "InsufficientClearance",
                            ExportRefusalKind::CrossOrgAgreementRequired =>
                                "CrossOrgAgreementRequired",
                            ExportRefusalKind::CrossOrgAgreementUnverified =>
                                "CrossOrgAgreementUnverified",
                            ExportRefusalKind::CrossOrgAgreementExpired =>
                                "CrossOrgAgreementExpired",
                            ExportRefusalKind::CrossOrgAgreementDomainMismatch =>
                                "CrossOrgAgreementDomainMismatch",
                            ExportRefusalKind::CrossOrgAgreementClassExceeded =>
                                "CrossOrgAgreementClassExceeded",
                        }
                    ),
                };
                assert_eq!(got, cols[13], "EXPORT mismatch on {line}");
            }
            "AUDIT_V2" => {
                assert_eq!(
                    chain_hash_v2_enabled_policy(cols[1] == "true", cols[2] == "true").to_string(),
                    cols[3],
                    "AUDIT_V2 mismatch on {line}"
                );
            }
            "AUDIT_STEP" => {
                let st = evaluate_audit_chain_step(
                    cols[1].parse().expect("seq"),
                    cols[2].parse().expect("exp"),
                    cols[3].parse().expect("low"),
                    cols[4].parse().expect("plen"),
                    cols[5] == "true",
                    cols[6] == "true",
                    cols[7] == "true",
                    cols[8] == "true",
                );
                let got = format!("{},{},{}", st.seq_ok, st.link_ok, st.next_seen_v2_link);
                let exp = format!("{},{},{}", cols[9], cols[10], cols[11]);
                assert_eq!(got, exp, "AUDIT_STEP mismatch on {line}");
            }
            "MOFN" => {
                let got = match evaluate_m_of_n_threshold(
                    cols[1].parse().expect("e"),
                    cols[2].parse().expect("p"),
                    cols[3].parse().expect("d"),
                    cols[4].parse().expect("t"),
                ) {
                    MofNQuorumOutcome::Met { .. } => "MET",
                    MofNQuorumOutcome::NoEnrolledApprovers => "NO_ENROLLED",
                    MofNQuorumOutcome::NoSignatures => "NO_SIGS",
                    MofNQuorumOutcome::InvalidThreshold => "INVALID_THR",
                    MofNQuorumOutcome::ThresholdNotMet { .. } => "NOT_MET",
                };
                assert_eq!(got, cols[5], "MOFN mismatch on {line}");
            }
            "CAP" => {
                let base = match cols[1] {
                    "allow" => BaseDecisionKind::Allow,
                    "ask" => BaseDecisionKind::Ask,
                    "deny" => BaseDecisionKind::Deny,
                    "modify" => BaseDecisionKind::Modify,
                    other => panic!("bad base: {other}"),
                };
                let got = match evaluate_capability_gate(
                    base,
                    cols[2] == "true",
                    cols[3] == "true",
                    cols[4] == "true",
                    cols[5] == "true",
                ) {
                    CapGateTransition::NoOp(_) => "NOOP",
                    CapGateTransition::GrantFlipToAllow => "GRANT",
                    CapGateTransition::RejectKeepBase(_) => "REJECT",
                };
                assert_eq!(got, cols[6], "CAP mismatch on {line}");
            }
            "GLOBAL_LOCAL" => {
                let mask: u8 = cols[1].parse().expect("mask");
                let bm = cols[2] == "true";
                let p = evaluate_global_deployment(GlobalDeploymentConfig::LocalMcpSqlite {
                    profile_mask: mask,
                    batman_mode: bm,
                })
                .expect("local ok");
                let got = format!(
                    "{},{},{},{},{},{}",
                    p.effective_tool_mask,
                    p.boid_same_family_collapse_active,
                    p.crypto_and_egress_fail_closed,
                    p.audit_chain_v2_enforced,
                    p.sovereign_fail_closed_active,
                    p.batman_active_defense
                );
                let exp = format!(
                    "{},{},{},{},{},{}",
                    cols[3], cols[4], cols[5], cols[6], cols[7], cols[8]
                );
                assert_eq!(got, exp, "GLOBAL_LOCAL mismatch on {line}");
            }
            "GLOBAL_ENT" => {
                let got = match evaluate_global_deployment(
                    GlobalDeploymentConfig::EnterprisePgAgePgvectorBatman {
                        pqc_suite: parse_suite(cols[1]),
                        tls_profile: parse_tls(cols[2]),
                        batman_mode: cols[3] == "true",
                        attempted_escape_hatch: cols[4] == "true",
                    },
                ) {
                    Ok(p) => format!(
                        "OK:{}:{}:{}:{}:{}:{}",
                        p.effective_tool_mask,
                        p.asi_hard_enforced,
                        p.boid_quorum_profile.is_hard_enforced(),
                        p.crypto_and_egress_fail_closed,
                        p.cnsa2_transport_enforced,
                        p.batman_active_defense
                    ),
                    Err(GlobalConfigError::AsiHardEscapeHatchRefused) => {
                        "ERR:EscapeHatch".to_string()
                    }
                    Err(GlobalConfigError::ClassicalSuiteRefused) => {
                        "ERR:ClassicalSuite".to_string()
                    }
                    Err(GlobalConfigError::NonCnsa2TlsRefused) => "ERR:NonCnsa2Tls".to_string(),
                };
                assert_eq!(got, cols[5], "GLOBAL_ENT mismatch on {line}");
            }
            "VIS_SCOPE" => {
                let got = match classify_scope_bytes(cols[1].as_bytes()) {
                    VisScopeArm::OwnerPrivate => "PRIV".to_string(),
                    VisScopeArm::Subtree(k) => format!("SUB:{k}"),
                    VisScopeArm::Broad => "BROAD".to_string(),
                };
                assert_eq!(got, cols[2], "VIS_SCOPE mismatch on {line}");
            }
            "VIS_PRIV" => {
                let got = evaluate_private_visible(
                    cols[1] == "true",
                    cols[2] == "true",
                    cols[3] == "true",
                    cols[4] == "true",
                    cols[5] == "true",
                    cols[6] == "true",
                );
                assert_eq!(got.to_string(), cols[7], "VIS_PRIV mismatch on {line}");
            }
            "VIS_AGENT" => {
                let arm = match cols[1] {
                    "PRIV" => VisScopeArm::OwnerPrivate,
                    "SUB1" => VisScopeArm::Subtree(1),
                    "BROAD" => VisScopeArm::Broad,
                    other => panic!("bad vis arm: {other}"),
                };
                let got = evaluate_scope_agent_visibility(
                    arm,
                    cols[2] == "true",
                    cols[3] == "true",
                    cols[4] == "true",
                );
                assert_eq!(got.to_string(), cols[5], "VIS_AGENT mismatch on {line}");
            }
            "VIS_SUB" => {
                let got = namespace_subtree_contains_bytes(cols[1].as_bytes(), cols[2].as_bytes());
                assert_eq!(got.to_string(), cols[3], "VIS_SUB mismatch on {line}");
            }
            "VIS_MEET" => {
                let parse_arm = |t: &str| match t {
                    "PRIV" => VisScopeArm::OwnerPrivate,
                    "SUB0" => VisScopeArm::Subtree(0),
                    "SUB1" => VisScopeArm::Subtree(1),
                    "SUB2" => VisScopeArm::Subtree(2),
                    "SUB3" => VisScopeArm::Subtree(3),
                    "BROAD" => VisScopeArm::Broad,
                    other => panic!("bad arm: {other}"),
                };
                let got = match parse_arm(cols[1]).meet(parse_arm(cols[2])) {
                    VisScopeArm::OwnerPrivate => "PRIV".to_string(),
                    VisScopeArm::Subtree(k) => format!("SUB{k}"),
                    VisScopeArm::Broad => "BROAD".to_string(),
                };
                assert_eq!(got, cols[3], "VIS_MEET mismatch on {line}");
            }
            "PUBKEY_BIND" => {
                let got = match evaluate_pubkey_bind_admission(
                    cols[1] == "true",
                    cols[2] == "true",
                    cols[3] == "true",
                    cols[4] == "true",
                ) {
                    PubkeyBindOutcome::Admit => "ADMIT",
                    PubkeyBindOutcome::RefuseClaimedAdmin => "CLAIMED",
                    PubkeyBindOutcome::RefuseRegistryEnrolled => "ENROLLED",
                    PubkeyBindOutcome::RefuseRegistryUnreadable => "UNREADABLE",
                };
                assert_eq!(got, cols[5], "PUBKEY_BIND mismatch on {line}");
            }
            "MTLS_MODE" => {
                let got = match resolve_mtls_binding_mode_bytes(
                    cols[1] == "true",
                    cols[2].as_bytes(),
                    cols[3] == "true",
                ) {
                    Some(MtlsBindingModeKind::Off) => "OFF",
                    Some(MtlsBindingModeKind::Warn) => "WARN",
                    Some(MtlsBindingModeKind::Enforce) => "ENFORCE",
                    None => "ERR",
                };
                assert_eq!(got, cols[4], "MTLS_MODE mismatch on {line}");
            }
            "ENV_VER" => {
                let ob = if cols[1] == "NONE" {
                    None
                } else {
                    Some(u8::from_str_radix(cols[1], 16).expect("hex byte"))
                };
                let d = classify_envelope_version(ob);
                let d_str = match d {
                    EnvelopeVersionDispatch::LegacyAgent => "LEG",
                    EnvelopeVersionDispatch::PerRecord => "REC",
                    EnvelopeVersionDispatch::Erased => "ERASED",
                    EnvelopeVersionDispatch::ScopeBound => "SCOPE",
                    EnvelopeVersionDispatch::PqcV3 => "V3",
                    EnvelopeVersionDispatch::ReservedPqc => "RES",
                    EnvelopeVersionDispatch::Unknown => "UNK",
                };
                let got = format!(
                    "{},{},{}",
                    d_str,
                    unbound_open_admitted(d),
                    bound_open_admitted(d)
                );
                let exp = format!("{},{},{}", cols[2], cols[3], cols[4]);
                assert_eq!(got, exp, "ENV_VER mismatch on {line}");
            }
            "ENV_V3_HDR" => {
                let got = match validate_envelope_v3_header(
                    cols[1].parse().expect("tl"),
                    cols[2].parse().expect("v"),
                    cols[3].parse().expect("sid"),
                    cols[4].parse().expect("kl"),
                ) {
                    EnvelopeV3HeaderOutcome::Valid => "VALID",
                    EnvelopeV3HeaderOutcome::TooShortPrefix => "SHORT",
                    EnvelopeV3HeaderOutcome::WrongVersion => "VER",
                    EnvelopeV3HeaderOutcome::UnsupportedSuite => "SUITE",
                    EnvelopeV3HeaderOutcome::InvalidKemLen => "KEM",
                    EnvelopeV3HeaderOutcome::TruncatedBody => "TRUNC",
                };
                assert_eq!(got, cols[5], "ENV_V3_HDR mismatch on {line}");
            }
            "INBOUND_TAINT" => {
                let lc = match cols[1] {
                    "NORM" => TaintLifecycleKind::Normal,
                    "CONT" => TaintLifecycleKind::Contaminated,
                    "QUAR" => TaintLifecycleKind::Quarantined,
                    "TOMB" => TaintLifecycleKind::Tombstoned,
                    other => panic!("bad lc: {other}"),
                };
                let got = match evaluate_inbound_taint_transition(lc, cols[2] == "true") {
                    InboundTaintAction::NoOp => "NOOP",
                    InboundTaintAction::KeepQuarantinedStampMarker => "KEEP_QUAR",
                    InboundTaintAction::TransitionToContaminated => "TO_CONT",
                };
                assert_eq!(got, cols[3], "INBOUND_TAINT mismatch on {line}");
            }
            "PUSH_SIG" => {
                let got = match evaluate_push_sig_matrix(
                    cols[1] == "true",
                    cols[2] == "true",
                    cols[3] == "true",
                    cols[4] == "true",
                ) {
                    PushSigOutcome::Verified => "VERIFIED",
                    PushSigOutcome::RefuseInvalidSig => "BAD_SIG",
                    PushSigOutcome::RefuseReplay => "REPLAY",
                    PushSigOutcome::RefuseNoEnrolledKey => "NO_KEY",
                    PushSigOutcome::RefuseMissingSig => "NO_SIG",
                    PushSigOutcome::DegradedAllowUnenrolled => "DEGRADED",
                };
                assert_eq!(got, cols[5], "PUSH_SIG mismatch on {line}");
            }
            "REMOTE_TRANS" => {
                let got = match evaluate_remote_transition_authz(
                    cols[1] == "true",
                    cols[2] == "true",
                    cols[3] == "true",
                    cols[4] == "true",
                    cols[5] == "true",
                ) {
                    RemoteTransitionOutcome::Accept => "ACC",
                    RemoteTransitionOutcome::AcceptUnverified => "ACC_UNV",
                    RemoteTransitionOutcome::RejectLeaseConflict => "LEASE",
                    RemoteTransitionOutcome::RejectUnsigned => "UNSIG",
                    RemoteTransitionOutcome::RejectNotEnrolled => "NOT_ENR",
                    RemoteTransitionOutcome::RejectForged => "FORGED",
                };
                assert_eq!(got, cols[6], "REMOTE_TRANS mismatch on {line}");
            }
            "NONCE_LEAVE" => {
                let cur: usize = cols[1].parse().expect("cur");
                let (rem, pr) = evaluate_nonce_leave(cur);
                let got = format!(
                    "{},{},{},{}",
                    rem,
                    pr,
                    evaluate_has_other_in_flight(cur, true),
                    evaluate_has_other_in_flight(cur, false)
                );
                let exp = format!("{},{},{},{}", cols[2], cols[3], cols[4], cols[5]);
                assert_eq!(got, exp, "NONCE_LEAVE mismatch on {line}");
            }
            "AUTH_BACKOFF" => {
                let got = compute_auth_backoff_secs(
                    cols[1].parse().expect("f"),
                    cols[2].parse().expect("b"),
                    cols[3].parse().expect("md"),
                    cols[4].parse().expect("ms"),
                );
                assert_eq!(got.to_string(), cols[5], "AUTH_BACKOFF mismatch on {line}");
            }
            "QUOTA_ADM" => {
                let got = evaluate_quota_admission(
                    cols[1].parse().expect("u"),
                    cols[2].parse().expect("d"),
                    cols[3].parse().expect("l"),
                );
                assert_eq!(got.to_string(), cols[4], "QUOTA_ADM mismatch on {line}");
            }
            "GOV_COMBINE" => {
                let got = match combine_governance_decisions(
                    cols[1] == "true",
                    cols[2] == "true",
                    cols[3] == "true",
                    cols[4] == "true",
                    cols[5] == "true",
                    cols[6] == "true",
                ) {
                    GovCombinedOutcome::Allow => "ALLOW",
                    GovCombinedOutcome::Modify => "MODIFY",
                    GovCombinedOutcome::Deny => "DENY",
                };
                assert_eq!(got, cols[7], "GOV_COMBINE mismatch on {line}");
            }
            "ACTION_STEP" => {
                let st = match cols[1] {
                    "APP" => RuleMatcherStatusKind::Applies,
                    "NO" => RuleMatcherStatusKind::DoesNotApply,
                    "INERT" => RuleMatcherStatusKind::Inert,
                    other => panic!("bad st: {other}"),
                };
                let sv = match cols[2] {
                    "REF" => RuleSeverityKind::Refuse,
                    "ESC" => RuleSeverityKind::Escalate,
                    "WARN" => RuleSeverityKind::Warn,
                    "LOG" => RuleSeverityKind::Log,
                    other => panic!("bad sv: {other}"),
                };
                let got = match evaluate_agent_action_step(st, sv) {
                    AgentActionStepOutcome::Refuse => "REF",
                    AgentActionStepOutcome::Escalate => "ESC",
                    AgentActionStepOutcome::Warn => "WARN",
                    AgentActionStepOutcome::Continue => "CONT",
                };
                assert_eq!(got, cols[3], "ACTION_STEP mismatch on {line}");
            }
            "EGRESS_POL" => {
                let m = match cols[1] {
                    "ALLOW" => EgressPolicyMode::Allow,
                    "DENY" => EgressPolicyMode::Deny,
                    "LOOP" => EgressPolicyMode::LoopbackOnly,
                    other => panic!("bad mode: {other}"),
                };
                let got = evaluate_egress_policy(m, cols[2] == "true", cols[3] == "true");
                assert_eq!(got.to_string(), cols[4], "EGRESS_POL mismatch on {line}");
            }
            "LINEAGE" => {
                let got = match evaluate_lineage_precedence(
                    cols[1] == "true",
                    cols[2] == "true",
                    cols[3] == "true",
                    cols[4] == "true",
                ) {
                    LineageVerdictKind::Unknown => "UNK",
                    LineageVerdictKind::Missing => "MISS",
                    LineageVerdictKind::Forged => "FORGED",
                    LineageVerdictKind::Revoked => "REV",
                    LineageVerdictKind::NotDetected => "OK",
                };
                assert_eq!(got, cols[5], "LINEAGE mismatch on {line}");
            }
            "D11_GATE" => {
                let got = match evaluate_d11_cross_org_gate(
                    cols[1] == "true",
                    cols[2] == "true",
                    cols[3] == "true",
                    cols[4] == "true",
                    cols[5] == "true",
                    cols[6] == "true",
                    cols[7] == "true",
                    cols[8] == "true",
                    cols[9] == "true",
                ) {
                    D11VerdictKind::Valid => "VALID",
                    D11VerdictKind::Expired => "EXP",
                    D11VerdictKind::InvalidField => "BLANK",
                    D11VerdictKind::SelfOrg => "SELF",
                    D11VerdictKind::DuplicateOperatorKey => "DUP",
                    D11VerdictKind::OperatorNotEnrolled => "UNENR",
                    D11VerdictKind::SuiteMismatch => "SUITE",
                    D11VerdictKind::SignatureInvalid => "SIG",
                };
                assert_eq!(got, cols[10], "D11_GATE mismatch on {line}");
            }
            "EQUIV" => {
                let got = match evaluate_equivocation_verdict(
                    cols[1] == "true",
                    cols[2] == "true",
                    cols[3] == "true",
                    cols[4] == "true",
                    cols[5] == "true",
                    cols[6] == "true",
                ) {
                    EquivocationDecisionKind::Equivocation => "EQUIV",
                    EquivocationDecisionKind::Indeterminate => "INDET",
                    EquivocationDecisionKind::SignatureInvalid => "SIG",
                    EquivocationDecisionKind::SubjectMismatch => "SUBJ",
                    EquivocationDecisionKind::EpochMismatch => "EPOCH",
                    EquivocationDecisionKind::SequenceMismatch => "SEQ",
                    EquivocationDecisionKind::SameHash => "SAME",
                };
                assert_eq!(got, cols[7], "EQUIV mismatch on {line}");
            }
            "SUBKEY_WIN" => {
                let got = evaluate_subkey_validity_window(
                    cols[1] == "true",
                    cols[2].parse().expect("now"),
                    cols[3].parse().expect("nb"),
                    cols[4].parse().expect("na"),
                );
                assert_eq!(got.to_string(), cols[5], "SUBKEY_WIN mismatch on {line}");
            }
            "REANCHOR" => {
                let got = match evaluate_re_anchor_step(
                    cols[1] == "true",
                    cols[2] == "true",
                    cols[3] == "true",
                ) {
                    ReAnchorStepOutcome::Valid => "VALID",
                    ReAnchorStepOutcome::SuiteError => "SUITE",
                    ReAnchorStepOutcome::MalformedSignature => "MALF",
                    ReAnchorStepOutcome::SignatureInvalid => "SIG",
                };
                assert_eq!(got, cols[4], "REANCHOR mismatch on {line}");
            }
            "FLOOR_GRAM" => {
                let raw = cols[1].as_bytes();
                let got = format!(
                    "{},{},{},{}",
                    is_truthy_env_bytes(raw),
                    is_falsy_env_bytes(raw),
                    secret_screen_refuse_bytes(raw),
                    plaintext_peers_hatch_safe_bytes(raw),
                );
                let exp = format!("{},{},{},{}", cols[2], cols[3], cols[4], cols[5]);
                assert_eq!(got, exp, "FLOOR_GRAM mismatch on {line}");
            }
            "MTLS_HEX" => {
                let bytes = from_hex_oracle(cols[1]);
                let got = match resolve_mtls_binding_mode_bytes(true, &bytes, cols[2] == "true") {
                    Some(MtlsBindingModeKind::Off) => "OFF",
                    Some(MtlsBindingModeKind::Warn) => "WARN",
                    Some(MtlsBindingModeKind::Enforce) => "ENFORCE",
                    None => "ERR",
                };
                assert_eq!(got, cols[3], "MTLS_HEX mismatch on {line}");
            }
            "SCREEN_SIG" => {
                let got = should_drop_write_signature_after_screen(cols[1] == "true");
                assert_eq!(got.to_string(), cols[2], "SCREEN_SIG mismatch on {line}");
            }
            "FLOOR_HEX" => {
                let bytes = from_hex_oracle(cols[1]);
                let got = format!(
                    "{},{},{},{}",
                    is_truthy_env_bytes(&bytes),
                    is_falsy_env_bytes(&bytes),
                    secret_screen_refuse_bytes(&bytes),
                    plaintext_peers_hatch_safe_bytes(&bytes),
                );
                let exp = format!("{},{},{},{}", cols[2], cols[3], cols[4], cols[5]);
                assert_eq!(got, exp, "FLOOR_HEX mismatch on {line}");
            }
            other => panic!("unexpected ecosystem oracle row kind: {other}"),
        }
        checked += 1;
    }
    assert_eq!(
        checked, 418,
        "all 418 exhaustive Lean 4 ecosystem oracle rows across Pillars 2-17 must be verified"
    );
}

#[test]
fn all_mcp_tools_biject_cleanly_across_all_8_families_and_full_profile_10874() {
    let all_families = [
        Family::Core,
        Family::Lifecycle,
        Family::Graph,
        Family::Governance,
        Family::Power,
        Family::Meta,
        Family::Archive,
        Family::Other,
    ];
    let mut seen: BTreeSet<&'static str> = BTreeSet::new();
    for fam in all_families {
        for &tool in fam.tool_names() {
            assert!(
                seen.insert(tool),
                "duplicate MCP tool {tool} across families"
            );
            assert_eq!(
                Family::for_tool(tool),
                Some(fam),
                "MCP tool {tool} failed reverse Family::for_tool bijection"
            );
        }
    }
    for &always in ALWAYS_ON_TOOLS {
        assert!(
            Family::for_tool(always).is_some(),
            "always-on tool {always} must map to a valid Family"
        );
    }
    // Full profile must cover EVERY SINGLE registered tool across all 8 families!
    let full = Profile::full();
    assert_eq!(full.expected_tool_count(), seen.len());
    // Every named profile must expose Core tools.
    for p in [
        Profile::core(),
        Profile::graph(),
        Profile::admin(),
        Profile::power(),
        Profile::full(),
    ] {
        for &core_tool in Family::Core.tool_names() {
            assert!(
                p.loads(core_tool),
                "every profile must allow core tool {core_tool}"
            );
        }
        for &always in ALWAYS_ON_TOOLS {
            assert!(
                p.loads(always),
                "every profile must allow ALWAYS_ON tool {always}"
            );
        }
    }
}
