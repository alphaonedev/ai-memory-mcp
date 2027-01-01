// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Exhaustive Rust <-> Lean 4 differential oracle for Pillars 2–8
//! (`proofs/lean/ecosystem_diff_oracle.csv`) + 100% exhaustive MCP tool-family
//! bijection test across EVERY registered MCP tool in `ai-memory`.

use std::collections::BTreeSet;

use crate::models::security_floor_flags::SynchronousLevel;
use crate::models::sovereign_class::ClassificationLevel;
use crate::models::verifier_kind::{QuorumProfile, VerifierKind};
use crate::profile::{ALWAYS_ON_TOOLS, Family, Profile};
use crate::trust_kernel::audit_chain::{chain_hash_v2_enabled_policy, evaluate_audit_chain_step};
use crate::trust_kernel::boid_quorum::{BoidClaimDisposition, decide_boid_claim};
use crate::trust_kernel::global_posture_and_tools::{
    GlobalConfigError, GlobalDeploymentConfig, evaluate_global_deployment,
};
use crate::trust_kernel::pqc_suite::{
    GlobalSuiteError, GlobalSuiteKind, TlsProfileKind, tls_profile_requirements,
    verify_no_downgrade_kernel, verify_suite_binding_kernel,
};
use crate::trust_kernel::quorum_and_cap::{
    BaseDecisionKind, CapGateTransition, MofNQuorumOutcome, evaluate_capability_gate,
    evaluate_m_of_n_threshold,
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

#[test]
fn rust_matches_lean4_ecosystem_differential_oracle_exhaustively_10874() {
    let oracle_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../proofs/lean/ecosystem_diff_oracle.csv");
    let raw = std::fs::read_to_string(&oracle_path)
        .expect("proofs/lean/ecosystem_diff_oracle.csv must exist");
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
                    "{},{},{},{}",
                    r.tls13_only,
                    r.pq_kx_enabled,
                    r.forbids_classical_kx_fallback,
                    r.requires_sha384_pins
                );
                let exp = format!("{},{},{},{}", cols[2], cols[3], cols[4], cols[5]);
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
                    "{},{},{},{},{}",
                    p.effective_tool_mask,
                    p.boid_same_family_collapse_active,
                    p.audit_chain_v2_enforced,
                    p.sovereign_fail_closed_active,
                    p.batman_active_defense
                );
                let exp = format!(
                    "{},{},{},{},{}",
                    cols[3], cols[4], cols[5], cols[6], cols[7]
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
                        p.swarm_guard_armed,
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
            other => panic!("unexpected ecosystem oracle row kind: {other}"),
        }
        checked += 1;
    }
    assert_eq!(
        checked, 210,
        "all 210 exhaustive Lean 4 ecosystem oracle rows across Pillars 2-9 must be verified"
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
