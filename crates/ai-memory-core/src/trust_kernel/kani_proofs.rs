// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10874` / `#10882` — Kani Rust MIR Bounded Model-Checking Proof Harnesses
//! for the Ecosystem 3–5% Pure Trust Kernel (`crates/ai-memory-core/src/trust_kernel`,
//! Pillars 2–17, paired with Pillar 1 in `crates/ai-memory-a2a`).
//!
//! Run with:
//! `cargo kani -p ai-memory-mcp-core`
//!
//! Paired with unbounded Lean 4 proofs (`proofs/lean/EcosystemTrustKernel.lean`,
//! `0 sorry`, `0` custom axioms, `0 native_decide`) and exhaustive Rust <-> Lean
//! differential oracle verification (`proofs/lean/ecosystem_diff_oracle.csv`).

use crate::models::security_floor_flags::SynchronousLevel;
use crate::models::sovereign_class::ClassificationLevel;
use crate::models::verifier_kind::{QuorumProfile, VerifierKind};
use crate::profile::Family;
use crate::trust_kernel::audit_chain::{
    AUDIT_CHAIN_V2_DOMAIN, canonical_audit_frame_v1, canonical_audit_frame_v2,
    chain_hash_v2_enabled_policy, evaluate_audit_chain_step,
};
use crate::trust_kernel::authority_rbac::{
    MtlsBindingModeKind, PubkeyBindOutcome, evaluate_pubkey_bind_admission,
    resolve_mtls_binding_mode_bytes,
};
use crate::trust_kernel::boid_quorum::{
    BoidClaimDisposition, allow_unenrolled_peers_trimmed_bytes, decide_boid_claim,
    governance_fail_open_bytes, peer_enrollment_trimmed_bytes,
};
use crate::trust_kernel::crypto_spine_and_floors::{
    EquivocationDecisionKind, ReAnchorStepOutcome, evaluate_equivocation_verdict,
    evaluate_re_anchor_step, evaluate_subkey_validity_window, is_falsy_env_bytes,
    is_truthy_env_bytes, plaintext_peers_hatch_safe_bytes, secret_screen_refuse_bytes,
};
use crate::trust_kernel::egress_and_screen::{
    EgressPolicyMode, evaluate_egress_policy, should_drop_write_signature_after_screen,
};
use crate::trust_kernel::envelope_crypto::{
    EnvelopeV3HeaderOutcome, EnvelopeVersionDispatch, V3_MIN_WIRE_BYTES, V3_MLKEM1024_CT_LEN,
    V3_SUITE_MLKEM1024_AES256GCM, WIRE_VER_ERASED, WIRE_VER_LEGACY_AGENT, WIRE_VER_PER_RECORD,
    WIRE_VER_PQC_V3, WIRE_VER_RESERVED_PQC, WIRE_VER_SCOPE_BOUND, bound_open_admitted,
    classify_envelope_version, unbound_open_admitted, validate_envelope_v3_header,
};
use crate::trust_kernel::federation_authz::{
    InboundTaintAction, PushSigOutcome, RemoteTransitionOutcome, TaintLifecycleKind,
    evaluate_inbound_taint_transition, evaluate_push_sig_matrix, evaluate_remote_transition_authz,
};
use crate::trust_kernel::global_posture_and_tools::{
    GlobalConfigError, GlobalDeploymentConfig, PROFILE_MASK_ADMIN, PROFILE_MASK_CORE,
    PROFILE_MASK_FULL, PROFILE_MASK_GRAPH, PROFILE_MASK_POWER, evaluate_global_deployment,
    family_bit, normalize_profile_mask,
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
    BaseDecisionKind, CapGateTransition, MofNQuorumOutcome, attenuate_caveat_step,
    evaluate_capability_gate, evaluate_m_of_n_threshold, op_level_fits_ceiling,
};
use crate::trust_kernel::replay_and_backoff::{
    compute_auth_backoff_secs, evaluate_has_other_in_flight, evaluate_nonce_leave,
    evaluate_quota_admission,
};
use crate::trust_kernel::sovereign_export::{
    ExportChannelKind, ExportGateInput, ExportRefusalKind, evaluate_sovereign_export,
};
use crate::trust_kernel::swarm_fsm::{
    SwarmAdmission, SwarmFsmState, SwarmPostWriteOutcome, evaluate_swarm_admission,
    evaluate_swarm_thresholds,
};
use crate::trust_kernel::visibility_iso::{
    VisScopeArm, classify_scope_bytes, evaluate_private_visible, evaluate_scope_agent_visibility,
    namespace_subtree_contains_bytes,
};

/// CBMC-friendly zero-`memcmp` exact byte-slice equality helper.
const fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// CBMC-friendly zero-`memcmp` ASCII case-insensitive byte-slice equality helper.
const fn eq_bytes_icase(a: &[u8], lit_lower: &[u8]) -> bool {
    if a.len() != lit_lower.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i].to_ascii_lowercase() != lit_lower[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn any_verifier_kind() -> VerifierKind {
    match kani::any::<u8>() % 4 {
        0 => VerifierKind::DeterministicTool,
        1 => VerifierKind::Sensor,
        2 => VerifierKind::Human,
        _ => VerifierKind::DistinctModelFamily,
    }
}

fn any_quorum_profile() -> QuorumProfile {
    if kani::any::<bool>() {
        QuorumProfile::HardEnforced
    } else {
        QuorumProfile::AdvisoryLocalSingleton
    }
}

fn any_global_suite() -> GlobalSuiteKind {
    match kani::any::<u8>() % 3 {
        0 => GlobalSuiteKind::Ed25519Sha256,
        1 => GlobalSuiteKind::HybridEd25519MlDsa87,
        _ => GlobalSuiteKind::MlDsa87,
    }
}

fn any_tls_profile() -> TlsProfileKind {
    match kani::any::<u8>() % 3 {
        0 => TlsProfileKind::Interop,
        1 => TlsProfileKind::Cnsa2,
        _ => TlsProfileKind::Classical,
    }
}

fn any_class_level() -> ClassificationLevel {
    match kani::any::<u8>() % 4 {
        0 => ClassificationLevel::Public,
        1 => ClassificationLevel::Internal,
        2 => ClassificationLevel::Confidential,
        _ => ClassificationLevel::Restricted,
    }
}

fn any_export_channel() -> ExportChannelKind {
    match kani::any::<u8>() % 4 {
        0 => ExportChannelKind::E1Sync,
        1 => ExportChannelKind::E2LatentA2a,
        2 => ExportChannelKind::E3ArrowFlight,
        _ => ExportChannelKind::E4ColdTier,
    }
}

fn any_base_decision() -> BaseDecisionKind {
    match kani::any::<u8>() % 4 {
        0 => BaseDecisionKind::Allow,
        1 => BaseDecisionKind::Ask,
        2 => BaseDecisionKind::Deny,
        _ => BaseDecisionKind::Modify,
    }
}

// =========================================================================
// Pillar 2 — M-13 (CV-B1) Boid Poisoning Anti-Echo Quorum & asi-hard Floors
// =========================================================================

/// K-B1: Exhaustive bijection & fail-closed decode across all 256 `u8` values
/// on `VerifierKind::from_byte`.
#[kani::proof]
fn kani_b01_verifier_kind_closed_vocabulary() {
    let b: u8 = kani::any();
    match VerifierKind::from_byte(b) {
        Ok(k) => {
            assert!(b >= 0x01 && b <= 0x04);
            assert_eq!(k.as_byte(), b);
        }
        Err(_) => {
            assert!(b == 0x00 || b > 0x04);
        }
    }
}

/// K-B2: Deployment posture mapping `QuorumProfile::for_deployment` always
/// enforces `HardEnforced` under `asi-hard` OR federated/multi-node.
#[kani::proof]
fn kani_b02_quorum_profile_hard_enforced_posture() {
    let is_asi_hard: bool = kani::any();
    let is_federated: bool = kani::any();
    let p = QuorumProfile::for_deployment(is_asi_hard, is_federated);
    if is_asi_hard || is_federated {
        assert!(p.is_hard_enforced());
        assert!(!p.requires_loud_doctor_notice());
    } else {
        assert!(!p.is_hard_enforced());
        assert!(p.requires_loud_doctor_notice());
    }
}

/// K-B3: Exhaustive `decide_boid_claim` anti-echo invariants + 4-claim symbolic
/// fold proving: (a) global single-key Sybil cap (1 pubkey = max 1 vote across
/// ALL kinds), (b) unconditional same-family LLM echo collapse (`<= 1`),
/// (c) blank/missing family = 0 weight, (d) `HardEnforced` rejects unattested
/// LLM claims, and (e) duplicating claims never increases effective count.
#[kani::proof]
fn kani_b03_boid_anti_echo_sybil_cap_and_family_collapse() {
    // 1. Single-step exhaustive decision laws.
    let kind = any_verifier_kind();
    let profile = any_quorum_profile();
    let pk_empty: bool = kani::any();
    let pk_seen: bool = kani::any();
    let has_fam: bool = kani::any();
    let fam_seen: bool = kani::any();
    let attested: bool = kani::any();

    let d = decide_boid_claim(
        kind, profile, pk_empty, pk_seen, has_fam, fam_seen, attested,
    );
    if pk_empty || pk_seen {
        assert_eq!(d, BoidClaimDisposition::CollapsedEcho);
    } else if matches!(kind, VerifierKind::DistinctModelFamily) {
        if !has_fam {
            assert_eq!(d, BoidClaimDisposition::MissingFamilyZeroWeight);
        } else if !attested && profile.is_hard_enforced() {
            assert_eq!(d, BoidClaimDisposition::RejectedUnattested);
        } else if fam_seen {
            assert_eq!(d, BoidClaimDisposition::CollapsedEcho);
        } else {
            assert_eq!(
                d,
                BoidClaimDisposition::Accepted {
                    records_family: true,
                    advisory_unattested: !attested,
                }
            );
        }
    } else {
        assert_eq!(
            d,
            BoidClaimDisposition::Accepted {
                records_family: false,
                advisory_unattested: false,
            }
        );
    }

    // 2. Multi-claim symbolic fold over 4 symbolic claims with key/family IDs in 0..4:
    //    Prove same-family collapse (if all 4 claims are LLM from family 0 => count <= 1)
    //    AND global single-key cap (if all 4 claims share key 1 => count <= 1).
    let mut seen_pk_mask: u8 = 0;
    let mut seen_fam_mask: u8 = 0;
    let mut eff: usize = 0;
    let prof = any_quorum_profile();
    let single_key_mode: bool = kani::any();
    let same_fam_mode: bool = kani::any();
    let mut i = 0;
    while i < 4 {
        let k = if same_fam_mode {
            VerifierKind::DistinctModelFamily
        } else {
            any_verifier_kind()
        };
        let pk_id: u8 = if single_key_mode {
            1
        } else {
            kani::any::<u8>() % 5
        };
        let fam_id: u8 = if same_fam_mode {
            1
        } else {
            kani::any::<u8>() % 4
        };
        let att: bool = kani::any();
        let pk_bit = if pk_id == 0 { 0 } else { 1u8 << (pk_id - 1) };
        let fam_bit = if fam_id == 0 { 0 } else { 1u8 << (fam_id - 1) };
        if let BoidClaimDisposition::Accepted { records_family, .. } = decide_boid_claim(
            k,
            prof,
            pk_id == 0,
            (seen_pk_mask & pk_bit) != 0,
            fam_id != 0,
            (seen_fam_mask & fam_bit) != 0,
            att,
        ) {
            seen_pk_mask |= pk_bit;
            if records_family {
                seen_fam_mask |= fam_bit;
            }
            eff += 1;
        }
        i += 1;
    }
    if single_key_mode {
        assert!(eff <= 1);
    }
    if same_fam_mode {
        assert!(eff <= 1);
    }
    assert!(eff <= 4);
}

/// K-B4: `SynchronousLevel::from_pragma` across ALL `i64` values + symbolic
/// byte-slice proofs on `asi-hard` floor-flag parsers (zero `memcmp`, length `0..=5`).
#[kani::proof]
#[kani::unwind(7)]
fn kani_b04_synchronous_floor_and_escape_hatch_parsers() {
    let raw: i64 = kani::any();
    match SynchronousLevel::from_pragma(raw) {
        Some(lvl) => {
            assert!(raw >= 0 && raw <= 3);
            assert_eq!(lvl.meets_certified_floor(), raw == 2 || raw == 3);
        }
        None => assert!(raw < 0 || raw > 3),
    }

    // Symbolic escape-hatch byte slices (length 0..=5): exact token biconditionals
    // (zero length-only shortcuts; kills `"0"` / `"fals"` / `"yes"` mutants).
    let buf: [u8; 5] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 5);
    let slice = &buf[..len];

    let exp_gov_open = eq_bytes(slice, b"1") || eq_bytes_icase(slice, b"true");
    assert_eq!(governance_fail_open_bytes(slice), exp_gov_open);

    let exp_allow_un = eq_bytes(slice, b"1")
        || eq_bytes_icase(slice, b"true")
        || eq_bytes_icase(slice, b"yes")
        || eq_bytes_icase(slice, b"on");
    assert_eq!(allow_unenrolled_peers_trimmed_bytes(slice), exp_allow_un);

    let exp_disable_enr = eq_bytes(slice, b"0")
        || eq_bytes_icase(slice, b"false")
        || eq_bytes_icase(slice, b"no")
        || eq_bytes_icase(slice, b"off");
    assert_eq!(peer_enrollment_trimmed_bytes(slice), !exp_disable_enr);
}

// =========================================================================
// Pillar 3 — SwarmGuard Circuit-Breaker Finite-State Machine
// =========================================================================

/// K-S1: A `Tripped` breaker ALWAYS denies admission before cooldown expiry
/// across ALL `(now, cooldown_until, batch_count, probe_lease)` values.
#[kani::proof]
fn kani_s01_swarm_tripped_fails_closed_before_cooldown() {
    let now: u64 = kani::any();
    let cooldown_until: u64 = kani::any();
    let batch_count: usize = kani::any();
    let lease: u64 = kani::any();

    let adm = evaluate_swarm_admission(
        SwarmFsmState::Tripped {
            cooldown_until_secs: cooldown_until,
        },
        batch_count,
        now,
        lease,
    );
    if now < cooldown_until {
        assert!(matches!(adm, SwarmAdmission::Deny { .. }));
    } else if batch_count > 1 {
        // Bulk batch NEVER bypasses single-probe recovery!
        assert!(matches!(adm, SwarmAdmission::Deny { .. }));
    } else {
        assert_eq!(
            adm,
            SwarmAdmission::AllowHalfOpenProbe {
                next_state: SwarmFsmState::HalfOpen {
                    probe_in_flight: true,
                    probe_started_at_secs: now,
                }
            }
        );
    }
}

/// K-S2: `Closed` always allows; `HalfOpen` ALWAYS blocks bulk writes
/// (`batch_count > 1`) AND blocks concurrent second probes while lease has not
/// expired, and on admit sets exact `probe_in_flight: true` & `probe_started_at_secs: now`.
#[kani::proof]
fn kani_s02_swarm_half_open_blocks_bulk_and_concurrent_probe() {
    let probe_in_flight: bool = kani::any();
    let started: u64 = kani::any();
    let now: u64 = kani::any();
    let lease: u64 = kani::any();
    let batch_count: usize = kani::any();

    assert_eq!(
        evaluate_swarm_admission(SwarmFsmState::Closed, batch_count, now, lease),
        SwarmAdmission::AllowClosed
    );

    let adm = evaluate_swarm_admission(
        SwarmFsmState::HalfOpen {
            probe_in_flight,
            probe_started_at_secs: started,
        },
        batch_count,
        now,
        lease,
    );
    let lease_expired = now.saturating_sub(started) >= lease;
    if batch_count > 1 || (probe_in_flight && !lease_expired) {
        assert!(matches!(adm, SwarmAdmission::Deny { .. }));
    } else {
        assert_eq!(
            adm,
            SwarmAdmission::AllowHalfOpenProbe {
                next_state: SwarmFsmState::HalfOpen {
                    probe_in_flight: true,
                    probe_started_at_secs: now,
                }
            }
        );
    }
}

/// K-S3: Any write/token/contradiction threshold breach ALWAYS transitions to
/// `Tripped` with exact `now.saturating_add(cooldown)` deadline.
#[kani::proof]
fn kani_s03_swarm_threshold_breach_always_trips() {
    let w: usize = kani::any();
    let max_w: usize = kani::any();
    let t: u64 = kani::any();
    let max_t: u64 = kani::any();
    let c: usize = kani::any();
    let max_c: usize = kani::any();
    let was_ho: bool = kani::any();
    let now: u64 = kani::any();
    let cooldown: u64 = kani::any();

    let out = evaluate_swarm_thresholds(w, max_w, t, max_t, c, max_c, was_ho, now, cooldown);
    let breached = w > max_w || t > max_t || c > max_c;
    if breached {
        match out {
            SwarmPostWriteOutcome::Trip {
                next_state:
                    SwarmFsmState::Tripped {
                        cooldown_until_secs,
                    },
                ..
            } => assert_eq!(cooldown_until_secs, now.saturating_add(cooldown)),
            _ => panic!("threshold breach must always trip"),
        }
    } else if was_ho {
        assert_eq!(out, SwarmPostWriteOutcome::CloseFromHalfOpen);
    } else {
        assert_eq!(out, SwarmPostWriteOutcome::RemainClosed);
    }
}

// =========================================================================
// Pillar 4 — Global PQC SuiteId & CNSA 2.0 TLS Profile Anti-Downgrade
// =========================================================================

/// K-P1: Spec §2.4 structural anti-downgrade over ALL `wire_tag: u64` (`2^64`):
/// `verify_suite_binding_kernel(enrolled, wire_tag) == Ok(())` iff `wire_tag == enrolled.tag()`.
#[kani::proof]
fn kani_p01_global_suite_binding_never_selects_from_wire() {
    let enrolled = any_global_suite();
    let wire_tag: u64 = kani::any();

    let res = verify_suite_binding_kernel(enrolled, wire_tag);
    if wire_tag == enrolled.tag() {
        assert_eq!(res, Ok(()));
    } else if GlobalSuiteKind::from_tag(wire_tag).is_none() {
        assert_eq!(res, Err(GlobalSuiteError::UnknownTag { tag: wire_tag }));
    } else {
        assert_eq!(
            res,
            Err(GlobalSuiteError::TagMismatch {
                enrolled: enrolled.tag(),
                wire: wire_tag,
            })
        );
    }
}

/// K-P2: Monotonic PQC anti-downgrade across all `(floor, candidate)` pairs AND
/// fail-closed SQL `i32` decoding across all `2^32` integers.
#[kani::proof]
fn kani_p02_global_suite_monotonic_and_stored_i32_fail_closed() {
    let floor = any_global_suite();
    let cand = any_global_suite();
    let res = verify_no_downgrade_kernel(floor, cand);
    assert_eq!(res.is_ok(), cand.security_rank() >= floor.security_rank());
    if floor.is_post_quantum() && !cand.is_post_quantum() {
        assert!(res.is_err());
    }

    let raw: i32 = kani::any();
    match GlobalSuiteKind::from_stored_i32(raw) {
        Ok(s) => {
            assert!((raw == 0 || raw == 3 || raw == 4) && s.tag() == raw as u64);
        }
        Err(GlobalSuiteError::UnknownTag { .. }) => assert!(raw != 0 && raw != 3 && raw != 4),
        Err(GlobalSuiteError::TagMismatch { .. }) => unreachable!(),
    }
}

/// K-P3: `TlsProfileKind::Cnsa2` strictly enforces TLS 1.3 only, PQ KX,
/// zero classical fallback, SHA-384 pins, and `TLS_AES_256_GCM_SHA384` only.
#[kani::proof]
fn kani_p03_cnsa2_tls_profile_strict_pq_and_sha384() {
    let p = any_tls_profile();
    let req = tls_profile_requirements(p);
    if matches!(p, TlsProfileKind::Cnsa2) {
        assert!(req.tls13_only);
        assert!(req.pq_kx_enabled);
        assert!(req.forbids_classical_kx_fallback);
        assert!(req.requires_sha384_pins);
        assert!(req.aes256_gcm_sha384_only);
    } else if matches!(p, TlsProfileKind::Classical) {
        assert!(!req.pq_kx_enabled);
    } else {
        assert!(req.pq_kx_enabled);
        assert!(!req.tls13_only);
    }
}

// =========================================================================
// Pillar 5 — Sovereign Export (E1..E4) & Classification Lattice
// =========================================================================

/// K-E1: Classification lattice laws across all `4×4×4 = 64` `(a, b, c)` triples:
/// total order (`dominates`) + commutative, associative, idempotent LUB (`join`).
#[kani::proof]
fn kani_e01_classification_lattice_laws() {
    let a = any_class_level();
    let b = any_class_level();
    let c = any_class_level();

    // Reflexive, antisymmetric, transitive total order.
    assert!(a.dominates(a));
    if a.dominates(b) && b.dominates(a) {
        assert_eq!(a, b);
    }
    if a.dominates(b) && b.dominates(c) {
        assert!(a.dominates(c));
    }
    assert!(a.dominates(b) || b.dominates(a));

    // Join is commutative, associative, idempotent least upper bound.
    assert_eq!(a.join(b), b.join(a));
    assert_eq!(a.join(a), a);
    assert_eq!(a.join(b).join(c), a.join(b.join(c)));
    assert!(a.join(b).dominates(a) && a.join(b).dominates(b));
    if c.dominates(a) && c.dominates(b) {
        assert!(c.dominates(a.join(b)));
    }
    // Pin exact strict total-order orientation (kills order-inversion mutants).
    assert!(ClassificationLevel::Restricted.dominates(ClassificationLevel::Confidential));
    assert!(!ClassificationLevel::Confidential.dominates(ClassificationLevel::Restricted));
    assert!(ClassificationLevel::Confidential.dominates(ClassificationLevel::Internal));
    assert!(!ClassificationLevel::Internal.dominates(ClassificationLevel::Confidential));
    assert!(ClassificationLevel::Internal.dominates(ClassificationLevel::Public));
    assert!(!ClassificationLevel::Public.dominates(ClassificationLevel::Internal));
}

/// K-E2: Exact biconditional sovereign export safety across ALL `E1..E4` gate inputs:
/// (a) `shadow_mode` NEVER relaxes `E2`, `E3`, or `E4`,
/// (b) `LOCAL-ONLY` NEVER leaves via `E2`/`E3`/`E4` or any cross-org export,
/// (c) exact `Result<ExportGatePermit, ExportRefusalKind>` parity kills every mutant.
#[kani::proof]
fn kani_e02_sovereign_export_fail_closed_and_shadow_e1_only() {
    let input = ExportGateInput {
        channel: any_export_channel(),
        row_class: any_class_level(),
        target_clearance: any_class_level(),
        is_local_only: kani::any(),
        intra_org: kani::any(),
        jurisdiction_matches_origin: kani::any(),
        shadow_mode: kani::any(),
        has_grant: kani::any(),
        grant_dual_operator_verified: kani::any(),
        grant_unexpired: kani::any(),
        grant_domains_match: kani::any(),
        grant_max_data_class: any_class_level(),
    };

    let res = evaluate_sovereign_export(input);
    let raw_refusal: Option<ExportRefusalKind> =
        if !input.target_clearance.dominates(input.row_class) {
            Some(ExportRefusalKind::InsufficientClearance)
        } else if input.is_local_only {
            if input.intra_org && matches!(input.channel, ExportChannelKind::E1Sync) {
                None
            } else {
                Some(ExportRefusalKind::LocalOnlyBlocked)
            }
        } else if !input.jurisdiction_matches_origin {
            Some(ExportRefusalKind::JurisdictionOriginMismatch)
        } else if !input.intra_org {
            if !input.has_grant {
                Some(ExportRefusalKind::CrossOrgAgreementRequired)
            } else if !input.grant_dual_operator_verified {
                Some(ExportRefusalKind::CrossOrgAgreementUnverified)
            } else if !input.grant_unexpired {
                Some(ExportRefusalKind::CrossOrgAgreementExpired)
            } else if !input.grant_domains_match {
                Some(ExportRefusalKind::CrossOrgAgreementDomainMismatch)
            } else if !input.grant_max_data_class.dominates(input.row_class) {
                Some(ExportRefusalKind::CrossOrgAgreementClassExceeded)
            } else {
                None
            }
        } else {
            None
        };

    let expected = match raw_refusal {
        None => Ok(crate::trust_kernel::sovereign_export::ExportGatePermit {
            channel: input.channel,
            intra_org: input.intra_org,
            shadow_would_deny: false,
        }),
        Some(_) if input.shadow_mode && matches!(input.channel, ExportChannelKind::E1Sync) => {
            Ok(crate::trust_kernel::sovereign_export::ExportGatePermit {
                channel: input.channel,
                intra_org: input.intra_org,
                shadow_would_deny: true,
            })
        }
        Some(refusal) => Err(refusal),
    };
    assert_eq!(res, expected);
}

// =========================================================================
// Pillar 6 — Tamper-Evident Signed Audit Chain & Canonical Framing
// =========================================================================

/// K-A1: Audit chain step contiguity + irreversible v1->v2 downgrade ratchet
/// across ALL `(seq, expected_seq, lower, prev_hash_len, flags)`.
#[kani::proof]
fn kani_a01_audit_chain_v2_ratchet_irreversible() {
    let seq: i64 = kani::any();
    let expected_seq: i64 = kani::any();
    let lower: i64 = kani::any();
    let prev_hash_len: usize = kani::any();
    let prev_is_zero: bool = kani::any();
    let matches_v2: bool = kani::any();
    let matches_v1: bool = kani::any();
    let seen_v2: bool = kani::any();

    let out = evaluate_audit_chain_step(
        seq,
        expected_seq,
        lower,
        prev_hash_len,
        prev_is_zero,
        matches_v2,
        matches_v1,
        seen_v2,
    );
    // 1. Sequence safety: exact biconditional.
    assert_eq!(out.seq_ok, seq > 0 && seq == expected_seq);
    // 2. Exact link_ok & next_seen_v2_link biconditionals (kills genesis, tamper, and unlatched-ratchet mutants).
    if prev_hash_len != 32 {
        assert!(!out.link_ok);
        assert_eq!(out.next_seen_v2_link, seen_v2);
    } else if seq == 1 && lower == 0 {
        assert_eq!(out.link_ok, prev_is_zero);
        assert_eq!(out.next_seen_v2_link, seen_v2);
    } else if matches_v2 {
        assert!(out.link_ok);
        assert!(out.next_seen_v2_link);
    } else {
        assert_eq!(out.link_ok, !seen_v2 && matches_v1);
        assert_eq!(out.next_seen_v2_link, seen_v2);
    }
}

/// K-A2: Under `asi-hard`, `chain_hash_v2_enabled_policy` ALWAYS returns `true`
/// (refusing any `AI_MEMORY_CHAIN_HASH_V1_COMPAT` downgrade).
#[kani::proof]
fn kani_a02_audit_v2_enabled_under_asi_hard_never_downgrades() {
    let compat_req: bool = kani::any();
    let is_asi_hard: bool = kani::any();
    let v2 = chain_hash_v2_enabled_policy(compat_req, is_asi_hard);
    if is_asi_hard || !compat_req {
        assert!(v2);
    } else {
        assert!(!v2);
    }
}

/// K-A3: Production 9-field canonical audit framing: v1 vs v2 domain separation
/// + length-prefixed boundary-shift collision immunity (`"a"+"bc"` vs `"ab"+"c"`)
/// + `None` vs `Some(&[])` cause-hash presence-tag separation
/// + payload/sequence/`prev_hash` sensitivity (kills field-dropping mutants).
#[kani::proof]
fn kani_a03_audit_canonical_v1_v2_domain_separation_and_lp_framing() {
    let p1: u8 = kani::any();
    let p2: u8 = kani::any();
    let seq1: i64 = kani::any();
    let seq2: i64 = kani::any();
    let prev1: u8 = kani::any();
    let prev2: u8 = kani::any();

    let v1 = canonical_audit_frame_v1(b"a", b"bc", b"e", &[p1], b"", b"d", b"t", seq1, None);
    let v1_shift = canonical_audit_frame_v1(b"ab", b"c", b"e", &[p1], b"", b"d", b"t", seq1, None);
    assert_eq!(v1[7], 1);
    assert_eq!(v1_shift[7], 2);
    assert_ne!(v1[7], v1_shift[7]);

    // Sensitivity to payload_hash and sequence in v1.
    let v1_p2 = canonical_audit_frame_v1(b"a", b"bc", b"e", &[p2], b"", b"d", b"t", seq1, None);
    if p1 != p2 {
        assert_ne!(v1, v1_p2);
    }
    let v1_s2 = canonical_audit_frame_v1(b"a", b"bc", b"e", &[p1], b"", b"d", b"t", seq2, None);
    if seq1 != seq2 {
        assert_ne!(v1, v1_s2);
    }

    let v1_some_empty =
        canonical_audit_frame_v1(b"a", b"bc", b"e", &[p1], b"", b"d", b"t", seq1, Some(&[]));
    assert_ne!(v1.len(), v1_some_empty.len());

    // Sensitivity to prev_hash and domain separation in v2.
    let v2 = canonical_audit_frame_v2(
        b"a",
        b"bc",
        b"e",
        &[p1],
        b"",
        b"d",
        b"t",
        seq1,
        None,
        &[prev1],
    );
    let v2_other_prev = canonical_audit_frame_v2(
        b"a",
        b"bc",
        b"e",
        &[p1],
        b"",
        b"d",
        b"t",
        seq1,
        None,
        &[prev2],
    );
    assert_eq!(v2[0], AUDIT_CHAIN_V2_DOMAIN[0]);
    assert_eq!(v1[0], 0);
    assert_ne!(v1[0], v2[0]);
    if prev1 != prev2 {
        assert_ne!(v2, v2_other_prev);
    }
}

// =========================================================================
// Pillar 7 — Signed M-of-N Quorum & Capability/Macaroon Attenuation
// =========================================================================

/// K-Q1: M-of-N signed quorum threshold gate fails closed on 0 enrolled, 0
/// presented, 0 threshold, or `distinct < threshold`.
#[kani::proof]
fn kani_q01_m_of_n_quorum_fail_closed_and_threshold_exact() {
    let enrolled: usize = kani::any();
    let presented: usize = kani::any();
    let distinct: usize = kani::any();
    let threshold: usize = kani::any();

    let out = evaluate_m_of_n_threshold(enrolled, presented, distinct, threshold);
    if enrolled == 0 {
        assert_eq!(out, MofNQuorumOutcome::NoEnrolledApprovers);
    } else if presented == 0 {
        assert_eq!(out, MofNQuorumOutcome::NoSignatures);
    } else if threshold == 0 {
        assert_eq!(out, MofNQuorumOutcome::InvalidThreshold);
    } else if distinct < threshold {
        assert_eq!(
            out,
            MofNQuorumOutcome::ThresholdNotMet {
                distinct,
                threshold
            }
        );
    } else {
        assert_eq!(
            out,
            MofNQuorumOutcome::Met {
                distinct_signers: distinct,
                threshold
            }
        );
    }
}

/// K-Q2: Exact biconditional on capability gate (`#3111`) — NEVER flips
/// terminal `Deny` to `Allow`, exact `GrantFlipToAllow`/`RejectKeepBase`/`NoOp`,
/// exact macaroon caveat conjunction, and exact op-level ceiling biconditional.
#[kani::proof]
fn kani_q02_capability_deny_terminal_and_attenuation_monotone() {
    let base = any_base_decision();
    let enabled: bool = kani::any();
    let enforce: bool = kani::any();
    let has_tok: bool = kani::any();
    let verified: bool = kani::any();

    let tr = evaluate_capability_gate(base, enabled, enforce, has_tok, verified);
    let expected_tr = if !enabled || !enforce || !has_tok || !matches!(base, BaseDecisionKind::Ask)
    {
        CapGateTransition::NoOp(base)
    } else if verified {
        CapGateTransition::GrantFlipToAllow
    } else {
        CapGateTransition::RejectKeepBase(base)
    };
    assert_eq!(tr, expected_tr);

    // Macaroon caveat attenuation exact biconditional.
    let existing: bool = kani::any();
    let extra: bool = kani::any();
    assert_eq!(attenuate_caveat_step(existing, extra), existing && extra);

    // OpLevel ceiling clamping exact biconditional (kills `<` vs `<=` and const-false mutants).
    let req: u8 = kani::any();
    let tok: u8 = kani::any();
    let ceil: u8 = kani::any();
    assert_eq!(
        op_level_fits_ceiling(req, tok, ceil),
        req <= tok && req <= ceil
    );
}

// =========================================================================
// Pillar 8 — Global Deployment Configs (Local MCP/SQLite vs Enterprise PG +
//            Apache AGE + pgvector + full + asi-hard + PQC + Batman Mode) &
//            Total MCP Tool-Family Surface Invariants
// =========================================================================

/// K-G1: Both global deployment configurations hold all safety invariants:
/// - Config #1 (Local MCP/SQLite): Core + capabilities always exposed, Boid
///   same-family collapse & sovereign LOCAL-ONLY fail-closed always active,
///   Batman mode never breaks core invariants.
/// - Config #2 (Enterprise PG + Apache AGE + pgvector + full + asi-hard + PQC +
///   Batman mode): refuses any escape hatch, refuses classical suite, refuses
///   non-`cnsa2` TLS; when accepted, enforces `0xFF` full tool surface (all 8
///   families incl. AGE Graph + Power/Batman), `asi-hard`, `HardEnforced` Boid,
///   `SwarmGuard`, v2 audit chain, `cnsa2` transport, and PQC attestation.
#[kani::proof]
fn kani_g01_global_deployment_configs_local_sqlite_and_enterprise_pg_age_batman() {
    // 1. Local MCP/SQLite over ALL 256 custom profile masks x batman_mode.
    let raw_mask: u8 = kani::any();
    let batman_local: bool = kani::any();
    let local = evaluate_global_deployment(GlobalDeploymentConfig::LocalMcpSqlite {
        profile_mask: raw_mask,
        batman_mode: batman_local,
    })
    .expect("local sqlite config is always resolvable");
    assert!((local.effective_tool_mask & PROFILE_MASK_CORE) == PROFILE_MASK_CORE);
    assert!(local.always_on_capabilities_exposed);
    assert!(local.boid_same_family_collapse_active);
    assert!(local.audit_chain_v2_enforced);
    assert!(local.sovereign_fail_closed_active);
    assert_eq!(local.batman_active_defense, batman_local);

    // 2. Enterprise PG + Apache AGE + pgvector + full + asi-hard + PQC + Batman mode.
    let pqc_suite = any_global_suite();
    let tls_profile = any_tls_profile();
    let batman_ent: bool = kani::any();
    let escape_hatch: bool = kani::any();
    let res = evaluate_global_deployment(GlobalDeploymentConfig::EnterprisePgAgePgvectorBatman {
        pqc_suite,
        tls_profile,
        batman_mode: batman_ent,
        attempted_escape_hatch: escape_hatch,
    });
    if escape_hatch {
        assert_eq!(res, Err(GlobalConfigError::AsiHardEscapeHatchRefused));
    } else if !pqc_suite.is_post_quantum() {
        assert_eq!(res, Err(GlobalConfigError::ClassicalSuiteRefused));
    } else if !matches!(tls_profile, TlsProfileKind::Cnsa2) {
        assert_eq!(res, Err(GlobalConfigError::NonCnsa2TlsRefused));
    } else {
        let ent = res.expect("compliant enterprise PG+AGE+pgvector+Batman config must succeed");
        assert_eq!(ent.effective_tool_mask, PROFILE_MASK_FULL);
        assert!(ent.always_on_capabilities_exposed);
        assert!(ent.asi_hard_enforced);
        assert!(ent.boid_quorum_profile.is_hard_enforced());
        assert!(ent.boid_same_family_collapse_active);
        assert!(ent.crypto_and_egress_fail_closed);
        assert!(ent.audit_chain_v2_enforced);
        assert!(ent.cnsa2_transport_enforced);
        assert!(ent.pqc_attestation_enforced);
        assert!(ent.sovereign_fail_closed_active);
        assert_eq!(ent.batman_active_defense, batman_ent);
    }
}

/// K-G2: Total MCP tool-family surface algebra across all 256 possible custom
/// profile bitmasks and all 8 tool families:
/// - `Family::Core` is ALWAYS present after normalization;
/// - `Profile::full()` (`0xFF`) strictly subsumes every possible profile;
/// - Every named profile (`core`, `graph`, `admin`, `power`) contains `Core`
///   and is a subset of `full`;
/// - All 8 `Family` bits partition `0xFF` with zero overlap and zero gaps.
#[kani::proof]
fn kani_g02_mcp_tool_family_surface_complete_and_monotonic() {
    let raw: u8 = kani::any();
    let norm = normalize_profile_mask(raw);
    assert_eq!(norm, raw | PROFILE_MASK_CORE);
    assert!((norm & PROFILE_MASK_CORE) == PROFILE_MASK_CORE);
    assert!((norm & PROFILE_MASK_FULL) == norm);

    // Every named profile includes Core and is subsumed by Full.
    for named in [
        PROFILE_MASK_CORE,
        PROFILE_MASK_GRAPH,
        PROFILE_MASK_ADMIN,
        PROFILE_MASK_POWER,
        PROFILE_MASK_FULL,
    ] {
        assert!((named & PROFILE_MASK_CORE) == PROFILE_MASK_CORE);
        assert!((named & PROFILE_MASK_FULL) == named);
    }

    // All 8 families partition 0xFF cleanly (disjoint bits, union == 0xFF).
    let all = [
        Family::Core,
        Family::Lifecycle,
        Family::Graph,
        Family::Governance,
        Family::Power,
        Family::Meta,
        Family::Archive,
        Family::Other,
    ];
    let mut union: u8 = 0;
    let mut i = 0;
    while i < 8 {
        let b = family_bit(all[i]);
        assert!(b.is_power_of_two());
        assert!((union & b) == 0);
        union |= b;
        i += 1;
    }
    assert_eq!(union, PROFILE_MASK_FULL);
}

// =========================================================================
// Pillar 9 — Multi-Tenant / Cross-Agent Visibility Scope Isolation
//            (#1921, #2633, #3386, #3505, #8850, #9356)
// =========================================================================

fn any_vis_scope_arm() -> VisScopeArm {
    match kani::any::<u8>() % 5 {
        0 => VisScopeArm::OwnerPrivate,
        1 => VisScopeArm::Subtree(1),
        2 => VisScopeArm::Subtree(2),
        3 => VisScopeArm::Subtree(3),
        _ => VisScopeArm::Broad,
    }
}

/// K-V1 (#2633): Exhaustive symbolic proof over ALL byte arrays of length
/// `0..=10` that `classify_scope_bytes` maps ONLY exact `"collective"` / `"shared"`
/// to `Broad`, `"team"`/`"unit"`/`"org"` to `Subtree(1/2/3)`, and fails closed
/// to `OwnerPrivate` on every typo, uppercase variant, empty, or unknown token.
#[kani::proof]
#[kani::unwind(12)]
fn kani_v01_visibility_scope_classifier_fails_closed_to_private() {
    let buf: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 10);
    let slice = &buf[..len];

    // Exact byte-content biconditional (kills arbitrary 6-byte/uppercase mutants).
    let expected = if eq_bytes(
        slice,
        crate::trust_kernel::visibility_iso::SCOPE_BYTES_COLLECTIVE,
    ) || eq_bytes(slice, b"shared")
    {
        VisScopeArm::Broad
    } else if eq_bytes(slice, b"team") {
        VisScopeArm::Subtree(1)
    } else if eq_bytes(slice, b"unit") {
        VisScopeArm::Subtree(2)
    } else if eq_bytes(slice, b"org") {
        VisScopeArm::Subtree(3)
    } else {
        VisScopeArm::OwnerPrivate
    };
    assert_eq!(classify_scope_bytes(slice), expected);

    // Lattice meet laws (#8850) across ALL arbitrary VisScopeArm values incl. out-of-range Subtree.
    let raw_idx: u8 = kani::any();
    let a = if kani::any() {
        VisScopeArm::Subtree(raw_idx)
    } else {
        any_vis_scope_arm()
    };
    let b = any_vis_scope_arm();
    let c = any_vis_scope_arm();
    assert_eq!(a.meet(b), b.meet(a));
    assert_eq!(a.meet(a), a.canonical());
    assert_eq!(a.meet(b).meet(c), a.meet(b.meet(c)));
    assert!(a.meet(b).breadth_rank() <= a.breadth_rank());
    assert!(a.meet(b).breadth_rank() <= b.breadth_rank());
}

/// K-V2 (#9356 + #3386): Blank caller NEVER sees any private row; `as_agent`
/// NEVER unlocks another principal's `OwnerPrivate` row when `caller` is absent
/// or fails `private_visible`, AND `Subtree`/`Broad` obey exact biconditionals.
#[kani::proof]
fn kani_v02_visibility_private_blank_caller_and_as_agent_isolation() {
    let blank: bool = kani::any();
    let owner_ok: bool = kani::any();
    let target_ok: bool = kani::any();
    let legacy_ns: bool = kani::any();
    let has_target_key: bool = kani::any();
    let recip_ok: bool = kani::any();

    let priv_vis = evaluate_private_visible(
        blank,
        owner_ok,
        target_ok,
        legacy_ns,
        has_target_key,
        recip_ok,
    );
    let expected_priv =
        !blank && (owner_ok || target_ok || (legacy_ns && !has_target_key && recip_ok));
    assert_eq!(priv_vis, expected_priv);

    let arm = any_vis_scope_arm();
    let caller_present: bool = kani::any();
    let as_agent_sub: bool = kani::any();
    let vis = evaluate_scope_agent_visibility(arm, caller_present, priv_vis, as_agent_sub);
    match arm {
        VisScopeArm::OwnerPrivate => assert_eq!(vis, caller_present && priv_vis),
        VisScopeArm::Broad => assert!(vis),
        VisScopeArm::Subtree(_) => assert_eq!(vis, as_agent_sub),
    }
}

/// K-V3 (#1921 / #3505): Exhaustive symbolic proof over ALL byte arrays
/// (`prefix` len `0..=4`, `ns` len `0..=6`) verifying exact prefix-equality
/// AND `'/'` boundary biconditional (kills prefix-ignoring & sibling-swallow mutants).
#[kani::proof]
#[kani::unwind(8)]
fn kani_v03_visibility_subtree_slash_boundary_no_sibling_swallow() {
    let pbuf: [u8; 4] = kani::any();
    let plen: usize = kani::any();
    kani::assume(plen <= 4);
    let nbuf: [u8; 6] = kani::any();
    let nlen: usize = kani::any();
    kani::assume(nlen <= 6);
    let prefix = &pbuf[..plen];
    let ns = &nbuf[..nlen];

    let mut prefix_eq = plen >= 1 && nlen >= plen;
    let mut i = 0;
    while i < plen {
        if i >= nlen || ns[i] != prefix[i] {
            prefix_eq = false;
        }
        i += 1;
    }
    let expected = prefix_eq && (nlen == plen || ns[plen] == b'/');
    assert_eq!(namespace_subtree_contains_bytes(prefix, ns), expected);

    let c: u8 = kani::any();
    assert_eq!(
        namespace_subtree_contains_bytes(b"ab", &[b'a', b'b', c]),
        c == b'/'
    );
}

// =========================================================================
// Pillar 10 — HTTP/MCP Caller Authority, Key-Bound Admin & mTLS Binding
// =========================================================================

/// K-R1 (#8494 / #8574): Key-bound admin ALWAYS admits; non-key-bound without
/// opt-in refuses; unreadable or non-empty enrolled registry ALWAYS blocks header-trust.
#[kani::proof]
fn kani_r01_pubkey_bind_admin_admission_fail_closed() {
    let key_bound: bool = kani::any();
    let hdr_trust: bool = kani::any();
    let reg_readable: bool = kani::any();
    let reg_has_keys: bool = kani::any();

    let out = evaluate_pubkey_bind_admission(key_bound, hdr_trust, reg_readable, reg_has_keys);
    if key_bound {
        assert_eq!(out, PubkeyBindOutcome::Admit);
    } else if !hdr_trust {
        assert_eq!(out, PubkeyBindOutcome::RefuseClaimedAdmin);
    } else if !reg_readable {
        assert_eq!(out, PubkeyBindOutcome::RefuseRegistryUnreadable);
    } else if reg_has_keys {
        assert_eq!(out, PubkeyBindOutcome::RefuseRegistryEnrolled);
    } else {
        assert_eq!(out, PubkeyBindOutcome::Admit);
    }
}

/// K-R2 (#3289): mTLS agent-binding mode resolver over ALL byte slices len `0..=7`:
/// unset + `map_configured` defaults to `Enforce`; set accepts ONLY trimmed
/// case-insensitive `"off"`/`"warn"`/`"enforce"`, failing closed on everything else.
#[kani::proof]
#[kani::unwind(9)]
fn kani_r02_mtls_binding_mode_fail_closed() {
    let map_cfg: bool = kani::any();
    assert_eq!(
        resolve_mtls_binding_mode_bytes(false, b"", map_cfg),
        Some(if map_cfg {
            MtlsBindingModeKind::Enforce
        } else {
            MtlsBindingModeKind::Off
        })
    );

    let buf: [u8; 7] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 7);
    let raw = &buf[..len];
    let mut s = 0;
    let mut e = len;
    while s < e && matches!(raw[s], b' ' | b'\t' | b'\r' | b'\n') {
        s += 1;
    }
    while e > s && matches!(raw[e - 1], b' ' | b'\t' | b'\r' | b'\n') {
        e -= 1;
    }
    let trimmed = &raw[s..e];
    let expected = if eq_bytes_icase(trimmed, b"off") {
        Some(MtlsBindingModeKind::Off)
    } else if eq_bytes_icase(trimmed, b"warn") {
        Some(MtlsBindingModeKind::Warn)
    } else if eq_bytes_icase(trimmed, b"enforce") {
        Some(MtlsBindingModeKind::Enforce)
    } else {
        None
    };
    assert_eq!(
        resolve_mtls_binding_mode_bytes(true, raw, map_cfg),
        expected
    );
}

// =========================================================================
// Pillar 11 — At-Rest PQC Envelope v3 (0x06), AAD Binding & Crypto-Erase (0x04)
// =========================================================================

/// K-C1 (#1956 / #10521): Exhaustive byte proof across all 257 `Option<u8>`
/// values: `0x04` erased NEVER admitted; `0x05`/`0x06` NEVER admitted unbound;
/// `0x07`/unknown NEVER admitted.
#[kani::proof]
fn kani_c01_envelope_version_dispatch_and_crypto_erase_fail_closed() {
    let has_byte: bool = kani::any();
    let b: u8 = kani::any();
    let opt = if has_byte { Some(b) } else { None };
    let d = classify_envelope_version(opt);

    match opt {
        Some(WIRE_VER_LEGACY_AGENT) => {
            assert_eq!(d, EnvelopeVersionDispatch::LegacyAgent);
            assert!(unbound_open_admitted(d) && bound_open_admitted(d));
        }
        Some(WIRE_VER_PER_RECORD) => {
            assert_eq!(d, EnvelopeVersionDispatch::PerRecord);
            assert!(unbound_open_admitted(d) && bound_open_admitted(d));
        }
        Some(WIRE_VER_ERASED) => {
            assert_eq!(d, EnvelopeVersionDispatch::Erased);
            assert!(!unbound_open_admitted(d) && !bound_open_admitted(d));
        }
        Some(WIRE_VER_SCOPE_BOUND) => {
            assert_eq!(d, EnvelopeVersionDispatch::ScopeBound);
            assert!(!unbound_open_admitted(d) && bound_open_admitted(d));
        }
        Some(WIRE_VER_PQC_V3) => {
            assert_eq!(d, EnvelopeVersionDispatch::PqcV3);
            assert!(!unbound_open_admitted(d) && bound_open_admitted(d));
        }
        Some(WIRE_VER_RESERVED_PQC) => {
            assert_eq!(d, EnvelopeVersionDispatch::ReservedPqc);
            assert!(!unbound_open_admitted(d) && !bound_open_admitted(d));
        }
        _ => {
            assert_eq!(d, EnvelopeVersionDispatch::Unknown);
            assert!(!unbound_open_admitted(d) && !bound_open_admitted(d));
        }
    }
}

/// K-C2 (#10521): Envelope v3 header validation exact biconditional across ALL
/// `(total_len, version, suite_id, kem_len)` tuples.
#[kani::proof]
fn kani_c02_envelope_v3_header_validation_exact() {
    let total_len: usize = kani::any();
    let version: u8 = kani::any();
    let suite_id: u8 = kani::any();
    let kem_len: u16 = kani::any();

    let out = validate_envelope_v3_header(total_len, version, suite_id, kem_len);
    let expected_valid = total_len >= V3_MIN_WIRE_BYTES
        && version == WIRE_VER_PQC_V3
        && suite_id == V3_SUITE_MLKEM1024_AES256GCM
        && kem_len == V3_MLKEM1024_CT_LEN;
    assert_eq!(out == EnvelopeV3HeaderOutcome::Valid, expected_valid);
}

// =========================================================================
// Pillar 12 — Federation Inbound Taint, Push Signature Matrix & Transition Authz
// =========================================================================

/// K-F1 (#10646 / #10830): `Tombstoned` NEVER altered; `Quarantined` NEVER
/// downgraded to `Contaminated`; `Normal` ALWAYS transitions to `Contaminated`.
#[kani::proof]
fn kani_f01_federation_inbound_taint_non_destructive() {
    let cur = match kani::any::<u8>() % 4 {
        0 => TaintLifecycleKind::Normal,
        1 => TaintLifecycleKind::Contaminated,
        2 => TaintLifecycleKind::Quarantined,
        _ => TaintLifecycleKind::Tombstoned,
    };
    let has_marker: bool = kani::any();
    let act = evaluate_inbound_taint_transition(cur, has_marker);
    match cur {
        TaintLifecycleKind::Tombstoned => assert_eq!(act, InboundTaintAction::NoOp),
        TaintLifecycleKind::Quarantined => {
            assert_ne!(act, InboundTaintAction::TransitionToContaminated);
            assert_eq!(
                act,
                if has_marker {
                    InboundTaintAction::NoOp
                } else {
                    InboundTaintAction::KeepQuarantinedStampMarker
                }
            );
        }
        TaintLifecycleKind::Contaminated => assert_eq!(
            act,
            if has_marker {
                InboundTaintAction::NoOp
            } else {
                InboundTaintAction::TransitionToContaminated
            }
        ),
        TaintLifecycleKind::Normal => {
            assert_eq!(act, InboundTaintAction::TransitionToContaminated);
        }
    }
}

/// K-F2 (#922 / #10521): Exhaustive 4-cell federation push signature matrix.
#[kani::proof]
fn kani_f02_federation_push_sig_matrix_exact() {
    let sig_present: bool = kani::any();
    let key_enrolled: bool = kani::any();
    let sig_valid: bool = kani::any();
    let nonce_fresh: bool = kani::any();

    let out = evaluate_push_sig_matrix(sig_present, key_enrolled, sig_valid, nonce_fresh);
    assert_eq!(
        out == PushSigOutcome::Verified,
        sig_present && key_enrolled && sig_valid && nonce_fresh
    );
    if key_enrolled && !sig_present {
        assert_eq!(out, PushSigOutcome::RefuseMissingSig);
    }
    if sig_present && !key_enrolled {
        assert_eq!(out, PushSigOutcome::RefuseNoEnrolledKey);
    }
    if sig_present && key_enrolled && !sig_valid {
        assert_eq!(out, PushSigOutcome::RefuseInvalidSig);
    }
    if sig_present && key_enrolled && sig_valid && !nonce_fresh {
        assert_eq!(out, PushSigOutcome::RefuseReplay);
    }
}

/// K-F3 (#10830): Remote transition authorization: lease conflict ALWAYS wins
/// first; forged signature ALWAYS rejected even when `!require_sig`; `require_sig`
/// NEVER accepts unverified.
#[kani::proof]
fn kani_f03_federation_remote_transition_authz_fail_closed() {
    let lease_conflict: bool = kani::any();
    let sig_present: bool = kani::any();
    let key_enrolled: bool = kani::any();
    let sig_valid: bool = kani::any();
    let require_sig: bool = kani::any();

    let out = evaluate_remote_transition_authz(
        lease_conflict,
        sig_present,
        key_enrolled,
        sig_valid,
        require_sig,
    );
    let expected = if lease_conflict {
        RemoteTransitionOutcome::RejectLeaseConflict
    } else if !sig_present {
        if require_sig {
            RemoteTransitionOutcome::RejectUnsigned
        } else {
            RemoteTransitionOutcome::AcceptUnverified
        }
    } else if !key_enrolled {
        if require_sig {
            RemoteTransitionOutcome::RejectNotEnrolled
        } else {
            RemoteTransitionOutcome::AcceptUnverified
        }
    } else if sig_valid {
        RemoteTransitionOutcome::Accept
    } else {
        RemoteTransitionOutcome::RejectForged
    };
    assert_eq!(out, expected);
}

// =========================================================================
// Pillar 13 — Replay Nonce Settling, Auth Backoff & Quota Admission
// =========================================================================

/// K-N1: Replay nonce `leave` & `has_other_in_flight`: zero underflow on `0`,
/// exact promotion iff `remaining == 0`.
#[kani::proof]
fn kani_n01_replay_nonce_leave_and_in_flight_exact() {
    let cur: usize = kani::any();
    let (rem, promote) = evaluate_nonce_leave(cur);
    if cur == 0 {
        assert_eq!(rem, 0);
        assert!(promote);
    } else {
        assert_eq!(rem, cur - 1);
        assert_eq!(promote, cur == 1);
    }
    let counted: bool = kani::any();
    assert_eq!(
        evaluate_has_other_in_flight(cur, counted),
        cur > usize::from(counted)
    );
}

/// K-N2: Overflow-free exponential auth backoff bounded in `1..=max_secs.max(1)`
/// AND fail-closed per-(agent, ns) quota admission (rejects negative or overflow).
#[kani::proof]
fn kani_n02_auth_backoff_bounds_and_quota_overflow_fail_closed() {
    let failures: u32 = kani::any();
    let base: u64 = kani::any();
    let max_dbl: u32 = kani::any();
    let max_secs: u64 = kani::any();
    let secs = compute_auth_backoff_secs(failures, base, max_dbl, max_secs);
    let upper = if max_secs < 1 { 1 } else { max_secs };
    let cap_shift = if max_dbl > 63 { 63 } else { max_dbl };
    let shift = if failures > cap_shift {
        cap_shift
    } else {
        failures
    };
    let mult = 1u64 << shift;
    let raw = base.saturating_mul(mult);
    let clamped = if raw > upper { upper } else { raw };
    let expected_secs = if clamped < 1 { 1 } else { clamped };
    assert_eq!(secs, expected_secs);
    assert!(secs >= 1 && secs <= upper);

    let used: i64 = kani::any();
    let delta: i64 = kani::any();
    let limit: i64 = kani::any();
    let ok = evaluate_quota_admission(used, delta, limit);
    if used < 0 || delta < 0 || limit < 0 {
        assert!(!ok);
    } else if let Some(next) = used.checked_add(delta) {
        assert_eq!(ok, next <= limit);
    } else {
        assert!(!ok);
    }
}

// =========================================================================
// Pillar 14 — Governance Deny-First + H8 & Agent-Action Inert-Matcher Fail-Closed
// =========================================================================

/// K-M1 (H8): Governance combiner enforces deny-first over Modify/Allow AND
/// blocks namespace-laundering Modify escalations (`ns_changed && dest_rule_deny`).
#[kani::proof]
fn kani_m01_governance_deny_first_and_h8_anti_escalation() {
    let mode_off: bool = kani::any();
    let rule_deny: bool = kani::any();
    let hook_deny: bool = kani::any();
    let has_mod: bool = kani::any();
    let ns_changed: bool = kani::any();
    let dest_deny: bool = kani::any();

    let out = combine_governance_decisions(
        mode_off, rule_deny, hook_deny, has_mod, ns_changed, dest_deny,
    );
    if mode_off {
        assert_eq!(out, GovCombinedOutcome::Allow);
    } else if rule_deny || hook_deny {
        assert_eq!(out, GovCombinedOutcome::Deny);
    } else if has_mod && ns_changed && dest_deny {
        assert_eq!(out, GovCombinedOutcome::Deny);
    } else if has_mod {
        assert_eq!(out, GovCombinedOutcome::Modify);
    } else {
        assert_eq!(out, GovCombinedOutcome::Allow);
    }
}

/// K-M2 (#3031): Inert blocking agent-action rules (`Refuse` / `Escalate`)
/// ALWAYS fail closed and NEVER degrade to `Continue` or `Warn`.
#[kani::proof]
fn kani_m02_agent_action_inert_matcher_blocking_fails_closed() {
    let status = match kani::any::<u8>() % 3 {
        0 => RuleMatcherStatusKind::Applies,
        1 => RuleMatcherStatusKind::DoesNotApply,
        _ => RuleMatcherStatusKind::Inert,
    };
    let sev = match kani::any::<u8>() % 4 {
        0 => RuleSeverityKind::Refuse,
        1 => RuleSeverityKind::Escalate,
        2 => RuleSeverityKind::Warn,
        _ => RuleSeverityKind::Log,
    };
    let out = evaluate_agent_action_step(status, sev);
    match status {
        RuleMatcherStatusKind::DoesNotApply => assert_eq!(out, AgentActionStepOutcome::Continue),
        RuleMatcherStatusKind::Applies => match sev {
            RuleSeverityKind::Refuse => assert_eq!(out, AgentActionStepOutcome::Refuse),
            RuleSeverityKind::Escalate => assert_eq!(out, AgentActionStepOutcome::Escalate),
            RuleSeverityKind::Warn => assert_eq!(out, AgentActionStepOutcome::Warn),
            RuleSeverityKind::Log => assert_eq!(out, AgentActionStepOutcome::Continue),
        },
        RuleMatcherStatusKind::Inert => match sev {
            RuleSeverityKind::Refuse => assert_eq!(out, AgentActionStepOutcome::Refuse),
            RuleSeverityKind::Escalate => assert_eq!(out, AgentActionStepOutcome::Escalate),
            RuleSeverityKind::Warn | RuleSeverityKind::Log => {
                assert_eq!(out, AgentActionStepOutcome::Continue);
            }
        },
    }
}

// =========================================================================
// Pillar 15 — Inference Egress SSRF / Plaintext Gate & Secret-Screen Sig Drop
// =========================================================================

/// K-X1 (#3823 / #2340): `Deny` refuses all; `LoopbackOnly` refuses non-loopback;
/// `Allow` STILL refuses off-host plaintext HTTP; secret redaction drops write sig.
#[kani::proof]
fn kani_x01_egress_plaintext_ssrf_and_secret_screen_sig_drop() {
    let mode = match kani::any::<u8>() % 3 {
        0 => EgressPolicyMode::Allow,
        1 => EgressPolicyMode::Deny,
        _ => EgressPolicyMode::LoopbackOnly,
    };
    let is_http: bool = kani::any();
    let is_loopback: bool = kani::any();
    let ok = evaluate_egress_policy(mode, is_http, is_loopback);
    match mode {
        EgressPolicyMode::Deny => assert!(!ok),
        EgressPolicyMode::LoopbackOnly => assert_eq!(ok, is_loopback),
        EgressPolicyMode::Allow => assert_eq!(ok, !(is_http && !is_loopback)),
    }
    let redacted: bool = kani::any();
    assert_eq!(should_drop_write_signature_after_screen(redacted), redacted);
}

// =========================================================================
// Pillar 16 — Identity Lineage Precedence & D11 Cross-Org Dual-Operator Gate
// =========================================================================

/// K-I1 (#1949): `Forged` ALWAYS dominates `Revoked`; empty + `require` => `Missing`.
#[kani::proof]
fn kani_i01_identity_lineage_forged_dominates_revoked() {
    let empty: bool = kani::any();
    let require: bool = kani::any();
    let forged: bool = kani::any();
    let revoked: bool = kani::any();
    let out = evaluate_lineage_precedence(empty, require, forged, revoked);
    if empty {
        assert_eq!(
            out,
            if require {
                LineageVerdictKind::Missing
            } else {
                LineageVerdictKind::Unknown
            }
        );
    } else if forged {
        assert_eq!(out, LineageVerdictKind::Forged);
    } else if revoked {
        assert_eq!(out, LineageVerdictKind::Revoked);
    } else {
        assert_eq!(out, LineageVerdictKind::NotDetected);
    }
}

/// K-I2 (`D11`): Cross-org agreement admits `Valid` iff non-expired, non-blank,
/// distinct orgs, two DISTINCT enrolled operator keys, valid suite, and BOTH sigs valid.
#[kani::proof]
fn kani_i02_d11_cross_org_dual_distinct_operators_exact() {
    let expired: bool = kani::any();
    let blank: bool = kani::any();
    let same_org: bool = kani::any();
    let dup_key: bool = kani::any();
    let op1_enr: bool = kani::any();
    let op2_enr: bool = kani::any();
    let suite_ok: bool = kani::any();
    let sig1_ok: bool = kani::any();
    let sig2_ok: bool = kani::any();

    let out = evaluate_d11_cross_org_gate(
        expired, blank, same_org, dup_key, op1_enr, op2_enr, suite_ok, sig1_ok, sig2_ok,
    );
    let expected_valid = !expired
        && !blank
        && !same_org
        && !dup_key
        && op1_enr
        && op2_enr
        && suite_ok
        && sig1_ok
        && sig2_ok;
    assert_eq!(out == D11VerdictKind::Valid, expected_valid);
}

// =========================================================================
// Pillar 17 — Identity Crypto Spine (Equivocation, SubkeyCert, Re-Anchor)
//             & Live `asi-hard` Boot-Floor Byte Grammar
// =========================================================================

/// K-Z1 (`spec §5.2`): Byzantine equivocation safety — zero false accusations;
/// `Equivocation` ONLY on valid sigs + full divergence + confirmed epoch;
/// unresolvable epoch on sound divergence ALWAYS withholds to `Indeterminate`.
#[kani::proof]
fn kani_z01_equivocation_safety_no_false_accusation() {
    let sigs_valid: bool = kani::any();
    let subj_eq: bool = kani::any();
    let epoch_eq: bool = kani::any();
    let seq_eq: bool = kani::any();
    let hash_ne: bool = kani::any();
    let epoch_conf: bool = kani::any();

    let out =
        evaluate_equivocation_verdict(sigs_valid, subj_eq, epoch_eq, seq_eq, hash_ne, epoch_conf);
    let sound_div = sigs_valid && subj_eq && epoch_eq && seq_eq && hash_ne;
    assert_eq!(
        out == EquivocationDecisionKind::Equivocation,
        sound_div && epoch_conf
    );
    assert_eq!(
        out == EquivocationDecisionKind::Indeterminate,
        sound_div && !epoch_conf
    );
}

/// K-Z2 (`spec §2.3`): Subkey validity window fails closed on unparseable bounds
/// and on inverted windows (`not_before > not_after`) for ALL `i64` timestamps.
#[kani::proof]
fn kani_z02_subkey_validity_window_fail_closed_and_inverted_impossible() {
    let all_parsed: bool = kani::any();
    let now: i64 = kani::any();
    let nb: i64 = kani::any();
    let na: i64 = kani::any();

    let ok = evaluate_subkey_validity_window(all_parsed, now, nb, na);
    if !all_parsed || nb > na {
        assert!(!ok);
    }
    assert_eq!(ok, all_parsed && now >= nb && now <= na);
}

/// K-Z3 (`spec §5.3`): PQ checkpoint re-anchor verifies suite binding FIRST
/// and yields `Valid` iff suite, signature length, and crypto check all pass.
#[kani::proof]
fn kani_z03_re_anchor_suite_first_and_exact() {
    let suite_ok: bool = kani::any();
    let sig_len_ok: bool = kani::any();
    let sig_valid: bool = kani::any();

    let out = evaluate_re_anchor_step(suite_ok, sig_len_ok, sig_valid);
    if !suite_ok {
        assert_eq!(out, ReAnchorStepOutcome::SuiteError);
    }
    assert_eq!(
        out == ReAnchorStepOutcome::Valid,
        suite_ok && sig_len_ok && sig_valid
    );
}

/// K-Z4 (`#3167`/`#3200`/`#2477`): Exact 4-byte-ASCII-trimmed case-insensitive
/// biconditionals for truthy, falsy, secret-screen `"refuse"`, and plaintext-peers
/// hatch safety across ALL symbolic byte slices up to 8 bytes.
#[kani::proof]
#[kani::unwind(10)]
fn kani_z04_asi_hard_floor_grammar_disjoint_over_arbitrary_bytes() {
    let buf: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let slice = &buf[..len];

    let mut s = 0usize;
    let mut e = len;
    while s < e && matches!(slice[s], b' ' | b'\t' | b'\r' | b'\n') {
        s += 1;
    }
    while e > s && matches!(slice[e - 1], b' ' | b'\t' | b'\r' | b'\n') {
        e -= 1;
    }
    let tr = &slice[s..e];
    let eq_ci = |lit: &[u8]| -> bool {
        if tr.len() != lit.len() {
            return false;
        }
        let mut i = 0;
        while i < lit.len() {
            if tr[i].to_ascii_lowercase() != lit[i] {
                return false;
            }
            i += 1;
        }
        true
    };

    let expected_t = eq_ci(b"1") || eq_ci(b"true") || eq_ci(b"yes") || eq_ci(b"on");
    let expected_f = eq_ci(b"0") || eq_ci(b"false") || eq_ci(b"no") || eq_ci(b"off");
    let expected_ref = eq_ci(b"refuse");

    let t = is_truthy_env_bytes(slice);
    let f = is_falsy_env_bytes(slice);
    let r = secret_screen_refuse_bytes(slice);
    assert_eq!(t, expected_t);
    assert_eq!(f, expected_f);
    assert_eq!(r, expected_ref);
    assert!(!(t && f));
    assert_eq!(plaintext_peers_hatch_safe_bytes(slice), !t);
    if r {
        assert!(!t && !f);
    }
}
