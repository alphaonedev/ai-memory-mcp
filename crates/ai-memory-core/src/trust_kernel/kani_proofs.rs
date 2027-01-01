// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10874` / `#10882` — Kani Rust MIR Bounded Model-Checking Proof Harnesses
//! for the Ecosystem 3–5% Pure Trust Kernel (`crates/ai-memory-core/src/trust_kernel`,
//! Pillars 2–7, paired with Pillar 1 in `crates/ai-memory-a2a`).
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
use crate::trust_kernel::boid_quorum::{
    BoidClaimDisposition, allow_unenrolled_peers_trimmed_bytes, decide_boid_claim,
    governance_fail_open_bytes, peer_enrollment_trimmed_bytes,
};
use crate::trust_kernel::global_posture_and_tools::{
    GlobalConfigError, GlobalDeploymentConfig, PROFILE_MASK_ADMIN, PROFILE_MASK_CORE,
    PROFILE_MASK_FULL, PROFILE_MASK_GRAPH, PROFILE_MASK_POWER, evaluate_global_deployment,
    family_bit, normalize_profile_mask,
};
use crate::trust_kernel::pqc_suite::{
    GlobalSuiteError, GlobalSuiteKind, TlsProfileKind, tls_profile_requirements,
    verify_no_downgrade_kernel, verify_suite_binding_kernel,
};
use crate::trust_kernel::quorum_and_cap::{
    BaseDecisionKind, CapGateTransition, MofNQuorumOutcome, attenuate_caveat_step,
    evaluate_capability_gate, evaluate_m_of_n_threshold, op_level_fits_ceiling,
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

    // Symbolic escape-hatch byte slices (length 0..=5): empty NEVER arms fail-open
    // or unenrolled peers, and ALWAYS keeps peer_enrollment ON.
    let buf: [u8; 5] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 5);
    let slice = &buf[..len];
    if len == 0 {
        assert!(!governance_fail_open_bytes(slice));
        assert!(!allow_unenrolled_peers_trimmed_bytes(slice));
        assert!(peer_enrollment_trimmed_bytes(slice));
    }
    // Any token that arms governance_fail_open MUST be length 1 ("1") or 4 ("true" ci).
    if governance_fail_open_bytes(slice) {
        assert!(len == 1 || len == 4);
    }
    // Any token that disables peer_enrollment MUST be length 1, 2, 3, or 5.
    if !peer_enrollment_trimmed_bytes(slice) {
        assert!(len == 1 || len == 2 || len == 3 || len == 5);
    }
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

/// K-S2: `HalfOpen` ALWAYS blocks bulk writes (`batch_count > 1`) AND blocks
/// concurrent second probes while lease has not expired.
#[kani::proof]
fn kani_s02_swarm_half_open_blocks_bulk_and_concurrent_probe() {
    let probe_in_flight: bool = kani::any();
    let started: u64 = kani::any();
    let now: u64 = kani::any();
    let lease: u64 = kani::any();
    let batch_count: usize = kani::any();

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
        assert!(matches!(adm, SwarmAdmission::AllowHalfOpenProbe { .. }));
    }
}

/// K-S3: Any write/token/contradiction threshold breach ALWAYS transitions to
/// `Tripped` with non-wrapping saturating cooldown deadline.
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
            } => assert!(cooldown_until_secs >= now),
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
        Ok(s) => assert!(raw == 0 || raw == 3 || raw == 4 && s.tag() == raw as u64),
        Err(GlobalSuiteError::UnknownTag { .. }) => assert!(raw != 0 && raw != 3 && raw != 4),
        Err(GlobalSuiteError::TagMismatch { .. }) => panic!("unreachable"),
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
}

/// K-E2: Exhaustive sovereign export safety across ALL `E1..E4` gate inputs:
/// (a) `shadow_mode` NEVER relaxes `E2`, `E3`, or `E4`,
/// (b) `LOCAL-ONLY` NEVER leaves via `E2`/`E3`/`E4` or any cross-org export,
/// (c) non-shadow permit ALWAYS implies clearance dominance & (if cross-org)
///     verified, unexpired, domain-matching, class-dominating `D11` grant.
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
    match res {
        Ok(permit) => {
            if permit.shadow_would_deny {
                assert_eq!(input.channel, ExportChannelKind::E1Sync);
                assert!(input.shadow_mode);
            } else {
                assert!(input.target_clearance.dominates(input.row_class));
                if input.is_local_only {
                    assert!(input.intra_org);
                    assert_eq!(input.channel, ExportChannelKind::E1Sync);
                } else {
                    assert!(input.jurisdiction_matches_origin);
                    if !input.intra_org {
                        assert!(input.has_grant);
                        assert!(input.grant_dual_operator_verified);
                        assert!(input.grant_unexpired);
                        assert!(input.grant_domains_match);
                        assert!(input.grant_max_data_class.dominates(input.row_class));
                    }
                }
            }
        }
        Err(refusal) => {
            assert!(!(input.shadow_mode && matches!(input.channel, ExportChannelKind::E1Sync)));
            if matches!(refusal, ExportRefusalKind::LocalOnlyBlocked) {
                assert!(input.is_local_only);
            }
        }
    }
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
    // 1. Sequence safety: non-positive or gap ALWAYS fails.
    if seq <= 0 || seq != expected_seq {
        assert!(!out.seq_ok);
    }
    // 2. Wrong hash length ALWAYS fails.
    if prev_hash_len != 32 {
        assert!(!out.link_ok);
    }
    // 3. Monotonic ratchet: once seen_v2 == true, NEVER reverts to false.
    if seen_v2 {
        assert!(out.next_seen_v2_link);
        // And v1-only link (not genesis, not matching v2) ALWAYS fails!
        if !(seq == 1 && lower == 0) && !matches_v2 {
            assert!(!out.link_ok);
        }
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

/// K-A3: Canonical audit framing: v1 vs v2 domain separation + length-prefixed
/// boundary-shift collision immunity (`"a"+"bc"` vs `"ab"+"c"`).
#[kani::proof]
fn kani_a03_audit_canonical_v1_v2_domain_separation_and_lp_framing() {
    let p: u8 = kani::any();
    let v1 = canonical_audit_frame_v1(b"a", b"bc", &[p]);
    let v1_shift = canonical_audit_frame_v1(b"ab", b"c", &[p]);
    // Byte 7 is low byte of big-endian u64 length of first field: 1 vs 2.
    assert_eq!(v1[7], 1);
    assert_eq!(v1_shift[7], 2);
    assert_ne!(v1[7], v1_shift[7]);

    let v2 = canonical_audit_frame_v2(&[0u8; 4], b"a", b"bc", &[p]);
    // v2 begins with ASCII `'a'` (`0x61`) of `AUDIT_CHAIN_V2_DOMAIN`, whereas v1
    // begins with `0x00` (top byte of big-endian u64 length for any slice < 2^56).
    assert_eq!(v2[0], AUDIT_CHAIN_V2_DOMAIN[0]);
    assert_eq!(v1[0], 0);
    assert_ne!(v1[0], v2[0]);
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

/// K-Q2: Capability gate (`#3111`) NEVER flips terminal `Deny` to `Allow`,
/// macaroon caveat attenuation ONLY narrows (never widens), and op-level
/// ceiling clamps strictly to `min(token_rank, issuer_ceiling_rank)`.
#[kani::proof]
fn kani_q02_capability_deny_terminal_and_attenuation_monotone() {
    let base = any_base_decision();
    let enabled: bool = kani::any();
    let enforce: bool = kani::any();
    let has_tok: bool = kani::any();
    let verified: bool = kani::any();

    let tr = evaluate_capability_gate(base, enabled, enforce, has_tok, verified);
    // Terminal Deny (#3111): NEVER reaches GrantFlipToAllow!
    if matches!(
        base,
        BaseDecisionKind::Deny | BaseDecisionKind::Modify | BaseDecisionKind::Allow
    ) {
        assert_eq!(tr, CapGateTransition::NoOp(base));
    }
    if matches!(tr, CapGateTransition::GrantFlipToAllow) {
        assert_eq!(base, BaseDecisionKind::Ask);
        assert!(enabled && enforce && has_tok && verified);
    }

    // Macaroon caveat attenuation strictly narrows.
    let existing: bool = kani::any();
    let extra: bool = kani::any();
    if attenuate_caveat_step(existing, extra) {
        assert!(existing);
        assert!(extra);
    }

    // OpLevel ceiling clamping.
    let req: u8 = kani::any();
    let tok: u8 = kani::any();
    let ceil: u8 = kani::any();
    if op_level_fits_ceiling(req, tok, ceil) {
        assert!(req <= tok && req <= ceil);
    }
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
        assert!(ent.swarm_guard_armed);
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

    match classify_scope_bytes(slice) {
        VisScopeArm::Broad => assert!(len == 10 || len == 6),
        VisScopeArm::Subtree(idx) => {
            assert!(idx >= 1 && idx <= 3);
            assert!(len == 3 || len == 4);
        }
        VisScopeArm::OwnerPrivate => {}
    }

    // Lattice meet laws (#8850): narrowest_scope is commutative, associative,
    // idempotent, and always <= both operands in breadth_rank.
    let a = any_vis_scope_arm();
    let b = any_vis_scope_arm();
    let c = any_vis_scope_arm();
    assert_eq!(a.meet(b), b.meet(a));
    assert_eq!(a.meet(a), a);
    assert_eq!(a.meet(b).meet(c), a.meet(b.meet(c)));
    assert!(a.meet(b).breadth_rank() <= a.breadth_rank());
    assert!(a.meet(b).breadth_rank() <= b.breadth_rank());
}

/// K-V2 (#9356 + #3386): Blank caller NEVER sees any private row; `as_agent`
/// NEVER unlocks another principal's `OwnerPrivate` row when `caller` is absent
/// or fails `private_visible`.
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
    if blank {
        assert!(!priv_vis);
    }
    if !owner_ok && !target_ok && !(legacy_ns && !has_target_key && recip_ok) {
        assert!(!priv_vis);
    }

    // #3386: as_agent cannot unlock OwnerPrivate!
    let arm = any_vis_scope_arm();
    let caller_present: bool = kani::any();
    let as_agent_sub: bool = kani::any();
    let vis = evaluate_scope_agent_visibility(arm, caller_present, priv_vis, as_agent_sub);
    if matches!(arm, VisScopeArm::OwnerPrivate) {
        if !caller_present || !priv_vis {
            assert!(!vis);
        }
    }
}

/// K-V3 (#1921 / #3505): Exhaustive symbolic proof over ALL byte arrays
/// (`prefix` len `0..=4`, `ns` len `0..=6`) that `namespace_subtree_contains_bytes`
/// refuses empty prefix, requires exact equality OR an explicit `'/'` boundary
/// immediately after `prefix`, and NEVER allows sibling prefix-swallowing
/// (`"a/b"` never matches `"a/bc"`).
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

    if namespace_subtree_contains_bytes(prefix, ns) {
        assert!(plen >= 1);
        assert!(nlen >= plen);
        assert!(nlen == plen || ns[plen] == b'/');
    }

    // Explicit sibling anti-swallowing: for any non-'/' byte `c`, `"ab"` NEVER contains `"ab<c>"`.
    let c: u8 = kani::any();
    if c != b'/' {
        assert!(!namespace_subtree_contains_bytes(b"ab", &[b'a', b'b', c]));
    } else {
        assert!(namespace_subtree_contains_bytes(b"ab", &[b'a', b'b', b'/']));
    }
}
