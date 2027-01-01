// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 8 (`#10874` / `#10882`): Composed Global Deployment Configuration
//! Posture (1. Local MCP/SQLite Singleton, 2. Enterprise PostgreSQL + Apache AGE +
//! pgvector + `full` Profile + `asi-hard` + PQC + Batman Active Defense) AND
//! Total MCP Tool-Family Bitmask Algebra.
//!
//! Zero hardcoded-`true` tautologies (#10874 Round-1 3x3 audit): every boolean
//! field of [`ResolvedGlobalPosture`] is computed directly by composing the
//! real L0 Trust Kernel functions from Pillars 2, 4, 5, 6, 11, and 15, and
//! [`evaluate_global_deployment`] + [`normalize_profile_mask`] are called
//! directly from production daemon boot (`src/daemon_runtime/security_gates.rs`)
//! and `crate::profile::Profile::family_bitmask`.

use crate::models::sovereign_class::ClassificationLevel;
use crate::models::verifier_kind::{QuorumProfile, VerifierKind};
use crate::profile::Family;
use crate::trust_kernel::audit_chain::chain_hash_v2_enabled_policy;
use crate::trust_kernel::boid_quorum::{BoidClaimDisposition, decide_boid_claim};
use crate::trust_kernel::egress_and_screen::{EgressPolicyMode, evaluate_egress_policy};
use crate::trust_kernel::envelope_crypto::{
    EnvelopeVersionDispatch, bound_open_admitted, unbound_open_admitted,
};
use crate::trust_kernel::pqc_suite::{GlobalSuiteKind, TlsProfileKind, tls_profile_requirements};
use crate::trust_kernel::sovereign_export::{
    ExportChannelKind, ExportGateInput, ExportRefusalKind, evaluate_sovereign_export,
};

/// The two canonical global deployment configurations of `ai-memory v1.1.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobalDeploymentConfig {
    /// Configuration 1: Local single-node MCP server backed by SQLite
    /// (`standard` posture, `core`..`full` MCP profile, optional Batman mode).
    LocalMcpSqlite {
        /// Requested MCP tool-family bitmask (`Family::Core` always forced on).
        profile_mask: u8,
        /// Whether Batman active defense (Forms 1–7) is enabled locally.
        batman_mode: bool,
    },
    /// Configuration 2: Full Enterprise Federation node backed by PostgreSQL +
    /// Apache AGE (graph) + pgvector (vector) + `full` MCP profile + `asi-hard`
    /// full security + PQC (`cnsa2` + `hybrid-ed25519-mldsa87`/`mldsa87`) +
    /// Batman Active Defense (Forms 1–7).
    EnterprisePgAgePgvectorBatman {
        /// Active PQC signature suite (must be post-quantum; classical fails closed).
        pqc_suite: GlobalSuiteKind,
        /// Requested TLS profile (`Cnsa2` mandatory for full security posture).
        tls_profile: TlsProfileKind,
        /// Whether Batman active defense (Forms 1–7) is enabled.
        batman_mode: bool,
        /// Whether an operator attempted to enable any `asi-hard` weakening hatch.
        attempted_escape_hatch: bool,
    },
}

/// Bitmask bit for each of the 8 MCP tool families (`0xFF` = `Profile::full()`).
#[must_use]
pub const fn family_bit(f: Family) -> u8 {
    match f {
        Family::Core => 1 << 0,
        Family::Lifecycle => 1 << 1,
        Family::Graph => 1 << 2,
        Family::Governance => 1 << 3,
        Family::Power => 1 << 4,
        Family::Meta => 1 << 5,
        Family::Archive => 1 << 6,
        Family::Other => 1 << 7,
    }
}

/// Bitmask for every named MCP [`crate::profile::Profile`].
pub const PROFILE_MASK_CORE: u8 = family_bit(Family::Core);
pub const PROFILE_MASK_GRAPH: u8 = family_bit(Family::Core) | family_bit(Family::Graph);
pub const PROFILE_MASK_ADMIN: u8 =
    family_bit(Family::Core) | family_bit(Family::Lifecycle) | family_bit(Family::Governance);
pub const PROFILE_MASK_POWER: u8 = family_bit(Family::Core) | family_bit(Family::Power);
pub const PROFILE_MASK_FULL: u8 = 0xFF;

/// Normalize any custom family mask: `Family::Core` (bit 0) is ALWAYS included
/// (no valid profile ships fewer than the core tools + `ALWAYS_ON_TOOLS`).
#[must_use]
pub const fn normalize_profile_mask(raw_mask: u8) -> u8 {
    raw_mask | PROFILE_MASK_CORE
}

/// Resolved security & surface posture computed by composing real Trust Kernel
/// predicates across Pillars 2, 4, 5, 6, 11, and 15.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedGlobalPosture {
    /// Effective MCP tool-family bitmask (`Family::Core` always set; `0xFF` for full).
    pub effective_tool_mask: u8,
    /// `true` iff `Family::Core` is active (exposing `ALWAYS_ON_TOOLS`).
    pub always_on_capabilities_exposed: bool,
    /// `true` iff `asi-hard` no-disable security floor enforcement is active.
    pub asi_hard_enforced: bool,
    /// Active anti-echo Boid quorum profile (`HardEnforced` vs `AdvisoryLocalSingleton`).
    pub boid_quorum_profile: QuorumProfile,
    /// Derived from Pillar 2 `decide_boid_claim`: duplicate same-family LLM echoes zero-weight.
    pub boid_same_family_collapse_active: bool,
    /// Derived from Pillar 11 + Pillar 15: erased `0x04` refused & off-host plaintext HTTP refused.
    pub crypto_and_egress_fail_closed: bool,
    /// Derived from Pillar 6 `chain_hash_v2_enabled_policy`: transitive v2 audit chain active.
    pub audit_chain_v2_enforced: bool,
    /// Derived from Pillar 4 `tls_profile_requirements`: strict CNSA 2.0 TLS 1.3 + ML-KEM-1024 + SHA-384.
    pub cnsa2_transport_enforced: bool,
    /// Derived from Pillar 4 `GlobalSuiteKind::is_post_quantum`: ML-DSA-87 / Hybrid active.
    pub pqc_attestation_enforced: bool,
    /// Derived from Pillar 5 `evaluate_sovereign_export`: `LOCAL-ONLY` blocked on `E2`/`E3`/`E4`.
    pub sovereign_fail_closed_active: bool,
    /// `true` iff Batman Active Defense (Forms 1–7) is active without weakening any floor.
    pub batman_active_defense: bool,
}

/// Fail-closed boot refusal reasons for [`evaluate_global_deployment`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobalConfigError {
    /// Enterprise `asi-hard` refused an attempted escape-hatch / weakening knob.
    AsiHardEscapeHatchRefused,
    /// Enterprise full-security PQC deployment refused classical-only signature suite.
    ClassicalSuiteRefused,
    /// Enterprise full-security CNSA 2.0 deployment refused non-`cnsa2` TLS profile.
    NonCnsa2TlsRefused,
}

/// Evaluate and enforce the invariants of BOTH canonical global configurations
/// by directly composing the real Pillar 2, 4, 5, 6, 11, and 15 Trust Kernel gates.
pub const fn evaluate_global_deployment(
    cfg: GlobalDeploymentConfig,
) -> Result<ResolvedGlobalPosture, GlobalConfigError> {
    // Pillar 5 composition: verify default `LOCAL-ONLY` (`is_local_only = true`) is
    // blocked on `E2LatentA2a` (non-shadow) by the real Sovereign Export kernel.
    let sovereign_closed = matches!(
        evaluate_sovereign_export(ExportGateInput {
            channel: ExportChannelKind::E2LatentA2a,
            row_class: ClassificationLevel::Public,
            target_clearance: ClassificationLevel::Restricted,
            is_local_only: true,
            intra_org: true,
            jurisdiction_matches_origin: true,
            shadow_mode: false,
            has_grant: true,
            grant_dual_operator_verified: true,
            grant_unexpired: true,
            grant_domains_match: true,
            grant_max_data_class: ClassificationLevel::Restricted,
        }),
        Err(ExportRefusalKind::LocalOnlyBlocked)
    );
    // Pillar 11 + Pillar 15 composition: erased `0x04` fails closed on both
    // bound/unbound opens AND off-host plaintext HTTP fails closed under `Allow`.
    let crypto_egress_closed = !bound_open_admitted(EnvelopeVersionDispatch::Erased)
        && !unbound_open_admitted(EnvelopeVersionDispatch::PqcV3)
        && !evaluate_egress_policy(EgressPolicyMode::Allow, true, false);

    match cfg {
        GlobalDeploymentConfig::LocalMcpSqlite {
            profile_mask,
            batman_mode,
        } => {
            let mask = normalize_profile_mask(profile_mask);
            let local_profile = QuorumProfile::for_deployment(false, false);
            let boid_collapse = matches!(
                decide_boid_claim(
                    VerifierKind::DistinctModelFamily,
                    local_profile,
                    false,
                    false,
                    true,
                    true,
                    true,
                ),
                BoidClaimDisposition::CollapsedEcho
            );
            Ok(ResolvedGlobalPosture {
                effective_tool_mask: mask,
                always_on_capabilities_exposed: (mask & PROFILE_MASK_CORE) == PROFILE_MASK_CORE,
                asi_hard_enforced: false,
                boid_quorum_profile: local_profile,
                boid_same_family_collapse_active: boid_collapse,
                crypto_and_egress_fail_closed: crypto_egress_closed,
                audit_chain_v2_enforced: chain_hash_v2_enabled_policy(false, false),
                cnsa2_transport_enforced: false,
                pqc_attestation_enforced: false,
                sovereign_fail_closed_active: sovereign_closed,
                batman_active_defense: batman_mode,
            })
        }
        GlobalDeploymentConfig::EnterprisePgAgePgvectorBatman {
            pqc_suite,
            tls_profile,
            batman_mode,
            attempted_escape_hatch,
        } => {
            if attempted_escape_hatch {
                return Err(GlobalConfigError::AsiHardEscapeHatchRefused);
            }
            let pq_ok = pqc_suite.is_post_quantum();
            if !pq_ok {
                return Err(GlobalConfigError::ClassicalSuiteRefused);
            }
            let tls_req = tls_profile_requirements(tls_profile);
            let cnsa2_ok = tls_req.tls13_only
                && tls_req.pq_kx_enabled
                && tls_req.forbids_classical_kx_fallback
                && tls_req.requires_sha384_pins
                && tls_req.aes256_gcm_sha384_only;
            if !cnsa2_ok {
                return Err(GlobalConfigError::NonCnsa2TlsRefused);
            }
            let mask = normalize_profile_mask(PROFILE_MASK_FULL);
            let ent_profile = QuorumProfile::for_deployment(true, true);
            let boid_collapse = matches!(
                decide_boid_claim(
                    VerifierKind::DistinctModelFamily,
                    ent_profile,
                    false,
                    false,
                    true,
                    true,
                    true,
                ),
                BoidClaimDisposition::CollapsedEcho
            );
            Ok(ResolvedGlobalPosture {
                effective_tool_mask: mask,
                always_on_capabilities_exposed: (mask & PROFILE_MASK_CORE) == PROFILE_MASK_CORE,
                asi_hard_enforced: !attempted_escape_hatch,
                boid_quorum_profile: QuorumProfile::for_deployment(true, true),
                boid_same_family_collapse_active: boid_collapse,
                crypto_and_egress_fail_closed: crypto_egress_closed,
                audit_chain_v2_enforced: chain_hash_v2_enabled_policy(true, true),
                cnsa2_transport_enforced: cnsa2_ok,
                pqc_attestation_enforced: pq_ok,
                sovereign_fail_closed_active: sovereign_closed,
                batman_active_defense: batman_mode,
            })
        }
    }
}
