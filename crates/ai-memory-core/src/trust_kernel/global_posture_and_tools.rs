// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 8 (`#10874` / `#10882`): Global Deployment Configuration Profiles
//! (1. Local MCP/SQLite Singleton, 2. Enterprise PostgreSQL + Apache AGE +
//! pgvector + `full` Profile + `asi-hard` + PQC + Batman Active Defense)
//! AND Total MCP Tool-Family Surface Invariants across all 8 tool families.

use crate::models::verifier_kind::QuorumProfile;
use crate::profile::Family;
use crate::trust_kernel::audit_chain::chain_hash_v2_enabled_policy;
use crate::trust_kernel::pqc_suite::{GlobalSuiteKind, TlsProfileKind, tls_profile_requirements};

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

/// Resolved security & surface posture for a [`GlobalDeploymentConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedGlobalPosture {
    /// Effective MCP tool-family bitmask (`Family::Core` always set; `0xFF` for full).
    pub effective_tool_mask: u8,
    /// `true` iff `ALWAYS_ON_TOOLS` (`memory_capabilities`) is exposed.
    pub always_on_capabilities_exposed: bool,
    /// `true` iff `asi-hard` no-disable security floor enforcement is active.
    pub asi_hard_enforced: bool,
    /// Active anti-echo Boid quorum profile (`HardEnforced` vs `AdvisoryLocalSingleton`).
    pub boid_quorum_profile: QuorumProfile,
    /// `true` iff same-family LLM echo collapse & blank-family zero-weight hold.
    pub boid_same_family_collapse_active: bool,
    /// `true` iff `SwarmGuard` circuit breaker is armed by default.
    pub swarm_guard_armed: bool,
    /// `true` iff transitive v2 audit chain hashing is enforced (zero v1 downgrade).
    pub audit_chain_v2_enforced: bool,
    /// `true` iff strict post-quantum transport (`cnsa2` / TLS 1.3 + MLKEM1024 + SHA-384) holds.
    pub cnsa2_transport_enforced: bool,
    /// `true` iff post-quantum attestation (ML-DSA-87 / Hybrid) is enforced.
    pub pqc_attestation_enforced: bool,
    /// `true` iff `LOCAL-ONLY` sovereign default & `E2`/`E3`/`E4` non-shadow confinement hold.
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

/// Evaluate and enforce the invariants of BOTH canonical global configurations.
///
/// - **Config #1 (`LocalMcpSqlite`):** Always exposes `Family::Core` +
///   `memory_capabilities`, always keeps Boid same-family collapse and
///   sovereign `LOCAL-ONLY` fail-closed active, keeps transitive v2 audit
///   chain active by default, and uses `AdvisoryLocalSingleton` with loud
///   `doctor` notice.
/// - **Config #2 (`EnterprisePgAgePgvectorBatman`):** Fails closed if ANY
///   escape hatch is attempted, if a non-PQ signature suite is supplied, or if
///   a non-`cnsa2` TLS profile is supplied. Otherwise enforces ALL 8 tool
///   families (`0xFF`, covering PostgreSQL + Apache AGE Graph + pgvector +
///   Governance + Power/Batman Forms 1–7), `asi-hard`, `HardEnforced` Boid
///   quorum, `SwarmGuard`, transitive v2 audit chain, `cnsa2` transport,
///   PQC attestation, and Batman Mode with ZERO floor weakening.
pub const fn evaluate_global_deployment(
    cfg: GlobalDeploymentConfig,
) -> Result<ResolvedGlobalPosture, GlobalConfigError> {
    match cfg {
        GlobalDeploymentConfig::LocalMcpSqlite {
            profile_mask,
            batman_mode,
        } => Ok(ResolvedGlobalPosture {
            effective_tool_mask: normalize_profile_mask(profile_mask),
            always_on_capabilities_exposed: true,
            asi_hard_enforced: false,
            boid_quorum_profile: QuorumProfile::for_deployment(false, false),
            boid_same_family_collapse_active: true,
            swarm_guard_armed: false,
            audit_chain_v2_enforced: chain_hash_v2_enabled_policy(false, false),
            cnsa2_transport_enforced: false,
            pqc_attestation_enforced: false,
            sovereign_fail_closed_active: true,
            batman_active_defense: batman_mode,
        }),
        GlobalDeploymentConfig::EnterprisePgAgePgvectorBatman {
            pqc_suite,
            tls_profile,
            batman_mode,
            attempted_escape_hatch,
        } => {
            if attempted_escape_hatch {
                return Err(GlobalConfigError::AsiHardEscapeHatchRefused);
            }
            if !pqc_suite.is_post_quantum() {
                return Err(GlobalConfigError::ClassicalSuiteRefused);
            }
            let tls_req = tls_profile_requirements(tls_profile);
            if !(tls_req.tls13_only
                && tls_req.pq_kx_enabled
                && tls_req.forbids_classical_kx_fallback
                && tls_req.requires_sha384_pins
                && tls_req.aes256_gcm_sha384_only)
            {
                return Err(GlobalConfigError::NonCnsa2TlsRefused);
            }
            Ok(ResolvedGlobalPosture {
                effective_tool_mask: PROFILE_MASK_FULL,
                always_on_capabilities_exposed: true,
                asi_hard_enforced: true,
                boid_quorum_profile: QuorumProfile::for_deployment(true, true),
                boid_same_family_collapse_active: true,
                swarm_guard_armed: true,
                audit_chain_v2_enforced: chain_hash_v2_enabled_policy(true, true),
                cnsa2_transport_enforced: true,
                pqc_attestation_enforced: true,
                sovereign_fail_closed_active: true,
                batman_active_defense: batman_mode,
            })
        }
    }
}
