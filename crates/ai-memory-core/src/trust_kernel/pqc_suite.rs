// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 4 (`#10874` / `#10521` / Spec §2.4): Pure Global PQC `SuiteId`
//! Anti-Downgrade & CNSA 2.0 (`cnsa2`) TLS Profile Policy Kernel.

/// Wire tag for Ed25519 + SHA-256 (`0`).
pub const SUITE_TAG_ED25519: u64 = 0;
/// Reserved wire tag for ML-DSA-65 + SHA-256 (`1`).
pub const SUITE_TAG_MLDSA65_RESERVED: u64 = 1;
/// Reserved wire tag for Hybrid Ed25519 + ML-DSA-65 + SHA-256 (`2`).
pub const SUITE_TAG_HYBRID_MLDSA65_RESERVED: u64 = 2;
/// Active CNSA 2.0 wire tag for FIPS 204 ML-DSA-87 + SHA-384 (`3`).
pub const SUITE_TAG_MLDSA87: u64 = 3;
/// Active wire tag for Hybrid Ed25519 + ML-DSA-87 + SHA-384 (`4`).
pub const SUITE_TAG_HYBRID_ED25519_MLDSA87: u64 = 4;

/// Pure L0 active signature suite identity mirroring `identity::suite::SuiteId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GlobalSuiteKind {
    /// Classical Ed25519 + SHA-256 (tag 0, rank 0).
    Ed25519Sha256,
    /// Dual Ed25519 + FIPS 204 ML-DSA-87 + SHA-384 (tag 4, rank 1).
    HybridEd25519MlDsa87,
    /// CNSA 2.0 pure FIPS 204 ML-DSA-87 + SHA-384 (tag 3, rank 2).
    MlDsa87,
}

impl GlobalSuiteKind {
    /// Wire tag for this suite.
    #[must_use]
    pub const fn tag(self) -> u64 {
        match self {
            Self::Ed25519Sha256 => SUITE_TAG_ED25519,
            Self::HybridEd25519MlDsa87 => SUITE_TAG_HYBRID_ED25519_MLDSA87,
            Self::MlDsa87 => SUITE_TAG_MLDSA87,
        }
    }

    /// Monotonic security rank (`0 < 1 < 2`).
    #[must_use]
    pub const fn security_rank(self) -> u8 {
        match self {
            Self::Ed25519Sha256 => 0,
            Self::HybridEd25519MlDsa87 => 1,
            Self::MlDsa87 => 2,
        }
    }

    /// Whether this suite provides FIPS 204 post-quantum security.
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::HybridEd25519MlDsa87 | Self::MlDsa87)
    }

    /// Decode an active suite from its wire tag; unknown/reserved tags return `None`.
    #[must_use]
    pub const fn from_tag(tag: u64) -> Option<Self> {
        match tag {
            SUITE_TAG_ED25519 => Some(Self::Ed25519Sha256),
            SUITE_TAG_MLDSA87 => Some(Self::MlDsa87),
            SUITE_TAG_HYBRID_ED25519_MLDSA87 => Some(Self::HybridEd25519MlDsa87),
            _ => None,
        }
    }

    /// Decode a stored SQLite/PG `INTEGER` `suite_id`, failing closed on
    /// negative or unknown/reserved values.
    pub const fn from_stored_i32(raw: i32) -> Result<Self, GlobalSuiteError> {
        if raw < 0 {
            return Err(GlobalSuiteError::UnknownTag { tag: u64::MAX });
        }
        let tag = raw as u64;
        match Self::from_tag(tag) {
            Some(s) => Ok(s),
            None => Err(GlobalSuiteError::UnknownTag { tag }),
        }
    }
}

/// Fail-closed suite-binding / anti-downgrade errors (Spec §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobalSuiteError {
    /// Wire tag is unknown or reserved (fail closed).
    UnknownTag {
        /// Offending wire tag.
        tag: u64,
    },
    /// Wire tag or candidate suite conflicts with enrolled authority / floor.
    TagMismatch {
        /// Authoritative enrolled suite tag.
        enrolled: u64,
        /// Conflicting wire/candidate tag.
        wire: u64,
    },
}

/// Spec §2.4 structural anti-downgrade cross-check: returns `Ok(())` ONLY when
/// `wire_tag` decodes to an active suite equal to `enrolled`.
pub const fn verify_suite_binding_kernel(
    enrolled: GlobalSuiteKind,
    wire_tag: u64,
) -> Result<(), GlobalSuiteError> {
    let Some(advisory) = GlobalSuiteKind::from_tag(wire_tag) else {
        return Err(GlobalSuiteError::UnknownTag { tag: wire_tag });
    };
    if advisory as u8 != enrolled as u8 {
        return Err(GlobalSuiteError::TagMismatch {
            enrolled: enrolled.tag(),
            wire: wire_tag,
        });
    }
    Ok(())
}

/// Monotonic anti-downgrade transition guard: refuses any transition where
/// `candidate.security_rank() < enrolled_floor.security_rank()`.
pub const fn verify_no_downgrade_kernel(
    enrolled_floor: GlobalSuiteKind,
    candidate: GlobalSuiteKind,
) -> Result<(), GlobalSuiteError> {
    if candidate.security_rank() < enrolled_floor.security_rank() {
        return Err(GlobalSuiteError::TagMismatch {
            enrolled: enrolled_floor.tag(),
            wire: candidate.tag(),
        });
    }
    Ok(())
}

/// Pure L0 TLS profile policy invariants mirroring `tls::profile::TlsProfile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsProfileKind {
    /// `interop` (TLS 1.3 preferred, TLS 1.2 floor, `X25519MLKEM768` first).
    Interop,
    /// `cnsa2` (TLS 1.3 ONLY, `MLKEM1024` ONLY, `TLS_AES_256_GCM_SHA384` ONLY, SHA-384 pins).
    Cnsa2,
    /// `classical` (TLS 1.3/1.2 classical ECDHE only).
    Classical,
}

/// Exact security properties enforced by a [`TlsProfileKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsProfileRequirements {
    /// `true` iff TLS 1.2 is strictly forbidden (TLS 1.3 only).
    pub tls13_only: bool,
    /// `true` iff post-quantum key exchange is offered/enforced.
    pub pq_kx_enabled: bool,
    /// `true` iff classical-only key exchange fallback is forbidden.
    pub forbids_classical_kx_fallback: bool,
    /// `true` iff SHA-384 certificate pins are required (rejecting SHA-256 pins).
    pub requires_sha384_pins: bool,
    /// `true` iff cipher suite is restricted exclusively to `TLS_AES_256_GCM_SHA384`.
    pub aes256_gcm_sha384_only: bool,
}

/// Authoritative security requirement table for [`TlsProfileKind`].
#[must_use]
pub const fn tls_profile_requirements(profile: TlsProfileKind) -> TlsProfileRequirements {
    match profile {
        TlsProfileKind::Interop => TlsProfileRequirements {
            tls13_only: false,
            pq_kx_enabled: true,
            forbids_classical_kx_fallback: false,
            requires_sha384_pins: false,
            aes256_gcm_sha384_only: false,
        },
        TlsProfileKind::Cnsa2 => TlsProfileRequirements {
            tls13_only: true,
            pq_kx_enabled: true,
            forbids_classical_kx_fallback: true,
            requires_sha384_pins: true,
            aes256_gcm_sha384_only: true,
        },
        TlsProfileKind::Classical => TlsProfileRequirements {
            tls13_only: false,
            pq_kx_enabled: false,
            forbids_classical_kx_fallback: false,
            requires_sha384_pins: false,
            aes256_gcm_sha384_only: false,
        },
    }
}
