// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 16 (`#10874` / `#1949` / `D11`): Pure Identity Lineage Precedence
//! (`Forged > Revoked`) and `D11` Cross-Org Dual Distinct Operator Gate Kernel.
//!
//! Called directly by `ai-memory-security::identity::lineage::check` and
//! `ai-memory-security::envelopes::d11_cross_org`.

/// Pure lineage check verdict mirroring `identity::lineage::LineageCheck`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineageVerdictKind {
    /// No lineage records and `require == false`.
    Unknown,
    /// No lineage records and `require == true` (fail closed).
    Missing,
    /// At least one walk failed signature/chain integrity (ALWAYS dominates `Revoked`).
    Forged,
    /// All chains structurally valid, but at least one chain carries a revocation.
    Revoked,
    /// All chains verified cleanly with zero revocations.
    NotDetected,
}

/// Pure `#1949` lineage verdict precedence gate (`Forged > Revoked`):
/// 1. `outcomes_empty`: `Missing` if `require`, else `Unknown`.
/// 2. `any_forged`: ALWAYS `Forged` (even when `any_revoked` is also true).
/// 3. `any_revoked`: `Revoked`.
/// 4. Otherwise: `NotDetected`.
#[must_use]
pub const fn evaluate_lineage_precedence(
    outcomes_empty: bool,
    require: bool,
    any_forged: bool,
    any_revoked: bool,
) -> LineageVerdictKind {
    if outcomes_empty {
        return if require {
            LineageVerdictKind::Missing
        } else {
            LineageVerdictKind::Unknown
        };
    }
    if any_forged {
        return LineageVerdictKind::Forged;
    }
    if any_revoked {
        return LineageVerdictKind::Revoked;
    }
    LineageVerdictKind::NotDetected
}

/// Pure outcome of `D11` cross-org dual-operator agreement verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum D11VerdictKind {
    /// Valid dual distinct enrolled operator agreement.
    Valid,
    /// Agreement expired (`now_epoch_secs >= expires_at_epoch_secs`).
    Expired,
    /// Required agreement/domain field is blank.
    InvalidField,
    /// Origin and recipient domains match (self-org forbidden).
    SelfOrg,
    /// Both signatures came from the same operator key (single-operator forgery).
    DuplicateOperatorKey,
    /// At least one operator key is not enrolled.
    OperatorNotEnrolled,
    /// Suite tag binding failed.
    SuiteMismatch,
    /// Strict cryptographic signature verification failed on operator 1 or 2.
    SignatureInvalid,
}

/// Pure `D11` cross-org dual-operator verification gate:
/// enforces strict precedence & fail-closed admission — returns `Valid` iff
/// non-expired, all required fields non-blank, distinct origin/recipient orgs,
/// two DISTINCT enrolled operator keys, valid suite binding, AND BOTH strict
/// signatures verify.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn evaluate_d11_cross_org_gate(
    expired: bool,
    any_field_blank: bool,
    same_org: bool,
    duplicate_operator_key: bool,
    op1_enrolled: bool,
    op2_enrolled: bool,
    suite_ok: bool,
    sig1_ok: bool,
    sig2_ok: bool,
) -> D11VerdictKind {
    if expired {
        return D11VerdictKind::Expired;
    }
    if any_field_blank {
        return D11VerdictKind::InvalidField;
    }
    if same_org {
        return D11VerdictKind::SelfOrg;
    }
    if duplicate_operator_key {
        return D11VerdictKind::DuplicateOperatorKey;
    }
    if !op1_enrolled || !op2_enrolled {
        return D11VerdictKind::OperatorNotEnrolled;
    }
    if !suite_ok {
        return D11VerdictKind::SuiteMismatch;
    }
    if !sig1_ok || !sig2_ok {
        return D11VerdictKind::SignatureInvalid;
    }
    D11VerdictKind::Valid
}
